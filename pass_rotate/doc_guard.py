"""Sensitive document boundary: financial, tax, bank, medical and identity files stay in a Private Execution Zone.

Raw bytes are never put in the vault CLI / passd and never returned to the model. ``seal_document`` encrypts the
file into a local blob store and returns an opaque ``doc://`` handle plus a sanitized receipt. The
``pre_tool_call`` hook only blocks (never approves) and fails open on internal errors.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import secrets as _secrets
import shlex
from pathlib import Path
from typing import Optional

from . import crypto, pii_phi
from .config import PassRotateConfig
from .util import atomic_write_json, ensure_private_dir, iso_now

DOC_CLASSES = ("financial", "tax", "medical", "identity", "legal")
_ID_RX = re.compile(r"^doc_[0-9a-f]{16}$")
MAX_DOC_BYTES = 200 * 1024 * 1024

_SOURCE_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".go", ".md", ".rst", ".java", ".kt",
                ".c", ".h", ".cc", ".cpp", ".rb", ".sh", ".swift", ".toml", ".lock", ".css", ".html"}
_ENC_PATTERNS = ("*.age", "*.sops.yaml", "*.sops.json")
_NAME_RULES = [  # (doc_class, regex on lowercased basename)
    ("tax", re.compile(r"(?<![a-z0-9])(?:w-?2|1099|1040|k-?1)(?![a-z0-9])|tax[_ -]?return")),
    ("financial", re.compile(r"bank[_ -]?statement|pay[_ -]?stub|mortgage|brokerage")),
    ("medical", re.compile(r"medical[_ -]?record|lab[_ -]?result|hipaa|patient[_ -]?chart")),
    ("identity", re.compile(r"passport|drivers?[_ -]?licen[sc]e|(?<![a-z0-9])ssn(?![a-z0-9])|social[_ -]?security")),
]
_DIR_HINTS = {"financ": "financial", "bank": "financial", "tax": "tax", "medic": "medical", "health": "medical",
              "legal": "legal", "ident": "identity"}


class DocGuardError(RuntimeError):
    pass


def _norm(p: str) -> str:
    return os.path.abspath(os.path.expanduser(p))


def classify_sensitive_path(path_str: str, sensitive_doc_dirs=()) -> Optional[dict]:
    """Return ``{"doc_class", "reason", "match"}`` for a sensitive path, else None."""
    if not path_str or not isinstance(path_str, str) or "\0" in path_str:
        return None
    full = _norm(path_str)
    name = os.path.basename(full).lower()
    for d in sensitive_doc_dirs or ():
        base = _norm(str(d))
        if full == base or full.startswith(base.rstrip(os.sep) + os.sep):
            hint = next((c for k, c in _DIR_HINTS.items() if k in base.lower()), "financial")
            return {"doc_class": hint, "reason": "configured_sensitive_dir", "match": str(d)}
    if name != ".sops.yaml":
        for pat in _ENC_PATTERNS:
            if fnmatch.fnmatch(name, pat):
                return {"doc_class": "financial", "reason": "encrypted_or_secret_extension", "match": pat}
    if os.path.splitext(name)[1] in _SOURCE_EXTS:
        return None
    for cls, rx in _NAME_RULES:
        m = rx.search(name)
        if m:
            return {"doc_class": cls, "reason": "sensitive_filename", "match": m.group(0)}
    return None


# ---------------------------------------------------------------- store

def _store(config: PassRotateConfig) -> Path:
    return ensure_private_dir(config.doc_store_path)


def _manifest_path(config: PassRotateConfig) -> Path:
    return _store(config) / "manifest.json"


def _load_manifest(config: PassRotateConfig) -> dict:
    try:
        data = json.loads(_manifest_path(config).read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def seal_document(source_path: str, doc_class: str, config: PassRotateConfig, *, note: str = "",
                  delete_source: bool = False) -> dict:
    if doc_class not in DOC_CLASSES:
        raise DocGuardError(f"doc_class must be one of {', '.join(DOC_CLASSES)}")
    src = Path(source_path).expanduser()
    if not src.is_file():
        raise DocGuardError("source is not a file")
    if src.stat().st_size > MAX_DOC_BYTES:
        raise DocGuardError("file too large to seal")
    raw = src.read_bytes()
    doc_id = "doc_" + _secrets.token_hex(8)
    aad = f"doc:{doc_class}:{doc_id}"
    blob, info = crypto.seal_bytes(raw, aad, config.state_path, config.encryption_mode)
    if not info["encrypted"] and config.encryption_mode != "none":
        raise DocGuardError("no encryption backend available (install age or cryptography); refusing to store "
                            "a plaintext document")
    scan = None
    if b"\0" not in raw[:8192]:
        scan = pii_phi.scan_pii_phi(raw.decode("utf-8", "ignore"), is_path=False, use_ner=config.pii_use_ner,
                                    use_gliner=config.pii_use_gliner)
    summary = ({"privacy_tier": scan["privacy_tier"], "entities": scan["entities"],
                "recommended_handling": scan["recommended_handling"]} if scan else
               {"privacy_tier": "unscanned-binary", "entities": {}, "recommended_handling": "keep_in_private_zone"})
    tier = summary["privacy_tier"]
    if tier in ("T0-public", "T1-personal"):  # a sealed doc is private by classification regardless of content
        tier = "T2-financial-pii" if doc_class != "medical" else "T3-phi-regulated"
    blobs = ensure_private_dir(_store(config) / "blobs")
    blob_path = blobs / f"{doc_id}.enc"
    fd = os.open(blob_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(blob)
        fh.flush()
        os.fsync(fh.fileno())
    handle = f"doc://{doc_class}/{doc_id}"
    digest = hashlib.sha256(raw).hexdigest()
    entry = {"handle": handle, "doc_id": doc_id, "doc_class": doc_class, "sha256": digest,
             "encrypted_alg": info["alg"], "privacy_tier": tier, "pii_phi_summary": summary,
             "size_bytes": len(raw), "note": note[:200], "sealed_at": iso_now()}
    manifest = _load_manifest(config)
    manifest[doc_id] = entry
    atomic_write_json(_manifest_path(config), manifest)
    wiped = None
    if delete_source:
        wiped = crypto.secure_wipe(src)
    receipt = {"handle": handle, "doc_class": doc_class, "privacy_tier": tier, "encrypted_alg": info["alg"],
               "sha256": digest, "pii_phi_summary": summary, "source_wiped": wiped,
               "next_steps": ["Reference this document only by its doc:// handle; never paste its contents into chat.",
                              "Process it with a local/private executor, not a frontier model.",
                              "Use pass_scan_pii_phi to re-check redacted derivatives before sharing."]}
    if info["warning"]:
        receipt["warning"] = info["warning"]
    return receipt


def list_sealed_documents(config: PassRotateConfig) -> dict:
    docs = [{k: e[k] for k in ("handle", "doc_class", "privacy_tier", "encrypted_alg", "sha256", "size_bytes",
                               "sealed_at", "note") if k in e} for e in _load_manifest(config).values()]
    docs.sort(key=lambda d: d.get("sealed_at", ""))
    return {"count": len(docs), "documents": docs}


# ---------------------------------------------------------------- hook

_PATH_KEYS = ("path", "file_path", "filepath", "file", "target", "directory", "dir", "paths")
_SAFE_CMDS = {"ls", "stat", "du", "file", "mkdir", "mv", "cp", "rm", "chmod", "pwd", "which"}
_READ_TOOLS = {"read_file", "search_files", "terminal", "execute_code"}
_QUOTED = re.compile(r"""["']([^"'\n]{3,500})["']""")

BLOCK_MESSAGE = (
    "pass-rotate document guard: '{name}' looks like a sensitive {cls} document ({reason}). Do not read it into "
    "model context. Use pass_seal_document to encrypt it into the local store (you get an opaque doc:// handle), "
    "pass_scan_pii_phi to get counts/tier without content, or hand it to a local private executor.")


def _candidates(tool_name: str, args: dict) -> list:
    out = []
    for k in _PATH_KEYS:
        v = args.get(k)
        out += [v] if isinstance(v, str) else [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
    if tool_name == "terminal":
        cmd = str(args.get("command") or "")
        try:
            toks = shlex.split(cmd, posix=True)
        except ValueError:
            toks = cmd.split()
        if toks and os.path.basename(toks[0]) in _SAFE_CMDS:
            return []
        out += [t for t in toks[1:] if not t.startswith("-")]
    elif tool_name == "execute_code":
        out += _QUOTED.findall(str(args.get("code") or ""))
    return out


def make_doc_boundary_hook(config: PassRotateConfig):
    def hook(tool_name: str = "", args=None, **_):
        try:
            if not config.doc_guard_enabled or tool_name not in _READ_TOOLS or not isinstance(args, dict):
                return None
            for cand in _candidates(tool_name, args):
                m = classify_sensitive_path(cand, config.sensitive_doc_dirs)
                if m:
                    return {"action": "block", "message": BLOCK_MESSAGE.format(
                        name=os.path.basename(cand) or cand, cls=m["doc_class"], reason=m["reason"])}
        except Exception:  # fail open: a guard bug must never wedge the agent
            return None
        return None
    return hook
