"""Vault audit + leak scanning. Output is metadata, severity and playbooks only - never a secret."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import playbooks
from .backends import PasswordTool, VaultBackend, VaultItem
from .config import PassRotateConfig
from .util import iso_now, mask_secret, normalize_origin, sha1_hex_upper, sha256_hex

# (kind, regex). Prefixes are specific on purpose to keep false positives low.
SECRET_PATTERNS = [
    ("github", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("github", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("openrouter", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}\b")),
    ("openai", re.compile(r"\bsk-proj-[A-Za-z0-9_\-]{20,}\b")),
    ("groq", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
    ("aws", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("acme", re.compile(r"\bacme_live_sk_[A-Za-z0-9_\-]{12,}\b")),
]
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", "dist", "build"}
MAX_FILE = 1_000_000


def find_secrets(text: str) -> list:
    seen, out = set(), []
    for kind, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            if m.start() in seen:
                continue
            seen.add(m.start())
            out.append({"kind": kind, "value": m.group(0), "start": m.start()})
    return sorted(out, key=lambda x: x["start"])


# ---------------------------------------------------------------- HIBP

class Hibp:
    def __init__(self, config: PassRotateConfig, opener=None):
        self.config = config
        self.fixture = self._load_fixture(config.hibp_fixture_path)
        self.warnings: list = []
        self._opener = opener or urllib.request.urlopen
        self._cache: dict = {}

    @staticmethod
    def _load_fixture(path: str) -> dict:
        if not path:
            return {}
        try:
            data = json.loads(Path(path).expanduser().read_text())
            return {str(k).upper(): int(v) for k, v in data.items()}
        except (OSError, ValueError):
            return {}

    def count(self, pw: str) -> Optional[int]:
        full = sha1_hex_upper(pw)
        if full in self.fixture:
            return self.fixture[full]
        if full[:5] in self.fixture:
            return self.fixture[full[:5]]
        if self.fixture and not self.config.hibp_enabled:
            return 0
        if not self.config.hibp_enabled:
            return None
        prefix, suffix = full[:5], full[5:]
        if prefix not in self._cache:
            try:  # k-anonymity: only the 5-char SHA-1 prefix leaves the machine
                req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{prefix}",
                                             headers={"User-Agent": "hermes-pass-rotate", "Add-Padding": "true"})
                with self._opener(req, timeout=5) as r:
                    self._cache[prefix] = r.read().decode("utf-8", "replace")
            except Exception:  # fail open
                if "HIBP unreachable; breach check skipped" not in self.warnings:
                    self.warnings.append("HIBP unreachable; breach check skipped")
                self._cache[prefix] = None
        body = self._cache[prefix]
        if body is None:
            return None
        for line in body.splitlines():
            sfx, _, n = line.partition(":")
            if sfx.strip().upper() == suffix:
                try:
                    return int(n.strip())
                except ValueError:
                    return 1
        return 0


# ---------------------------------------------------------------- audit

def _age_days(ts: str) -> Optional[int]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).days
    except ValueError:
        try:
            return int((datetime.now(timezone.utc).timestamp() - float(ts)) // 86400)
        except ValueError:
            return None


def audit_vault(backend: VaultBackend, config: PassRotateConfig, vault: Optional[str] = None,
                include_healthy: bool = False, hibp: Optional[Hibp] = None,
                tool: Optional[PasswordTool] = None) -> dict:
    tool = tool or PasswordTool(config)
    hibp = hibp or Hibp(config)
    vault = vault or config.default_vault
    vaults = [vault] if vault else [v["name"] for v in backend.list_vaults()]
    key = os.urandom(32)  # per-audit HMAC key: reuse is detectable, hashes are not portable
    groups: dict = {}
    findings, healthy, errors, scanned = [], [], [], 0
    for vname in vaults:
        try:
            items = backend.list_items(vname)
        except Exception as exc:
            errors.append(f"{vname}: {exc}")
            continue
        for stub in items:
            if stub.item_type not in ("login", ""):
                continue
            try:
                item = backend.get_item(vname, stub.id)
            except Exception as exc:
                errors.append(f"{vname}/{stub.id}: {exc}")
                continue
            if not item.password:
                continue
            scanned += 1
            issues = []
            sc = tool.score(item.password)
            if sc["score"] < config.min_score:
                issues.append({"type": "weak", "severity": "high" if sc["score"] < 40 else "medium",
                               "score": sc["score"], "label": sc["label"]})
            digest = hmac.new(key, item.password.encode(), hashlib.sha256).hexdigest()
            groups.setdefault(digest, []).append((vname, item))
            n = hibp.count(item.password)
            if n:
                issues.append({"type": "breached", "severity": "critical", "count": n})
            age = _age_days(item.modified_at or item.created_at)
            if age is not None and age > config.stale_days:
                issues.append({"type": "stale", "severity": "low", "age_days": age})
            item_entry = {**item.meta(), "score": sc["score"], "issues": issues}
            (findings if issues else healthy).append(item_entry)
    index = {(e["vault"], e["id"]): e for e in findings + healthy}
    for members in groups.values():
        if len(members) < 2:
            continue
        ids = [f"{v}/{it.id}" for v, it in members]
        for v, it in members:
            entry = index.get((v, it.id))
            if entry is None:
                continue
            entry["issues"].append({"type": "reused", "severity": "high", "shared_with": [i for i in ids if i != f"{v}/{it.id}"]})
            if entry in healthy:
                healthy.remove(entry)
                findings.append(entry)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    for f in findings:
        f["severity"] = min((i["severity"] for i in f["issues"]), key=lambda s: order[s])
        f["playbook"] = _playbook_brief(f["urls"])
    findings.sort(key=lambda f: order[f["severity"]])
    summary = {"scanned": scanned, "findings": len(findings),
               **{t: sum(1 for f in findings for i in f["issues"] if i["type"] == t)
                  for t in ("weak", "reused", "breached", "stale")}}
    out = {"audited_at": iso_now(), "backend": backend.name, "vaults": vaults, "summary": summary,
           "findings": findings, "warnings": hibp.warnings + errors[:10]}
    if include_healthy:
        out["healthy"] = healthy
    return out


def _playbook_brief(urls: list) -> dict:
    pb = playbooks.for_url(urls[0] if urls else "")
    return {"service": pb["service"], "change_url": pb["change_url"], "kind": pb["kind"]}


# ---------------------------------------------------------------- leak scan

def _targets(target: str) -> list:
    p = Path(target).expanduser()
    if p.is_file():
        return [p]
    if p.is_dir():
        out = []
        for root, dirs, files in os.walk(p):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            out += [Path(root) / f for f in files]
        return out[:5000]
    return []


def scan_leaks(target: str, backend: Optional[VaultBackend] = None, config: Optional[PassRotateConfig] = None,
               vault: Optional[str] = None, mode: str = "auto") -> dict:
    """``target``: file, directory, ``git-diff[:path]`` or a literal snippet."""
    sources = []  # (label, text)
    if mode == "snippet" or (mode == "auto" and not target.startswith("git-diff") and not Path(target).expanduser().exists()):
        sources.append(("snippet", target))
    elif target.startswith("git-diff"):
        repo = target.partition(":")[2] or "."
        try:
            p = subprocess.run(["git", "-C", repo, "diff", "HEAD"], capture_output=True, text=True, timeout=30)
            sources.append(("git-diff", p.stdout))
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        for f in _targets(target):
            try:
                if f.stat().st_size > MAX_FILE:
                    continue
                sources.append((str(f), f.read_text(errors="ignore")))
            except OSError:
                continue
    fp_map = {}
    if backend is not None and config is not None:
        fp_map = _vault_fingerprints(backend, config, vault)
    hits = []
    for label, text in sources:
        for h in find_secrets(text):
            line = text.count("\n", 0, h["start"]) + 1
            fp = sha256_hex(h["value"])
            match = fp_map.get(fp)
            service = playbooks.service_for_secret_kind(h["kind"])
            pb = playbooks.for_service(service) if service else None
            hits.append({"source": label, "line": line, "kind": h["kind"], "redacted": mask_secret(h["value"]),
                         "fingerprint": fp[:12], "in_vault": bool(match), "vault_item": match,
                         "rotation_plan": {"change_url": pb["change_url"] if pb else "", "steps": pb["steps"] if pb else
                                           playbooks.load()["fallback"]["steps"]}})
    return {"scanned_sources": len(sources), "leaks": len(hits), "hits": hits}


def _vault_fingerprints(backend: VaultBackend, config: PassRotateConfig, vault: Optional[str]) -> dict:
    fps = {}
    try:
        vaults = [vault or config.default_vault] if (vault or config.default_vault) else [v["name"] for v in backend.list_vaults()]
        for v in vaults:
            for stub in backend.list_items(v):
                try:
                    it = backend.get_item(v, stub.id)
                except Exception:
                    continue
                if it.password:
                    fps[sha256_hex(it.password)] = {"vault": v, "id": it.id, "title": it.title}
                for val in it.extra_fields.values():
                    if len(val) >= 16:
                        fps.setdefault(sha256_hex(val), {"vault": v, "id": it.id, "title": it.title})
    except Exception:
        pass
    return fps
