"""RotationManager: stage -> (human/browser changes the site) -> commit. Secrets never leave Python."""
from __future__ import annotations

import json
import os
import re
import secrets as _secrets
import subprocess
from pathlib import Path
from typing import Optional

from . import crypto, playbooks
from .backends import BackendError, PasswordTool, VaultBackend
from .config import PassRotateConfig, read_secret_env
from .util import (atomic_write, atomic_write_json, ensure_private_dir, iso_now, normalize_origin, scrub,
                   sha256_hex)

_ID_RX = re.compile(r"^rot_[0-9a-f]{16}$")
_redaction_registrar = None  # set by the plugin entry point when ctx.register_redaction_patterns exists


def set_redaction_registrar(fn) -> None:
    global _redaction_registrar
    _redaction_registrar = fn


class RotationError(RuntimeError):
    pass


class RotationManager:
    def __init__(self, backend: VaultBackend, config: PassRotateConfig, tool: Optional[PasswordTool] = None):
        self.backend, self.config = backend, config
        self.tool = tool or PasswordTool(config)
        self.dir = ensure_private_dir(config.state_path)
        self.ledger = self.dir / "rotations.jsonl"
        self.superseded_path = self.dir / "superseded.json"
        self.staging_info: dict = {}

    # ------------------------------------------------------------ paths / io
    def _meta_path(self, rid: str) -> Path:
        if not _ID_RX.match(rid or ""):
            raise RotationError("invalid rotation id")
        return self.dir / f"{rid}.json"

    def _secret_path(self, rid: str) -> Path:
        self._meta_path(rid)
        return self.dir / f"{rid}.secret"

    def get_rotation(self, rid: str) -> dict:
        try:
            return json.loads(self._meta_path(rid).read_text())
        except (OSError, ValueError):
            raise RotationError(f"unknown rotation {rid}") from None

    # ------------------------------------------------------------ encrypted staging
    def _aad(self, rid: str) -> str:
        return f"rotation:{rid}"

    def _write_secret(self, rid: str, value: str) -> None:
        blob, info = crypto.seal_bytes(value.encode("utf-8"), self._aad(rid), self.config.state_path,
                                       self.config.encryption_mode)
        atomic_write(self._secret_path(rid), blob)
        self.staging_info = info

    def _read_secret(self, rid: str) -> str:
        raw = self._secret_path(rid).read_bytes()
        if crypto.parse_envelope(raw) is None:  # legacy plaintext staging file (pre-0.2.0)
            return raw.decode("utf-8")
        return crypto.unseal_bytes(raw, self._aad(rid), self.config.state_path).decode("utf-8")

    def _save(self, meta: dict) -> None:
        atomic_write_json(self._meta_path(meta["rotation_id"]), meta)

    def _audit(self, event: str, meta: dict, **extra) -> None:
        row = {"ts": iso_now(), "event": event, "rotation_id": meta["rotation_id"], "vault": meta["vault"],
               "item_id": meta["item_id"], "kind": meta["kind"], "origin": meta.get("origin", ""), **extra}
        ensure_private_dir(self.ledger.parent)
        fd = os.open(self.ledger, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")

    def _register_redaction(self, secret: str) -> None:
        if _redaction_registrar and secret:
            try:
                _redaction_registrar([re.escape(secret)])
            except Exception:
                pass

    # ------------------------------------------------------------ superseded (passd has no update)
    def superseded(self) -> set:
        try:
            return set(json.loads(self.superseded_path.read_text()))
        except (OSError, ValueError):
            return set()

    def _mark_superseded(self, vault: str, item_id: str) -> None:
        cur = self.superseded()
        cur.add(f"{vault}/{item_id}")
        atomic_write_json(self.superseded_path, sorted(cur))

    # ------------------------------------------------------------ lifecycle
    def start_rotation(self, vault: str, item: str, kind: str = "password", length: Optional[int] = None,
                       reason: str = "", change_url: str = "") -> dict:
        if kind not in ("password", "api_key"):
            raise RotationError("kind must be 'password' or 'api_key'")
        vault = vault or self.config.default_vault
        if not vault:
            raise RotationError("vault is required")
        cur = self.backend.get_item(vault, item)
        origin = normalize_origin(cur.urls[0]) if cur.urls else ""
        pb = playbooks.for_url(cur.urls[0] if cur.urls else "")
        rid = "rot_" + _secrets.token_hex(8)
        old_score = self.tool.score(cur.password)["score"] if cur.password else 0.0
        meta = {"rotation_id": rid, "vault": vault, "item_id": item, "title": cur.title, "kind": kind,
                "origin": origin, "change_url": change_url or pb["change_url"], "reason": reason[:200],
                "old_score": old_score, "old_digest": sha256_hex(cur.password)[:16] if cur.password else "",
                "created_at": iso_now(), "service": pb["service"]}
        steps = list(pb["steps"])
        if kind == "password":
            new = self.tool.generate(length or self.config.password_length)
            self._write_secret(rid, new)
            self._register_redaction(new)
            meta.update(status="staged", new_score=self.tool.score(new)["score"], new_digest=sha256_hex(new)[:16])
        else:
            meta.update(status="awaiting_secret", new_score=None)
        self._save(meta)
        self._audit("start", meta, status=meta["status"])
        return {"rotation_id": rid, "handle_current": f"passrotate:{vault}/{item}",
                "handle_new": f"passrotate:next/{rid}" if kind == "password" else None,
                "origin": origin, "change_url": meta["change_url"], "old_score": old_score,
                "new_score": meta["new_score"], "status": meta["status"], "workflow_steps": steps,
                "staging_encrypted": bool(self.staging_info.get("encrypted")) if kind == "password" else None,
                "staging_alg": self.staging_info.get("alg") if kind == "password" else None}

    def resolve_staged_secret(self, rid: str) -> str:
        """Python-only. Used by the login backend; never by a tool handler's return value."""
        meta = self.get_rotation(rid)
        if meta["status"] not in ("staged", "commit_failed"):
            raise RotationError("no staged secret")
        try:
            return self._read_secret(rid)
        except (OSError, crypto.CryptoError):
            raise RotationError("staged secret missing or unreadable") from None

    def stage_external_secret(self, rid: str, source: str) -> None:
        """Pull a secret from env:NAME / file:PATH / clipboard into 0600 staging without exposing it."""
        value = self._read_source(source)
        if not value:
            raise RotationError("secret source was empty")
        self._write_secret(rid, value)
        self._register_redaction(value)
        meta = self.get_rotation(rid)
        meta.update(status="staged", new_digest=sha256_hex(value)[:16], new_score=self.tool.score(value)["score"])
        self._save(meta)

    def _read_source(self, source: str) -> str:
        if source.startswith("env:"):
            return read_secret_env(source[4:]).strip()
        if source.startswith("file:"):
            try:
                return Path(source[5:]).expanduser().read_text().strip()
            except OSError:
                raise RotationError("could not read secret file") from None
        if source == "clipboard":
            try:
                return subprocess.run(["pbpaste"], capture_output=True, text=True, timeout=5).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                raise RotationError("clipboard unavailable") from None
        raise RotationError("secret_source must be staged, clipboard, env:NAME or file:PATH")

    def commit_rotation(self, rid: str, confirmed: bool = False, evidence: str = "",
                        secret_source: str = "staged") -> dict:
        meta = self.get_rotation(rid)
        if not confirmed:
            raise RotationError("commit requires confirmed=true after the site change is verified")
        if meta["status"] in ("committed", "aborted"):
            raise RotationError(f"rotation already {meta['status']}")
        if secret_source != "staged":
            self.stage_external_secret(rid, secret_source)
            meta = self.get_rotation(rid)
        secret = self.resolve_staged_secret(rid)
        try:
            new_id = self.backend.update_password(meta["vault"], meta["item_id"], secret,
                                                  self.config.reason(f"rotate {meta['title'] or meta['item_id']}"))
            back = self.backend.get_item(meta["vault"], new_id)
            if sha256_hex(back.password)[:16] != sha256_hex(secret)[:16]:
                raise BackendError("read-back digest mismatch")
        except Exception as exc:
            meta.update(status="commit_failed", error=scrub(str(exc), [secret])[:300])
            self._save(meta)
            self._audit("commit_failed", meta, error=meta["error"])
            raise RotationError("commit failed; secret stays staged: " + meta["error"]) from None
        new_score = self.tool.score(secret)["score"]
        if new_id != meta["item_id"]:
            self._mark_superseded(meta["vault"], meta["item_id"])
        wiped = crypto.secure_wipe(self._secret_path(rid))
        meta.update(status="committed", committed_at=iso_now(), new_item_id=new_id, new_score=new_score,
                    evidence=scrub(evidence, [secret])[:300])
        self._save(meta)
        self._audit("commit", meta, new_item_id=new_id, old_score=meta["old_score"], new_score=new_score,
                    secret_wiped=wiped, evidence=meta["evidence"])
        return {"rotation_id": rid, "status": "committed", "vault": meta["vault"], "item_id": meta["item_id"],
                "new_item_id": new_id, "old_score": meta["old_score"], "new_score": new_score,
                "verified": True, "secret_wiped": wiped, "committed_at": meta["committed_at"],
                "superseded_old_item": new_id != meta["item_id"]}

    def abort_rotation(self, rid: str, reason: str = "") -> dict:
        meta = self.get_rotation(rid)
        if meta["status"] == "committed":
            raise RotationError("already committed")
        wiped = crypto.secure_wipe(self._secret_path(rid))
        meta.update(status="aborted", aborted_at=iso_now())
        self._save(meta)
        self._audit("abort", meta, reason=reason[:200], secret_wiped=wiped)
        return {"rotation_id": rid, "status": "aborted", "secret_wiped": wiped}

    def status(self, rid: Optional[str] = None) -> dict:
        if rid:
            return {"rotation": self._public(self.get_rotation(rid))}
        rows = []
        for p in sorted(self.dir.glob("rot_*.json")):
            try:
                rows.append(self._public(json.loads(p.read_text())))
            except (OSError, ValueError):
                continue
        return {"rotations": rows, "count": len(rows)}

    @staticmethod
    def _public(meta: dict) -> dict:
        keys = ("rotation_id", "vault", "item_id", "title", "kind", "origin", "status", "old_score", "new_score",
                "created_at", "committed_at", "new_item_id", "service", "change_url", "error")
        return {k: meta[k] for k in keys if k in meta}
