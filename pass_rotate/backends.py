"""Vault backends. Secrets live only in Python objects / child env / 0600 temp files - never in errors."""
from __future__ import annotations

import json
import math
import os
import re
import secrets as _secrets
import shutil
import socket
import string
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .config import PassRotateConfig
from .util import atomic_write, scrub, wipe_file

KNOWN_PASS_CLI = Path.home() / ".local" / "bin" / "pass-cli"
KNOWN_LOCAL = Path.home() / "workspace/repos/pass-cli/selfhosted/pass_cli_local.py"


class BackendError(RuntimeError):
    """Always carries scrubbed, secret-free text."""


@dataclass
class VaultItem:
    id: str
    vault: str
    title: str = ""
    item_type: str = "login"
    username: str = ""
    email: str = ""
    urls: list = field(default_factory=list)
    note: str = field(default="", repr=False)
    extra_fields: dict = field(default_factory=dict, repr=False)
    created_at: str = ""
    modified_at: str = ""
    password: str = field(default="", repr=False)
    has_totp: bool = False
    last_use_at: str = ""

    def meta(self) -> dict:
        """Metadata only - no password, note or extra field values."""
        return {"id": self.id, "vault": self.vault, "title": self.title, "type": self.item_type,
                "username": self.username or self.email, "urls": list(self.urls),
                "created_at": self.created_at, "modified_at": self.modified_at, "has_totp": self.has_totp,
                "last_use_at": self.last_use_at}


# ---------------------------------------------------------------- password tool

_SYMBOLS = "!@#$%^&*-_=+?"


def _fallback_generate(length: int) -> str:
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits, _SYMBOLS]
    chars = [_secrets.choice(p) for p in pools]
    allc = "".join(pools)
    chars += [_secrets.choice(allc) for _ in range(max(length, 12) - len(chars))]
    _secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def fallback_score(pw: str) -> dict:
    """Deterministic entropy-based 0-100 score with common-pattern penalties."""
    if not pw:
        return {"score": 0.0, "label": "Vulnerable", "source": "builtin", "penalties": ["empty"]}
    pool = 0
    for rx, n in ((r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^A-Za-z0-9]", 32)):
        if re.search(rx, pw):
            pool += n
    bits = len(pw) * math.log2(max(pool, 2))
    penalties = []
    uniq = len(set(pw))
    if uniq <= max(2, len(pw) // 4):
        bits *= 0.4
        penalties.append("repetitive")
    if re.search(r"(?i)(password|qwerty|letmein|admin|welcome|123456|abc123|iloveyou)", pw):
        bits *= 0.35
        penalties.append("common_word")
    if re.fullmatch(r"[A-Za-z]+\d{0,4}[!@#$%^&*]?", pw) and len(pw) < 12:
        bits *= 0.7
        penalties.append("simple_pattern")
    score = max(0.0, min(100.0, bits / 1.1))
    label = ("Vulnerable" if score < 40 else "Weak" if score < 70 else "Strong")
    return {"score": round(score, 1), "label": label, "source": "builtin", "penalties": penalties}


class PasswordTool:
    """Offline score/generate via the real ``pass-cli password`` commands, with a pure-Python fallback."""

    def __init__(self, config: PassRotateConfig, use_binary: bool = True):
        self.config = config
        self.binary = resolve_pass_cli(config) if use_binary else None

    def _env(self) -> dict:
        env = dict(os.environ)
        env.update({"PROTON_PASS_DISABLE_TELEMETRY": "1", "PROTON_PASS_NO_UPDATE_CHECK": "1",
                    "PROTON_PASS_AGENT_REASON": self.config.reason("password check")})
        return env

    def score(self, pw: str) -> dict:
        if self.binary:
            try:  # argv exposure is inherent to `pass-cli password score <pw>`; documented in README
                p = subprocess.run([self.binary, "password", "score", pw, "--output", "json"], env=self._env(),
                                   capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
                if p.returncode == 0:
                    data = json.loads(p.stdout)
                    return {"score": float(data.get("numeric_score", 0.0)),
                            "label": str(data.get("password_score", "")), "source": "pass-cli",
                            "penalties": [str(x) for x in (data.get("penalties") or [])][:10]}
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        return fallback_score(pw)

    def generate(self, length: int = 24) -> str:
        length = max(12, min(128, int(length)))
        if self.binary:
            try:
                p = subprocess.run([self.binary, "password", "generate", "random", "--length", str(length),
                                    "--numbers", "true", "--uppercase", "true", "--symbols", "true"],
                                   env=self._env(), capture_output=True, text=True, timeout=20,
                                   stdin=subprocess.DEVNULL)
                out = p.stdout.strip()
                if p.returncode == 0 and len(out) >= 12 and "\n" not in out:
                    return out
            except (OSError, subprocess.SubprocessError):
                pass
        return _fallback_generate(length)


# ---------------------------------------------------------------- resolution

def resolve_pass_cli(config: PassRotateConfig) -> Optional[str]:
    for cand in (config.pass_cli_path, shutil.which("pass-cli") or "", str(KNOWN_PASS_CLI)):
        if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def resolve_pass_cli_local(config: PassRotateConfig) -> Optional[list]:
    """argv prefix for pass-cli-local (``python file.py`` for a .py path)."""
    for cand in (config.pass_cli_local_path, shutil.which("pass-cli-local") or "", str(KNOWN_LOCAL)):
        if cand and Path(cand).is_file():
            return [sys.executable, cand] if cand.endswith(".py") else [cand]
    return None


def _passd_socket_path(config: PassRotateConfig) -> str:
    if config.passd_socket:
        return config.passd_socket
    if config.passd_data_dir:
        return str(Path(config.passd_data_dir).expanduser() / "passd.sock")
    return ""


def _pass_cli_logged_in(binary: str, config: PassRotateConfig) -> bool:
    try:
        env = dict(os.environ, PROTON_PASS_DISABLE_TELEMETRY="1", PROTON_PASS_NO_UPDATE_CHECK="1")
        p = subprocess.run([binary, "vault", "list", "--output", "json"], env=env, capture_output=True,
                           text=True, timeout=15, stdin=subprocess.DEVNULL)
        return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _first(*vals):
    for v in vals:
        if v:
            return v
    return ""


# ---------------------------------------------------------------- base

class VaultBackend:
    name = "base"
    updates_in_place = True

    def ready(self) -> dict:
        raise NotImplementedError

    def list_vaults(self) -> list:
        raise NotImplementedError

    def list_items(self, vault: str) -> list:
        raise NotImplementedError

    def get_item(self, vault: str, item_id: str) -> VaultItem:
        raise NotImplementedError

    def update_password(self, vault: str, item_id: str, new_password: str, reason: str = "") -> str:
        """Returns the id of the item that now holds the new password."""
        raise NotImplementedError

    def totp(self, vault: str, item_id: str) -> Optional[str]:
        return None


def _run(argv: list, env: dict, timeout: float, secret_values=(), label: str = "command") -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise BackendError(f"{label} timed out") from None
    except OSError as exc:
        raise BackendError(scrub(f"{label} could not start: {exc.__class__.__name__}", list(secret_values))) from None


def _err_text(p: subprocess.CompletedProcess, secret_values) -> str:
    lines = [ln for ln in (p.stderr or "").splitlines() if ln.strip() and "session" not in ln.lower()]
    return scrub(" ".join(lines)[:300] or f"exit {p.returncode}", list(secret_values))


# ---------------------------------------------------------------- upstream

class UpstreamPassCliBackend(VaultBackend):
    name = "pass-cli"
    updates_in_place = True

    def __init__(self, config: PassRotateConfig, binary: Optional[str] = None):
        self.config = config
        self.binary = binary or resolve_pass_cli(config)

    def _env(self, action: str) -> dict:
        env = dict(os.environ)
        env["PROTON_PASS_AGENT_REASON"] = self.config.reason(action)
        env["PROTON_PASS_DISABLE_TELEMETRY"] = "1"
        env["PROTON_PASS_NO_UPDATE_CHECK"] = "1"
        if os.environ.get("PROTON_PASS_SESSION_DIR"):
            env["PROTON_PASS_SESSION_DIR"] = os.environ["PROTON_PASS_SESSION_DIR"]
        return env

    def _json(self, args: list, action: str, secret_values=()) -> Any:
        if not self.binary:
            raise BackendError("pass-cli not found")
        p = _run([self.binary, *args], self._env(action), 60, secret_values, "pass-cli")
        if p.returncode != 0:
            raise BackendError(f"pass-cli {args[0]} {args[1] if len(args) > 1 else ''} failed: "
                               + _err_text(p, secret_values))
        try:
            return json.loads(p.stdout or "null")
        except ValueError:
            raise BackendError("pass-cli returned non-JSON output") from None

    def ready(self) -> dict:
        if not self.binary:
            return {"ok": False, "detail": "pass-cli not installed"}
        ok = _pass_cli_logged_in(self.binary, self.config)
        return {"ok": ok, "detail": "logged in" if ok else "not logged in (run `pass-cli login`)", "path": self.binary}

    def list_vaults(self) -> list:
        data = self._json(["vault", "list", "--output", "json"], "list vaults")
        return [{"name": v.get("name", ""), "id": v.get("vault_id") or v.get("share_id", "")}
                for v in (data or {}).get("vaults", []) if isinstance(v, dict)]

    def list_items(self, vault: str) -> list:
        data = self._json(["item", "list", "--vault-name", vault, "--output", "json"], "list items")
        out = []
        for it in (data or {}).get("items", []):
            if not isinstance(it, dict):
                continue
            out.append(VaultItem(id=str(it.get("id", "")), vault=vault, title=str(it.get("title", "")),
                                 item_type=str(it.get("item_type", "login")),
                                 created_at=str(it.get("create_time", "")), modified_at=str(it.get("modify_time", ""))))
        return out

    def get_item(self, vault: str, item_id: str) -> VaultItem:
        d = self._json(["item", "view", "--vault-name", vault, "--item-id", item_id, "--output", "json"],
                       "read item")
        d = (d or {}).get("item", d) or {}
        content = d.get("content") or {}
        login = ((content.get("content") or {}).get("Login")) or {}
        extras = {}
        for f in content.get("extra_fields") or []:
            if isinstance(f, dict) and f.get("name"):
                val = f.get("content")
                if isinstance(val, dict):
                    val = next(iter(val.values()), "")
                extras[str(f["name"])] = str(val or "")
        return VaultItem(id=str(d.get("id", item_id)), vault=vault, title=str(content.get("title", "")),
                         username=str(login.get("username") or ""), email=str(login.get("email") or ""),
                         urls=[str(u) for u in (login.get("urls") or [])], note=str(content.get("note") or ""),
                         extra_fields=extras, created_at=str(d.get("create_time", "")),
                         modified_at=str(d.get("modify_time", "")), password=str(login.get("password") or ""),
                         has_totp=bool(login.get("totp_uri")), last_use_at=str(d.get("last_use_time") or ""))

    def update_password(self, vault: str, item_id: str, new_password: str, reason: str = "") -> str:
        # `--field password=NEW` puts the value in argv (briefly visible to local `ps`): inherent to pass-cli.
        self._update(vault, item_id, new_password, reason)
        return item_id

    def _update(self, vault: str, item_id: str, new_password: str, reason: str) -> None:
        if not self.binary:
            raise BackendError("pass-cli not found")
        p = _run([self.binary, "item", "update", "--vault-name", vault, "--item-id", item_id,
                  "--field", f"password={new_password}"], self._env(reason or "rotate password"), 60,
                 [new_password], "pass-cli")
        if p.returncode != 0:
            raise BackendError("pass-cli item update failed: " + _err_text(p, [new_password]))

    def totp(self, vault: str, item_id: str) -> Optional[str]:
        if not self.binary:
            return None
        p = _run([self.binary, "item", "totp", "--vault-name", vault, "--item-id", item_id, "--output", "json"],
                 self._env("read totp"), 30, (), "pass-cli")
        if p.returncode != 0:
            return None
        try:
            d = json.loads(p.stdout)
            return str(d.get("totp") or d.get("code") or "") or None
        except (ValueError, AttributeError):
            m = re.search(r"\b\d{6,8}\b", p.stdout or "")
            return m.group(0) if m else None


# ---------------------------------------------------------------- passd / pass-cli-local

class PassdLocalBackend(VaultBackend):
    """Kevin's self-hosted fork. passd v0.3.1 has no item update: a commit writes a NEW item and the old
    id is recorded as superseded (see ``superseded.json`` in the state dir)."""
    name = "pass-cli-local"
    updates_in_place = False

    def __init__(self, config: PassRotateConfig, argv_prefix: Optional[list] = None):
        self.config = config
        self.argv = argv_prefix or resolve_pass_cli_local(config)

    def _env(self, action: str) -> dict:
        env = dict(os.environ)
        c = self.config
        if c.passd_data_dir:
            env["PASSD_DATA_DIR"] = str(Path(c.passd_data_dir).expanduser())
        if c.passd_socket:
            env["PASSD_SOCKET"] = c.passd_socket
        if c.passd_admin_password:
            env["PASSD_MASTER_PASSWORD"] = c.passd_admin_password
        if c.passd_agent_token:
            env["PASSD_AGENT_TOKEN"] = c.passd_agent_token
            env["PASSD_AGENT_REASON"] = c.reason(action)
        return env

    def _secret_values(self) -> list:
        return [self.config.passd_admin_password, self.config.passd_agent_token]

    def _json(self, args: list, action: str, extra_secrets=()) -> Any:
        if not self.argv:
            raise BackendError("pass-cli-local not found")
        sv = self._secret_values() + list(extra_secrets)
        p = _run([*self.argv, *args], self._env(action), 60, sv, "pass-cli-local")
        if p.returncode != 0:
            raise BackendError(f"pass-cli-local {args[0]} {args[1] if len(args) > 1 else ''} failed: "
                               + _err_text(p, sv))
        try:
            return json.loads(p.stdout or "null")
        except ValueError:
            raise BackendError("pass-cli-local returned non-JSON output") from None

    def ready(self) -> dict:
        if not self.argv:
            return {"ok": False, "detail": "pass-cli-local not found"}
        sock = _passd_socket_path(self.config)
        if sock:
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(1.0)
            try:
                s.connect(sock)
                return {"ok": True, "detail": "passd socket reachable", "socket": sock}
            except OSError:
                return {"ok": False, "detail": "passd socket not reachable", "socket": sock}
            finally:
                s.close()
        return {"ok": True, "detail": "adapter found; passd location from environment"}

    def list_vaults(self) -> list:
        data = self._json(["vault", "list"], "list vaults")
        return [{"name": v.get("name", ""), "id": v.get("id", "")} for v in (data or []) if isinstance(v, dict)]

    def list_items(self, vault: str) -> list:
        data = self._json(["item", "list", vault], "list items")
        return [VaultItem(id=str(i.get("id", "")), vault=vault, title=str(i.get("title", "")),
                          item_type=str(i.get("type", "login")), urls=[str(u) for u in (i.get("urls") or [])])
                for i in (data or []) if isinstance(i, dict)]

    def get_item(self, vault: str, item_id: str) -> VaultItem:
        d = self._json(["item", "view", f"pass://{vault}/{item_id}"], "read item") or {}
        f = d.get("fields") or {}
        extras = {k: str(v) for k, v in f.items() if k not in ("password", "username", "email", "totp")}
        return VaultItem(id=item_id, vault=vault, title=str(d.get("title", "")), item_type=str(d.get("type", "login")),
                         username=str(f.get("username") or ""), email=str(f.get("email") or ""),
                         urls=[str(u) for u in (d.get("urls") or [])], note=str(d.get("note") or ""),
                         extra_fields=extras, password=str(f.get("password") or ""), has_totp=bool(f.get("totp")))

    def update_password(self, vault: str, item_id: str, new_password: str, reason: str = "") -> str:
        old = self.get_item(vault, item_id)
        fd, tmp = tempfile.mkstemp(prefix="pw.", suffix=".tmp")
        tmp_path = Path(tmp)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(new_password)
            args = ["item", "put-login", "--vault", vault, "--title", old.title or item_id,
                    "--password-file", str(tmp_path)]
            if old.username:
                args += ["--username", old.username]
            if old.email:
                args += ["--email", old.email]
            for u in old.urls:
                args += ["--url", u]
            if old.note:
                args += ["--note", old.note]
            for k, v in old.extra_fields.items():
                args += ["--field", f"{k}={v}"]
            # put-login echoes the new item (with the password) on stdout: parse here, never forward.
            out = self._json(args, reason or "rotate password", [new_password, old.password])
        finally:
            wipe_file(tmp_path)
        new_id = str((out or {}).get("id") or "") if isinstance(out, dict) else ""
        if not new_id:
            raise BackendError("pass-cli-local did not return the new item id")
        return new_id


# ---------------------------------------------------------------- selection

def build_backend(config: PassRotateConfig, environ: Optional[dict] = None) -> VaultBackend:
    env = os.environ if environ is None else environ
    choice = config.backend
    if choice == "pass-cli":
        return UpstreamPassCliBackend(config)
    if choice == "pass-cli-local":
        return PassdLocalBackend(config)
    upstream_bin = resolve_pass_cli(config)
    local_hint = bool(config.passd_socket or config.passd_data_dir or env.get("PASSD_DATA_DIR") or env.get("PASSD_SOCKET"))
    sock = _passd_socket_path(config)
    local_ready = bool(sock and Path(sock).exists()) or local_hint
    if local_ready and resolve_pass_cli_local(config) and not (upstream_bin and _pass_cli_logged_in(upstream_bin, config)):
        return PassdLocalBackend(config)
    return UpstreamPassCliBackend(config, upstream_bin)
