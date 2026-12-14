"""PassRotateConfig: one dataclass for plugin settings, with env fallbacks for the passd bridge."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

BACKENDS = ("auto", "pass-cli", "pass-cli-local")


def _bool(value: Any, default: bool) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _num(value: Any, default: float, cast=float):
    try:
        return cast(value) if value not in (None, "") else default
    except (TypeError, ValueError):
        return default


def read_secret_env(name: str, env: Optional[Mapping[str, str]] = None) -> str:
    """Secret env lookup (Hermes Catalog Rule 11): ``agent.secret_scope.get_secret`` inside Hermes, an explicit
    ``env`` mapping when given, ``os.environ`` only when Hermes is not importable. Never reads .env files."""
    if env is not None:
        return str(env.get(name) or "")
    try:
        from agent.secret_scope import get_secret
    except ImportError:
        return str(os.environ.get(name) or "")
    try:
        return str(get_secret(name) or "")
    except Exception:  # unscoped / multiplex fail-closed: treat as unset
        return ""


def _choice(value: Any, allowed: tuple, default: str) -> str:
    v = str(value or "").strip().lower()
    return v if v in allowed else default


def _list(value: Any) -> list:
    if isinstance(value, str):
        value = [p for p in re.split(r"[,:;\n]", value) if p.strip()] if value.strip() else []
    return [str(v).strip() for v in (value or []) if str(v).strip()]


def default_state_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    env = os.environ if env is None else env
    try:  # public Hermes API: follows the active profile
        from plugins.plugin_storage import plugin_data_dir
        return plugin_data_dir("pass-rotate")
    except Exception:
        home = env.get("HERMES_HOME") or str(Path.home() / ".hermes")
        return Path(home).expanduser() / "plugin-data" / "pass-rotate"


@dataclass
class PassRotateConfig:
    backend: str = "auto"
    pass_cli_path: str = ""
    pass_cli_local_path: str = ""
    passd_data_dir: str = ""
    passd_socket: str = ""
    passd_admin_password: str = field(default="", repr=False)
    passd_agent_token: str = field(default="", repr=False)
    default_vault: str = ""
    hibp_enabled: bool = True
    hibp_fixture_path: str = ""
    min_score: float = 70.0
    password_length: int = 24
    cua_space: str = ""
    watch_tool_outputs: bool = True
    audit_reason_prefix: str = "Hermes pass-rotate"
    state_dir: str = ""
    stale_days: int = 365
    # --- v0.2.0
    encryption_mode: str = "auto"  # auto | age | aesgcm | none
    pii_egress_mode: str = "redact"  # off | warn | redact | pseudonymize
    pii_use_ner: bool = True
    pii_use_gliner: bool = False
    doc_guard_enabled: bool = True
    sensitive_doc_dirs: list = field(default_factory=list)
    doc_store_dir: str = ""
    gitleaks_enabled: bool = True
    audit_missing_totp: bool = True
    max_password_age_days: int = 180

    @classmethod
    def from_plugin_config(cls, cfg: Optional[Mapping[str, Any]] = None,
                           env: Optional[Mapping[str, str]] = None) -> "PassRotateConfig":
        cfg = dict(cfg or {})
        explicit_env = env  # None -> Hermes secret scope / os.environ
        env = os.environ if env is None else env

        def s(key: str, *env_keys: str, default: str = "") -> str:
            v = cfg.get(key)
            if v not in (None, ""):
                return str(v)
            for k in env_keys:
                v = read_secret_env(k, explicit_env)
                if v:
                    return v
            return default

        backend = s("backend", default="auto").strip().lower()
        if backend not in BACKENDS:
            backend = "auto"
        state = s("state_dir") or str(default_state_dir(env))
        return cls(
            backend=backend,
            pass_cli_path=s("pass_cli_path", "PASS_CLI_PATH"),
            pass_cli_local_path=s("pass_cli_local_path", "PASS_CLI_LOCAL_PATH"),
            passd_data_dir=s("passd_data_dir", "PASSD_DATA_DIR"),
            passd_socket=s("passd_socket", "PASSD_SOCKET"),
            passd_admin_password=s("passd_admin_password", "PASSD_MASTER_PASSWORD"),
            passd_agent_token=s("passd_agent_token", "PASSD_AGENT_TOKEN"),
            default_vault=s("default_vault"),
            hibp_enabled=_bool(cfg.get("hibp_enabled"), True),
            hibp_fixture_path=s("hibp_fixture_path"),
            min_score=_num(cfg.get("min_score"), 70.0),
            password_length=max(12, min(128, _num(cfg.get("password_length"), 24, int))),
            cua_space=s("cua_space"),
            watch_tool_outputs=_bool(cfg.get("watch_tool_outputs"), True),
            audit_reason_prefix=s("audit_reason_prefix", default="Hermes pass-rotate"),
            state_dir=state,
            stale_days=max(1, _num(cfg.get("stale_days"), 365, int)),
            encryption_mode=_choice(cfg.get("encryption_mode"), ("auto", "age", "aesgcm", "none"), "auto"),
            pii_egress_mode=_choice(cfg.get("pii_egress_mode"), ("off", "warn", "redact", "pseudonymize"), "redact"),
            pii_use_ner=_bool(cfg.get("pii_use_ner"), True),
            pii_use_gliner=_bool(cfg.get("pii_use_gliner"), False),
            doc_guard_enabled=_bool(cfg.get("doc_guard_enabled"), True),
            sensitive_doc_dirs=_list(cfg.get("sensitive_doc_dirs")),
            doc_store_dir=s("doc_store_dir"),
            gitleaks_enabled=_bool(cfg.get("gitleaks_enabled"), True),
            audit_missing_totp=_bool(cfg.get("audit_missing_totp"), True),
            max_password_age_days=max(1, _num(cfg.get("max_password_age_days"),
                                              _num(cfg.get("stale_days"), 180, int), int)),
        )

    @property
    def doc_store_path(self) -> Path:
        return Path(self.doc_store_dir).expanduser() if self.doc_store_dir else self.state_path / "docs"

    @property
    def state_path(self) -> Path:
        return Path(self.state_dir).expanduser()

    def reason(self, action: str) -> str:
        return f"{self.audit_reason_prefix}: {action}"[:300]

    def public_dict(self) -> dict:
        """Config for display: secrets reduced to booleans."""
        return {
            "backend": self.backend, "pass_cli_path": self.pass_cli_path,
            "pass_cli_local_path": self.pass_cli_local_path, "passd_data_dir": self.passd_data_dir,
            "passd_socket": self.passd_socket, "passd_admin_password_set": bool(self.passd_admin_password),
            "passd_agent_token_set": bool(self.passd_agent_token), "default_vault": self.default_vault,
            "hibp_enabled": self.hibp_enabled, "min_score": self.min_score,
            "password_length": self.password_length, "cua_space": self.cua_space,
            "watch_tool_outputs": self.watch_tool_outputs, "state_dir": self.state_dir,
            "encryption_mode": self.encryption_mode, "pii_egress_mode": self.pii_egress_mode,
            "pii_use_ner": self.pii_use_ner, "pii_use_gliner": self.pii_use_gliner,
            "doc_guard_enabled": self.doc_guard_enabled, "sensitive_doc_dirs": list(self.sensitive_doc_dirs),
            "doc_store_dir": self.doc_store_dir, "gitleaks_enabled": self.gitleaks_enabled,
            "audit_missing_totp": self.audit_missing_totp, "max_password_age_days": self.max_password_age_days,
        }
