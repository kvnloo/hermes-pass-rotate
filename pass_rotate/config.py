"""PassRotateConfig: one dataclass for plugin settings, with env fallbacks for the passd bridge."""
from __future__ import annotations

import os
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

    @classmethod
    def from_plugin_config(cls, cfg: Optional[Mapping[str, Any]] = None,
                           env: Optional[Mapping[str, str]] = None) -> "PassRotateConfig":
        cfg = dict(cfg or {})
        env = os.environ if env is None else env

        def s(key: str, *env_keys: str, default: str = "") -> str:
            v = cfg.get(key)
            if v not in (None, ""):
                return str(v)
            for k in env_keys:
                if env.get(k):
                    return str(env[k])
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
        )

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
        }
