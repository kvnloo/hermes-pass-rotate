"""`hermes pass-rotate doctor|audit|scan|status` - redacted summaries only."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from .auditor import audit_vault, scan_leaks
from .backends import build_backend, resolve_pass_cli, resolve_pass_cli_local
from .config import PassRotateConfig
from .rotator import RotationManager


def readiness(config: PassRotateConfig, backend=None) -> dict:
    backend = backend or build_backend(config)
    out = {"selected_backend": backend.name, "backend": backend.ready(),
           "pass-cli": {"ok": bool(resolve_pass_cli(config)), "path": resolve_pass_cli(config) or ""},
           "pass-cli-local": {"ok": bool(resolve_pass_cli_local(config))},
           "cua-driver": {"ok": bool(shutil.which("cua-driver"))},
           "cua-spaces": {"ok": bool(config.cua_space) or bool(shutil.which("cua-spaces"))},
           "chrome": {"ok": any(Path(p).exists() for p in (
               "/Applications/Google Chrome.app", "/usr/bin/google-chrome", "/usr/bin/chromium")) or bool(shutil.which("google-chrome"))}}
    sock = config.passd_socket or (str(Path(config.passd_data_dir) / "passd.sock") if config.passd_data_dir else "")
    out["passd"] = {"ok": bool(sock) and Path(sock).exists(), "socket": sock}
    return out


def _load_config() -> PassRotateConfig:
    cfg = {}
    try:
        from hermes_cli.config import load_config_readonly
        cfg = (((load_config_readonly().get("plugins") or {}).get("entries") or {}).get("pass-rotate") or {}).get("settings") or {}
    except Exception:
        pass
    return PassRotateConfig.from_plugin_config(cfg)


def register_cli(subparser) -> None:
    sub = subparser.add_subparsers(dest="pr_cmd")
    sub.add_parser("doctor", help="check pass-cli, passd, Cua and Chrome readiness")
    a = sub.add_parser("audit", help="audit the vault (metadata only)")
    a.add_argument("--vault", default=None)
    s = sub.add_parser("scan", help="scan a path or snippet for leaked keys")
    s.add_argument("target")
    sub.add_parser("status", help="list rotations")
    subparser.set_defaults(func=_handle)


def _handle(args) -> int:
    config = _load_config()
    backend = build_backend(config)
    cmd = getattr(args, "pr_cmd", None) or "doctor"
    if cmd == "doctor":
        data = {**readiness(config, backend), "config": config.public_dict()}
    elif cmd == "audit":
        data = audit_vault(backend, config, vault=args.vault)
    elif cmd == "scan":
        data = scan_leaks(args.target, backend, config)
    else:
        data = RotationManager(backend, config).status()
    print(json.dumps(data, indent=2))
    return 0
