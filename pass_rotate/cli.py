"""`hermes pass-rotate doctor|setup|audit|scan|pii-scan|seal|status` - redacted summaries only."""
from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

from . import crypto, doc_guard, pii_phi
from .auditor import audit_vault, gitleaks_available, scan_leaks
from .backends import build_backend, resolve_pass_cli, resolve_pass_cli_local
from .config import PassRotateConfig
from .rotator import RotationManager

_CHROME_PATHS = ("/Applications/Google Chrome.app", "/usr/bin/google-chrome", "/usr/bin/chromium")


def _chrome_ok() -> bool:
    return any(Path(p).exists() for p in _CHROME_PATHS) or bool(shutil.which("google-chrome"))


def _module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def readiness(config: PassRotateConfig, backend=None) -> dict:
    backend = backend or build_backend(config)
    out = {"selected_backend": backend.name, "backend": backend.ready(),
           "pass-cli": {"ok": bool(resolve_pass_cli(config)), "path": resolve_pass_cli(config) or ""},
           "pass-cli-local": {"ok": bool(resolve_pass_cli_local(config))},
           "cua-driver": {"ok": bool(shutil.which("cua-driver"))},
           "cua-spaces": {"ok": bool(config.cua_space) or bool(shutil.which("cua-spaces"))},
           "chrome": {"ok": _chrome_ok()}}
    sock = config.passd_socket or (str(Path(config.passd_data_dir) / "passd.sock") if config.passd_data_dir else "")
    out["passd"] = {"ok": bool(sock) and Path(sock).exists(), "socket": sock}
    return out


def layers(config: PassRotateConfig, ready: dict) -> dict:
    """The six security layers, each with ``ok`` and a short ``detail``."""
    enc = crypto.status(config.state_path, config.encryption_mode)
    eng = pii_phi.engines()
    gl = gitleaks_available()
    return {
        "vault_backend": {"ok": bool(ready["backend"].get("ok")), "detail": ready["selected_backend"]},
        "staging_encryption": {"ok": enc["encrypted"], "detail": enc["selected"], **({"warning": enc["warning"]} if enc.get("warning") else {})},
        "secret_scanner": {"ok": True, "detail": "builtin" + ("+gitleaks" if gl and config.gitleaks_enabled else ""),
                           "gitleaks": bool(gl)},
        "pii_phi_engine": {"ok": True, "detail": "layer1-checksum" + ("+presidio" if eng["presidio"] and config.pii_use_ner else "")
                           + ("+gliner" if eng["gliner"] and config.pii_use_gliner else ""),
                           "egress_mode": config.pii_egress_mode, "presidio": eng["presidio"], "gliner": eng["gliner"]},
        "doc_guard": {"ok": config.doc_guard_enabled, "detail": "enabled" if config.doc_guard_enabled else "disabled",
                      "sensitive_doc_dirs": len(config.sensitive_doc_dirs)},
        "browser_cua": {"ok": ready["cua-driver"]["ok"] and ready["chrome"]["ok"],
                        "detail": f"cua-driver={ready['cua-driver']['ok']} cua-spaces={ready['cua-spaces']['ok']} chrome={ready['chrome']['ok']}"},
    }


def setup_report(config: PassRotateConfig, backend_choice: str = "", init_age_key: bool = False) -> dict:
    tools = {}
    for name in ("pass-cli", "pass-cli-local", "passd", "age", "age-keygen", "sops", "gitleaks", "cua-driver",
                 "cua-spaces", "llama-cli"):
        p = shutil.which(name)
        tools[name] = {"ok": bool(p), "path": p or ""}
    tools["pass-cli"] = {"ok": bool(resolve_pass_cli(config)), "path": resolve_pass_cli(config) or ""}
    tools["pass-cli-local"] = {"ok": bool(resolve_pass_cli_local(config)), "path": " ".join(resolve_pass_cli_local(config) or [])}
    tools["chrome"] = {"ok": _chrome_ok(), "path": ""}
    tools["presidio"] = {"ok": _module("presidio_analyzer"), "path": ""}
    tools["gliner"] = {"ok": _module("gliner"), "path": ""}
    age_key = None
    if init_age_key:
        try:
            age_key = crypto.init_age_key(config.state_path)
        except crypto.CryptoError as exc:
            age_key = {"error": str(exc)}
    chosen = backend_choice or ("pass-cli" if tools["pass-cli"]["ok"] else "pass-cli-local" if tools["pass-cli-local"]["ok"] else "auto")
    enc = crypto.status(config.state_path, config.encryption_mode)
    steps = []
    if not tools["pass-cli"]["ok"] and not tools["pass-cli-local"]["ok"]:
        steps.append("Install the official Proton Pass CLI (pass-cli) and run `pass-cli login`.")
    if not enc["available"]["age"] and not enc["available"]["aesgcm"]:
        steps.append("Install age (`brew install age`) or the `cryptography` package so staged secrets are encrypted.")
    elif enc["selected"] == "age" and not age_key and not (Path(config.state_path) / "keys" / "staging.agekey").exists():
        steps.append("Run `hermes pass-rotate setup --init-age-key` to create the X25519 staging identity.")
    if not tools["gitleaks"]["ok"]:
        steps.append("Optional: `brew install gitleaks` for faster, broader secret scanning.")
    if not config.sensitive_doc_dirs:
        steps.append("Set `sensitive_doc_dirs` (e.g. ~/Documents/Financials, ~/Documents/Medical) to enable the document guard on your folders.")
    if not (tools["cua-driver"]["ok"] and tools["chrome"]["ok"]):
        steps.append("Optional: install cua-driver and Chrome for model-blind browser rotation.")
    if not steps:
        steps.append("All layers are ready. Run `hermes pass-rotate audit`.")
    snippet = ("plugins:\n  entries:\n    pass-rotate:\n      settings:\n"
               f"        backend: {chosen}\n        encryption_mode: {config.encryption_mode}\n"
               f"        pii_egress_mode: {config.pii_egress_mode}\n        doc_guard_enabled: true\n"
               "        sensitive_doc_dirs:\n          - ~/Documents/Financials\n          - ~/Documents/Taxes\n"
               "          - ~/Documents/Medical\n"
               f"        gitleaks_enabled: {'true' if tools['gitleaks']['ok'] else 'false'}\n"
               "        audit_missing_totp: true\n        max_password_age_days: 180\n")
    return {"tools": tools, "encryption": enc, "age_key": age_key, "recommended_backend": chosen,
            "next_steps": steps, "config_snippet": snippet}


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
    sub.add_parser("doctor", help="report the 6 security layers and tool readiness")
    st = sub.add_parser("setup", help="onboarding wizard: probe tools, init age key, print config")
    st.add_argument("--backend", choices=("auto", "pass-cli", "pass-cli-local"), default="")
    st.add_argument("--init-age-key", action="store_true", dest="init_age_key")
    st.add_argument("--json", action="store_true", dest="as_json")
    a = sub.add_parser("audit", help="audit the vault (metadata only)")
    a.add_argument("--vault", default=None)
    s = sub.add_parser("scan", help="scan a path or snippet for leaked keys")
    s.add_argument("target")
    s.add_argument("--engine", choices=("auto", "builtin", "gitleaks"), default="auto")
    p = sub.add_parser("pii-scan", help="scan text/file/dir for PII, PHI and financial identifiers")
    p.add_argument("target")
    p.add_argument("--mode", choices=("redact", "pseudonymize"), default="redact")
    p.add_argument("--json", action="store_true", dest="as_json")
    z = sub.add_parser("seal", help="encrypt a sensitive document into the local store")
    z.add_argument("file")
    z.add_argument("--doc-class", required=True, choices=doc_guard.DOC_CLASSES, dest="doc_class")
    z.add_argument("--json", action="store_true", dest="as_json")
    sub.add_parser("status", help="list rotations")
    subparser.set_defaults(func=_handle)


def _print_setup(data: dict) -> None:
    print("pass-rotate setup")
    for name, t in data["tools"].items():
        print(f"  [{'x' if t['ok'] else ' '}] {name}" + (f"  {t['path']}" if t["path"] else ""))
    print(f"\nEncryption: {data['encryption']['selected']} (encrypted={data['encryption']['encrypted']})")
    if data["age_key"]:
        print(f"age key: {json.dumps(data['age_key'])}")
    print("\nNext steps:")
    for i, step in enumerate(data["next_steps"], 1):
        print(f"  {i}. {step}")
    print("\nconfig.yaml snippet:\n" + data["config_snippet"])


def _handle(args) -> int:
    config = _load_config()
    cmd = getattr(args, "pr_cmd", None) or "doctor"
    as_json = getattr(args, "as_json", False)
    if cmd == "setup":
        data = setup_report(config, args.backend, args.init_age_key)
        if as_json:
            print(json.dumps(data, indent=2))
        else:
            _print_setup(data)
        return 0
    if cmd == "pii-scan":
        data = pii_phi.scan_pii_phi(args.target, mode=args.mode, use_ner=config.pii_use_ner, use_gliner=config.pii_use_gliner)
        print(json.dumps(data, indent=2))
        return 0
    if cmd == "seal":
        try:
            data = doc_guard.seal_document(args.file, args.doc_class, config)
        except (doc_guard.DocGuardError, crypto.CryptoError, OSError) as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 1
        print(json.dumps(data, indent=2))
        return 0
    backend = build_backend(config)
    if cmd == "doctor":
        ready = readiness(config, backend)
        data = {**ready, "layers": layers(config, ready), "config": config.public_dict()}
    elif cmd == "audit":
        data = audit_vault(backend, config, vault=args.vault)
    elif cmd == "scan":
        data = scan_leaks(args.target, backend, config, engine=args.engine)
    else:
        data = RotationManager(backend, config).status()
    print(json.dumps(data, indent=2))
    return 0
