"""Hermes plugin entry point for pass-rotate (stdlib-only; secrets never reach the model)."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from pass_rotate import auditor, cli, doc_guard, hooks, pii_phi, rotator  # noqa: E402
from pass_rotate.backends import build_backend  # noqa: E402
from pass_rotate.config import PassRotateConfig  # noqa: E402
from pass_rotate.login_backend import PassRotateLoginBackend  # noqa: E402
from pass_rotate.rotator import RotationError, RotationManager  # noqa: E402

TOOLSET = "pass-rotate"


def _schema(name, desc, props, required=()):
    return {"name": name, "description": desc,
            "parameters": {"type": "object", "properties": props, "required": list(required)}}


_S = {"type": "string"}
SCHEMAS = {
    "pass_audit_vault": _schema("pass_audit_vault",
        "Audit a Proton Pass vault for weak, reused, breached and stale logins. Returns metadata, severity and rotation playbooks only - never a password.",
        {"vault": _S, "include_healthy": {"type": "boolean"}}),
    "pass_scan_leaks": _schema("pass_scan_leaks",
        "Scan a file, directory, 'git-diff[:repo]' or text snippet for leaked API keys. Hits are redacted (prefix****suffix) and cross-matched against the vault by fingerprint.",
        {"target": _S, "vault": _S}, ["target"]),
    "pass_rotate_start": _schema("pass_rotate_start",
        "Stage a rotation: generates a new password (kind=password) and returns opaque handles. The new secret is never returned; fill it with browser_vault using handle_new.",
        {"vault": _S, "item": _S, "kind": {"type": "string", "enum": ["password", "api_key"]},
         "length": {"type": "integer"}, "reason": _S, "change_url": _S}, ["item"]),
    "pass_rotate_commit": _schema("pass_rotate_commit",
        "After the site change is verified, write the staged secret to the vault, verify by read-back, wipe staging and return a receipt. For api_key rotations set secret_source (clipboard, env:NAME or file:PATH).",
        {"rotation_id": _S, "confirmed": {"type": "boolean"}, "evidence": _S, "secret_source": _S},
        ["rotation_id", "confirmed"]),
    "pass_rotate_abort": _schema("pass_rotate_abort", "Abort a rotation and wipe its staged secret.",
        {"rotation_id": _S, "reason": _S}, ["rotation_id"]),
    "pass_rotate_status": _schema("pass_rotate_status",
        "Rotation list/detail plus readiness of pass-cli, pass-cli-local, passd, cua-driver, cua-spaces and Chrome.",
        {"rotation_id": _S}),
    "pass_scan_pii_phi": _schema("pass_scan_pii_phi",
        "Scan text, a file or a directory for PII / PHI / financial identifiers (checksum-verified SSN, cards, ABA, IBAN, NPI, DEA, MRN, seed phrases). Returns privacy tier, entity counts, redacted previews and handling advice - never raw values.",
        {"target": _S, "mode": {"type": "string", "enum": ["redact", "pseudonymize"]}, "use_ner": {"type": "boolean"}},
        ["target"]),
    "pass_seal_document": _schema("pass_seal_document",
        "Encrypt a sensitive financial, tax, medical, identity or legal document into the local private store. Returns an opaque doc:// handle and a sanitized receipt; the content never enters model context.",
        {"path": _S, "doc_class": {"type": "string", "enum": list(doc_guard.DOC_CLASSES)}, "note": _S,
         "delete_source": {"type": "boolean"}}, ["path", "doc_class"]),
}


class _Runtime:
    def __init__(self, ctx):
        self.ctx = ctx
        self._config = None
        self._backend = None
        self._manager = None

    @property
    def config(self) -> PassRotateConfig:
        if self._config is None:
            keys = list(PassRotateConfig().public_dict()) + ["passd_admin_password", "passd_agent_token",
                                                             "stale_days"]
            raw = {}
            for k in keys:
                try:
                    v = self.ctx.get_config(k, None)
                except Exception:
                    v = None
                if v is not None:
                    raw[k] = v
            self._config = PassRotateConfig.from_plugin_config(raw)
        return self._config

    @property
    def backend(self):
        if self._backend is None:
            self._backend = build_backend(self.config)
        return self._backend

    @property
    def manager(self) -> RotationManager:
        if self._manager is None:
            self._manager = RotationManager(self.backend, self.config)
        return self._manager


def _out(obj) -> str:
    return json.dumps(obj, default=str)


def _guard(rt, fn):
    def run(args, **_kw):
        try:
            return _out(fn(args or {}))
        except (RotationError, Exception) as exc:  # noqa: BLE001 - messages are scrubbed at the source
            return _out({"error": f"{exc.__class__.__name__}: {exc}"[:400]})
    return run


def register(ctx) -> None:
    rt = _Runtime(ctx)

    def audit(a):
        return auditor.audit_vault(rt.backend, rt.config, a.get("vault"), bool(a.get("include_healthy")))

    def scan(a):
        return auditor.scan_leaks(a["target"], rt.backend, rt.config, a.get("vault"))

    def pii_scan(a):
        return pii_phi.scan_pii_phi(a["target"], mode=a.get("mode", "redact"),
                                    use_ner=bool(a.get("use_ner", rt.config.pii_use_ner)),
                                    use_gliner=rt.config.pii_use_gliner)

    def seal(a):
        return doc_guard.seal_document(a["path"], a["doc_class"], rt.config, note=a.get("note", ""),
                                       delete_source=bool(a.get("delete_source")))

    def start(a):
        return rt.manager.start_rotation(a.get("vault") or "", a["item"], a.get("kind", "password"),
                                         a.get("length"), a.get("reason", ""), a.get("change_url", ""))

    def commit(a):
        r = rt.manager.commit_rotation(a["rotation_id"], bool(a.get("confirmed")), a.get("evidence", ""),
                                       a.get("secret_source", "staged"))
        lb = getattr(rt, "login_backend", None)
        if lb:
            lb.invalidate()
        return r

    def abort(a):
        return rt.manager.abort_rotation(a["rotation_id"], a.get("reason", ""))

    def status(a):
        data = rt.manager.status(a.get("rotation_id"))
        data["readiness"] = cli.readiness(rt.config, rt.backend)
        return data

    for name, fn in (("pass_audit_vault", audit), ("pass_scan_leaks", scan), ("pass_rotate_start", start),
                     ("pass_rotate_commit", commit), ("pass_rotate_abort", abort), ("pass_rotate_status", status),
                     ("pass_scan_pii_phi", pii_scan), ("pass_seal_document", seal)):
        ctx.register_tool(name=name, toolset=TOOLSET, schema=SCHEMAS[name], handler=_guard(rt, fn),
                          description=SCHEMAS[name]["description"], emoji="🔑")

    if hasattr(ctx, "register_redaction_patterns"):
        patterns = [r"ghp_[A-Za-z0-9]{30,}", r"github_pat_[A-Za-z0-9_]{40,}", r"sk-ant-[A-Za-z0-9_\-]{20,}",
                    r"sk-proj-[A-Za-z0-9_\-]{20,}", r"gsk_[A-Za-z0-9]{20,}", r"sk-or-v1-[A-Za-z0-9]{20,}",
                    r"AKIA[0-9A-Z]{16}", r"sk_live_[A-Za-z0-9]{16,}", r"acme_live_sk_[A-Za-z0-9]{12,}"]
        try:
            ctx.register_redaction_patterns(patterns)
            rotator.set_redaction_registrar(ctx.register_redaction_patterns)
        except Exception:
            pass

    ctx.register_hook("pre_tool_call", hooks.make_doc_boundary_hook(rt.config))
    ctx.register_hook("transform_tool_result", hooks.make_leak_watch_hook(rt.config))

    # Hermes accepts password-manager login backends only from bundled or catalog-installed plugins
    # (verified/official tier). A local install is rejected with a WARNING on every load, so this is
    # opt-in (PASS_ROTATE_LOGIN_BACKEND=1) for catalog installs.
    if os.environ.get("PASS_ROTATE_LOGIN_BACKEND") == "1":
        try:
            rt.login_backend = PassRotateLoginBackend(rt.backend, rt.manager, rt.config)
            ctx.register_login_backend(rt.login_backend)
        except Exception:
            pass

    ctx.register_cli_command("pass-rotate", "Audit and rotate Proton Pass credentials", cli.register_cli,
                             description="doctor | setup | audit | scan | pii-scan | seal | status")
    skill = HERE / "skills" / "pass-rotate" / "SKILL.md"
    if skill.exists():
        ctx.register_skill("pass-rotate", skill, "Audit and rotate credentials model-blind with Proton Pass")
