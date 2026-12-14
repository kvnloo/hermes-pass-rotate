"""Hermes hooks: ``transform_tool_result`` egress watch (secrets + PII/PHI) and ``pre_tool_call`` document guard.

Both fail open and never approve anything: the doc guard only blocks, the result hook only warns/redacts.
"""
from __future__ import annotations

import json

from .auditor import find_secrets
from .config import PassRotateConfig
from .doc_guard import make_doc_boundary_hook  # noqa: F401  (re-exported)
from .pii_phi import MAX_FILE, sanitize_egress
from .util import mask_secret

_OWN_TOOLS = {"pass_audit_vault", "pass_scan_leaks", "pass_rotate_start", "pass_rotate_commit",
              "pass_rotate_abort", "pass_rotate_status", "pass_scan_pii_phi", "pass_seal_document"}


def make_leak_watch_hook(config: PassRotateConfig):
    def hook(tool_name: str = "", args=None, result=None, **_):
        try:
            if tool_name in _OWN_TOOLS or not isinstance(result, str):
                return None
            try:
                parsed = json.loads(result)
                if isinstance(parsed, dict) and set(parsed) <= {"error"}:
                    return None
            except ValueError:
                pass
            text, notices = result, []
            if config.pii_egress_mode != "off" and len(text) <= MAX_FILE:
                clean, meta = sanitize_egress(text, mode="pseudonymize" if config.pii_egress_mode == "pseudonymize"
                                              else "redact", high_confidence_only=True)
                if meta:
                    kinds = ", ".join(f"{m['kind']} x{m['count']}" for m in meta)
                    if config.pii_egress_mode == "warn":
                        notices.append(f"[pass-rotate] Checksum-verified PII/PHI detected in this output ({kinds}). "
                                       f"Do not repeat it; keep regulated data in the private zone "
                                       f"(pass_scan_pii_phi / pass_seal_document).")
                    else:
                        text = clean
                        notices.append(f"[pass-rotate] Redacted PII/PHI before it reached the model ({kinds}).")
            if config.watch_tool_outputs:
                hits = find_secrets(result)
                if hits:
                    kinds = sorted({h["kind"] for h in hits})
                    shown = ", ".join(f"{h['kind']} {mask_secret(h['value'])}" for h in hits[:5])
                    notices.append(f"[pass-rotate] A live-looking credential ({shown}) appeared in this tool output. "
                                   f"Treat it as exposed: do not repeat it, and rotate it (pass_scan_leaks -> "
                                   f"pass_rotate_start). Services: {', '.join(kinds)}.")
            if not notices:
                return None
            return text + "\n\n" + "\n".join(notices)
        except Exception:  # fail open
            return None
    return hook
