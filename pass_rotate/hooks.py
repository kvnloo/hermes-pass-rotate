"""transform_tool_result hook: warn when a tool result contains a live-looking secret (never echoes it)."""
from __future__ import annotations

import json

from .auditor import find_secrets
from .config import PassRotateConfig
from .util import mask_secret

_OWN_TOOLS = {"pass_audit_vault", "pass_scan_leaks", "pass_rotate_start", "pass_rotate_commit",
              "pass_rotate_abort", "pass_rotate_status"}


def make_leak_watch_hook(config: PassRotateConfig):
    def hook(tool_name: str = "", args=None, result=None, **_):
        if not config.watch_tool_outputs or tool_name in _OWN_TOOLS or not isinstance(result, str):
            return None
        try:
            parsed = json.loads(result)
            if isinstance(parsed, dict) and set(parsed) <= {"error"}:
                return None
        except ValueError:
            pass
        hits = find_secrets(result)
        if not hits:
            return None
        kinds = sorted({h["kind"] for h in hits})
        shown = ", ".join(f"{h['kind']} {mask_secret(h['value'])}" for h in hits[:5])
        notice = (f"\n\n[pass-rotate] A live-looking credential ({shown}) appeared in this tool output. "
                  f"Treat it as exposed: do not repeat it, and rotate it (pass_scan_leaks -> pass_rotate_start). "
                  f"Services: {', '.join(kinds)}.")
        return result + notice
    return hook
