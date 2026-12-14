"""Per-service rotation playbooks (data-driven) with a .well-known/change-password fallback."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

_DATA = Path(__file__).parent / "data" / "rotation_playbooks.json"
_cache: Optional[dict] = None


def load() -> dict:
    global _cache
    if _cache is None:
        _cache = json.loads(_DATA.read_text(encoding="utf-8"))
    return _cache


def _host(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
    except ValueError:
        return ""


def for_url(url: str) -> dict:
    """Best playbook for a URL/origin; falls back to the generic .well-known flow."""
    data = load()
    host = _host(url)
    for pb in data["playbooks"]:
        for m in pb["match"]:
            if host == m or host.endswith("." + m):
                return {**pb, "steps": _steps(pb), "matched": True}
    fb = data["fallback"]
    scheme = "http" if host in ("localhost", "127.0.0.1", "::1") else "https"
    return {"service": fb["service"], "kind": fb["kind"], "matched": False, "steps": list(fb["steps"]),
            "change_url": f"{scheme}://{host}/.well-known/change-password" if host else "",
            "notes": "No specific playbook; using the standard well-known change-password URL."}


def for_service(name: str) -> Optional[dict]:
    for pb in load()["playbooks"]:
        if pb["service"] == name.lower():
            return {**pb, "steps": _steps(pb), "matched": True}
    return None


def _steps(pb: dict) -> list:
    if pb["kind"] == "api_key":
        return [f"Open {pb['change_url']} in Chrome inside the Cua Space.",
                "Sign in via the model-blind browser_vault handle.",
                "Revoke/delete the exposed key, then create a replacement.",
                "Store the new key with pass_rotate_commit(secret_source=...) - never paste it in chat.",
                "Re-run pass_audit_vault / pass_scan_leaks to confirm the exposure is gone."]
    return [f"Open {pb['change_url']} in Chrome inside the Cua Space.",
            "Sign in with the current credential via browser_vault (model-blind).",
            "Fill the new password from the staged handle passrotate:next/<rotation_id>.",
            "Submit; request human takeover only for CAPTCHA, passkey or SMS.",
            "Call pass_rotate_commit once the site confirms the change."]


def service_for_secret_kind(kind: str) -> Optional[str]:
    return {"github": "github", "openai": "openai", "anthropic": "anthropic", "groq": "groq",
            "openrouter": "openrouter", "aws": "aws", "stripe": "stripe", "acme": "acme-cloud-portal-demo"}.get(kind)
