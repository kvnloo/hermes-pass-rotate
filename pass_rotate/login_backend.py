"""Model-blind login backend. Metadata and handles only; passwords are resolved server-side at fill time."""
from __future__ import annotations

import time
from typing import Optional

from .backends import VaultBackend
from .config import PassRotateConfig
from .rotator import RotationManager
from .util import normalize_origin

try:  # public Hermes API
    from agent.vault_backends.base import LoginBackend
    from agent.vault_store import VaultItemMeta
except Exception:  # pragma: no cover - lets the package import outside Hermes
    LoginBackend = object  # type: ignore
    VaultItemMeta = None  # type: ignore

_CACHE_TTL = 15.0


class PassRotateLoginBackend(LoginBackend):  # type: ignore[misc]
    name = "passrotate"
    display_name = "Proton Pass (pass-rotate)"
    prefix = "passrotate:"
    needs_unlock = False

    def __init__(self, backend: VaultBackend, manager: RotationManager, config: PassRotateConfig):
        self._b, self._m, self._c = backend, manager, config
        self._cache: Optional[tuple] = None

    # -- handles ------------------------------------------------------------
    @staticmethod
    def _split(handle: str):
        rest = handle[len("passrotate:"):] if handle.startswith("passrotate:") else ""
        head, _, tail = rest.partition("/")
        return head, tail

    def _meta(self, hid: str, label: str, created: str, urls: list, ident: str, has_otp: bool):
        origins = tuple(dict.fromkeys(o for o in (normalize_origin(u) for u in urls) if o))
        if not origins:
            return None
        return VaultItemMeta(id=hid, kind="login", label=label or hid, created_at=created or "1970-01-01T00:00:00Z",
                             origin=origins[0], allowed_origins=origins, identifier=ident or None,
                             identifier_type="email" if "@" in ident else ("username" if ident else None),
                             has_otp=bool(has_otp))

    def _vaults(self) -> list:
        if self._c.default_vault:
            return [self._c.default_vault]
        return [v["name"] for v in self._b.list_vaults()]

    def list_items(self) -> list:
        now = time.monotonic()
        if self._cache and now - self._cache[0] < _CACHE_TTL:
            return list(self._cache[1])
        out = []
        try:
            hidden = self._m.superseded()
            for v in self._vaults():
                for stub in self._b.list_items(v):
                    if stub.item_type not in ("login", "") or f"{v}/{stub.id}" in hidden:
                        continue
                    try:
                        it = self._b.get_item(v, stub.id)
                    except Exception:
                        continue
                    m = self._meta(f"passrotate:{v}/{it.id}", it.title, it.created_at, it.urls,
                                   it.username or it.email, it.has_totp)
                    if m:
                        out.append(m)
            for r in self._m.status()["rotations"]:
                if r["status"] in ("staged", "commit_failed") and r["kind"] == "password" and r.get("origin"):
                    m = self._meta(f"passrotate:next/{r['rotation_id']}", f"{r['title']} (new password)",
                                   r["created_at"], [r["origin"]], "", False)
                    if m:
                        out.append(m)
        except Exception:
            return []
        self._cache = (now, out)
        return list(out)

    def get_meta(self, handle: str):
        return next((m for m in self.list_items() if m.id == handle), None)

    def resolve_password(self, handle: str) -> str:
        head, tail = self._split(handle)
        if head == "next":
            return self._m.resolve_staged_secret(tail)
        item = self._b.get_item(head, tail)
        if not item.password:
            raise RuntimeError("no password")
        return item.password

    def resolve_otp(self, handle: str) -> Optional[str]:
        head, tail = self._split(handle)
        if head == "next":
            return None
        return self._b.totp(head, tail)

    def invalidate(self) -> None:
        self._cache = None
