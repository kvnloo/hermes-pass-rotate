import sys, tempfile, shutil
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pass_rotate.backends import BackendError, VaultBackend, VaultItem  # noqa: E402
from pass_rotate.config import PassRotateConfig  # noqa: E402


def make_config(tmp: str, **kw) -> PassRotateConfig:
    base = {"state_dir": str(Path(tmp) / "state"), "hibp_enabled": False, "backend": "pass-cli",
            "audit_missing_totp": False, "max_password_age_days": 365}
    base.update(kw)
    return PassRotateConfig.from_plugin_config(base, env={})


class FakeBackend(VaultBackend):
    """In-memory backend. ``in_place`` mimics pass-cli; False mimics passd (new id on update)."""
    name = "fake"

    def __init__(self, items=None, in_place=True):
        self.items = {f"{i.vault}/{i.id}": i for i in (items or [])}
        self.in_place, self.n = in_place, 0
        self.fail_update = False

    def ready(self): return {"ok": True, "detail": "fake"}
    def list_vaults(self): return [{"name": v, "id": v} for v in sorted({i.vault for i in self.items.values()})]
    def list_items(self, vault): return [i for i in self.items.values() if i.vault == vault]
    def get_item(self, vault, item_id):
        try: return self.items[f"{vault}/{item_id}"]
        except KeyError: raise BackendError("not found")
    def update_password(self, vault, item_id, new_password, reason=""):
        if self.fail_update: raise BackendError("boom " + new_password)
        old = self.get_item(vault, item_id)
        if self.in_place:
            old.password = new_password; return item_id
        self.n += 1
        nid = f"new{self.n}"
        self.items[f"{vault}/{nid}"] = VaultItem(id=nid, vault=vault, title=old.title, urls=old.urls,
                                                  username=old.username, password=new_password)
        return nid


def item(i, pw, vault="V", urls=("https://github.com/login",), **kw):
    return VaultItem(id=i, vault=vault, title=f"t-{i}", username="u@example.com", urls=list(urls), password=pw,
                     created_at=kw.pop("created_at", "2026-01-01T00:00:00Z"), **kw)
