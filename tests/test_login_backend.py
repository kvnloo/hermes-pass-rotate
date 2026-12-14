import tempfile, unittest
from _helpers import FakeBackend, item, make_config
from pass_rotate.backends import PasswordTool
from pass_rotate.login_backend import PassRotateLoginBackend
from pass_rotate.rotator import RotationManager


class LoginBackendTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        cfg = make_config(self.t.name)
        self.be = FakeBackend([item("i1", "pw-one-secret"), item("bad", "x", urls=("http://insecure.example.com",)),
                               item("l", "pw-local", urls=("http://127.0.0.1:8765/login",))])
        self.m = RotationManager(self.be, cfg, PasswordTool(cfg, use_binary=False))
        self.lb = PassRotateLoginBackend(self.be, self.m, cfg)

    def tearDown(self):
        self.t.cleanup()

    def test_list_meta_and_filtering(self):
        items = {m.id: m for m in self.lb.list_items()}
        self.assertEqual(set(items), {"passrotate:V/i1", "passrotate:V/l"})  # insecure http origin skipped
        m = items["passrotate:V/i1"]
        self.assertEqual((m.kind, m.origin, m.identifier_type), ("login", "https://github.com", "email"))
        self.assertIsInstance(m.allowed_origins, tuple); self.assertIs(type(m.has_otp), bool)
        self.assertEqual(items["passrotate:V/l"].origin, "http://127.0.0.1:8765")
        self.assertNotIn("pw-one-secret", repr(items))

    def test_staged_password_handle(self):
        r = self.m.start_rotation("V", "i1")
        self.lb.invalidate()
        ids = [m.id for m in self.lb.list_items()]
        self.assertIn(r["handle_new"], ids)
        self.assertEqual(self.lb.resolve_password(r["handle_new"]), self.m.resolve_staged_secret(r["rotation_id"]))
        self.assertEqual(self.lb.resolve_password("passrotate:V/i1"), "pw-one-secret")
        self.assertEqual(self.lb.get_meta(r["handle_new"]).id, r["handle_new"])
        self.assertIsNone(self.lb.get_meta("passrotate:V/nope"))

    def test_backend_error_returns_empty(self):
        self.be.list_vaults = lambda: (_ for _ in ()).throw(RuntimeError("down"))
        self.lb.invalidate()
        self.assertEqual(self.lb.list_items(), [])

    def test_core_wrapper_accepts_it(self):
        try:
            from agent.vault_backends.plugin import PluginLoginBackend
        except Exception:
            self.skipTest("hermes core not importable")
        w = PluginLoginBackend("passrotate", self.lb)
        self.assertEqual(len(w.list_items()), 2)
        self.assertEqual(w.resolve_password("passrotate:V/i1"), "pw-one-secret")


if __name__ == "__main__":
    unittest.main()
