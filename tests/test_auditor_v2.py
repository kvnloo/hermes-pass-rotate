import tempfile, unittest
from _helpers import ROOT, make_config, FakeBackend  # noqa: F401
from pass_rotate import auditor, rotator, crypto
from pass_rotate.backends import VaultItem

GH = "ghp_" + "a1B2c3D4" * 5


class AuditV2Tests(unittest.TestCase):
    def test_no_totp_flag(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = make_config(t, audit_missing_totp=True)
            be = FakeBackend([VaultItem(id="i1", vault="V", title="a", urls=["https://a.test"], username="u",
                                        password="Xk9#mQ2$vL7!pR4&zT8@wN3^", modified_at="2026-12-01T00:00:00Z")])
            out = auditor.audit_vault(be, cfg)
            self.assertIn("no_totp", str(out))
            self.assertNotIn("Xk9#mQ2", str(out))

    def test_gitleaks_flag_in_scan_result(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = make_config(t)
            out = auditor.scan_leaks(f"k={GH}", FakeBackend(), cfg)
            self.assertIn("gitleaks", out); self.assertNotIn(GH, str(out))
            self.assertEqual(out["leaks"], 1)

    def test_staging_encrypted(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = make_config(t)
            be = FakeBackend([VaultItem(id="i1", vault="V", title="a", urls=[], username="u",
                                        password="old-Pass-1234567890!", modified_at="2026-12-01T00:00:00Z")])
            mgr = rotator.RotationManager(be, cfg)
            res = mgr.start_rotation("V", "i1", "password")
            self.assertIn("staging_encrypted", res)
            if res["staging_encrypted"]:
                new = mgr.resolve_staged_secret(res["rotation_id"])
                for f in cfg.state_path.rglob("*"):
                    if f.is_file() and "keys" not in f.parts:
                        self.assertNotIn(new.encode(), f.read_bytes())


if __name__ == "__main__":
    unittest.main()
