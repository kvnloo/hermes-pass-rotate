"""End-to-end against a real ephemeral passd + the pass-cli-local adapter (skipped if unavailable)."""
import json, os, shutil, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from _helpers import make_config
from pass_rotate.auditor import audit_vault
from pass_rotate.backends import KNOWN_LOCAL, PassdLocalBackend, PasswordTool
from pass_rotate.login_backend import PassRotateLoginBackend
from pass_rotate.rotator import RotationManager

PASSD = Path("/Users/kvn/workspace/repos/passd")
MASTER = "pr-integration-master"
OLD = "OldPassw0rd-initial"


@unittest.skipUnless(PASSD.is_dir() and KNOWN_LOCAL.is_file(), "passd / pass-cli-local not available")
class PassdE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="prp", dir="/tmp")  # short path: unix socket limit
        cls.data = str(Path(cls.tmp) / "d")
        env = {**os.environ, "PYTHONPATH": str(PASSD), "PASSD_MASTER_PASSWORD": MASTER}
        r = subprocess.run([sys.executable, "-m", "passd", "--data-dir", cls.data, "init"], cwd=PASSD, env=env,
                           capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            raise unittest.SkipTest("passd init failed: " + r.stderr[-200:])
        cls.daemon = subprocess.Popen([sys.executable, "-m", "passd", "--data-dir", cls.data, "serve"], cwd=PASSD,
                                      env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(150):
            if (Path(cls.data) / "passd.sock").exists():
                break
            time.sleep(0.05)
        else:
            cls.daemon.kill()
            raise unittest.SkipTest("passd socket did not appear")
        cls.cfg = make_config(cls.tmp, backend="pass-cli-local", passd_data_dir=cls.data,
                              passd_admin_password=MASTER, default_vault="Personal")
        cls.be = PassdLocalBackend(cls.cfg)
        cls.be._json(["vault", "create", "Personal"], "setup")
        cls.be._json(["item", "put-login", "--vault", "Personal", "--title", "Acme Cloud Portal",
                      "--username", "kevin", "--email", "kevin@example.com", "--password", OLD,
                      "--url", "http://127.0.0.1:8765/login", "--note", "demo note", "--field", "team=blue"], "setup")

    @classmethod
    def tearDownClass(cls):
        cls.daemon.terminate()
        try:
            cls.daemon.wait(5)
        except subprocess.TimeoutExpired:
            cls.daemon.kill()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_full_rotation_preserves_fields_and_never_leaks(self):
        self.assertTrue(self.be.ready()["ok"])
        stubs = self.be.list_items("Personal")
        self.assertEqual(len(stubs), 1)
        old_id = stubs[0].id
        tool = PasswordTool(self.cfg, use_binary=False)
        audit = audit_vault(self.be, self.cfg, tool=tool)
        self.assertEqual(audit["summary"]["scanned"], 1)
        self.assertNotIn(OLD, json.dumps(audit))

        m = RotationManager(self.be, self.cfg, tool)
        r = m.start_rotation("Personal", old_id, reason="e2e")
        self.assertEqual(r["origin"], "http://127.0.0.1:8765")
        self.assertEqual(r["handle_current"], f"passrotate:Personal/{old_id}")
        new_pw = m.resolve_staged_secret(r["rotation_id"])

        lb = PassRotateLoginBackend(self.be, m, self.cfg)
        self.assertEqual(lb.resolve_password(r["handle_new"]), new_pw)

        rc = m.commit_rotation(r["rotation_id"], confirmed=True, evidence="portal confirmed")
        self.assertTrue(rc["verified"]); self.assertTrue(rc["superseded_old_item"])
        new = self.be.get_item("Personal", rc["new_item_id"])
        self.assertEqual(new.password, new_pw)
        self.assertEqual((new.username, new.email, new.note), ("kevin", "kevin@example.com", "demo note"))
        self.assertEqual(new.urls, ["http://127.0.0.1:8765/login"])
        self.assertEqual(new.extra_fields.get("team"), "blue")
        blob = json.dumps(rc) + (Path(self.cfg.state_dir) / "rotations.jsonl").read_text()
        self.assertNotIn(new_pw, blob); self.assertNotIn(OLD, blob)

        lb.invalidate()
        ids = [x.id for x in lb.list_items()]
        self.assertIn(f"passrotate:Personal/{rc['new_item_id']}", ids)
        self.assertNotIn(f"passrotate:Personal/{old_id}", ids)
        self.assertEqual(list(Path(self.cfg.state_dir).glob("*.secret")), [])


if __name__ == "__main__":
    unittest.main()
