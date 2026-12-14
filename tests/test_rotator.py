import json, os, stat, tempfile, unittest
from pathlib import Path
from _helpers import FakeBackend, item, make_config
from pass_rotate.backends import PasswordTool
from pass_rotate.rotator import RotationError, RotationManager, set_redaction_registrar


class RotatorTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.cfg = make_config(self.t.name)
        self.be = FakeBackend([item("i1", "oldpass")])
        self.m = RotationManager(self.be, self.cfg, PasswordTool(self.cfg, use_binary=False))

    def tearDown(self):
        set_redaction_registrar(None)
        self.t.cleanup()

    def test_start_stages_0600_and_returns_no_secret(self):
        r = self.m.start_rotation("V", "i1", reason="leak")
        secret = self.m.resolve_staged_secret(r["rotation_id"])
        self.assertNotIn(secret, json.dumps(r))
        self.assertEqual(r["status"], "staged")
        self.assertEqual(r["handle_new"], f"passrotate:next/{r['rotation_id']}")
        self.assertEqual(r["origin"], "https://github.com")
        self.assertEqual(r["handle_current"], "passrotate:V/i1")
        self.assertTrue(r["workflow_steps"])
        sp = Path(self.cfg.state_dir) / f"{r['rotation_id']}.secret"
        self.assertEqual(stat.S_IMODE(sp.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(Path(self.cfg.state_dir).stat().st_mode), 0o700)
        self.assertNotIn(secret, (Path(self.cfg.state_dir) / f"{r['rotation_id']}.json").read_text())

    def test_commit_requires_confirmation(self):
        r = self.m.start_rotation("V", "i1")
        with self.assertRaises(RotationError):
            self.m.commit_rotation(r["rotation_id"], confirmed=False)

    def test_commit_wipes_and_ledger_is_metadata_only(self):
        r = self.m.start_rotation("V", "i1")
        secret = self.m.resolve_staged_secret(r["rotation_id"])
        rc = self.m.commit_rotation(r["rotation_id"], True, evidence=f"site ok {secret}")
        self.assertEqual(rc["status"], "committed"); self.assertTrue(rc["secret_wiped"]); self.assertTrue(rc["verified"])
        self.assertEqual(self.be.get_item("V", "i1").password, secret)
        self.assertFalse((Path(self.cfg.state_dir) / f"{r['rotation_id']}.secret").exists())
        blob = json.dumps(rc) + (Path(self.cfg.state_dir) / "rotations.jsonl").read_text() + json.dumps(self.m.status())
        self.assertNotIn(secret, blob); self.assertNotIn("oldpass", blob)
        events = [json.loads(l)["event"] for l in (Path(self.cfg.state_dir) / "rotations.jsonl").read_text().splitlines()]
        self.assertEqual(events, ["start", "commit"])
        with self.assertRaises(RotationError):
            self.m.commit_rotation(r["rotation_id"], True)

    def test_failed_commit_keeps_secret_staged(self):
        self.be.fail_update = True
        r = self.m.start_rotation("V", "i1")
        secret = self.m.resolve_staged_secret(r["rotation_id"])
        with self.assertRaises(RotationError) as cm:
            self.m.commit_rotation(r["rotation_id"], True)
        self.assertNotIn(secret, str(cm.exception))
        self.assertEqual(self.m.get_rotation(r["rotation_id"])["status"], "commit_failed")
        self.assertEqual(self.m.resolve_staged_secret(r["rotation_id"]), secret)
        self.be.fail_update = False
        self.assertEqual(self.m.commit_rotation(r["rotation_id"], True)["status"], "committed")

    def test_abort_wipes(self):
        r = self.m.start_rotation("V", "i1")
        a = self.m.abort_rotation(r["rotation_id"], "changed mind")
        self.assertTrue(a["secret_wiped"])
        with self.assertRaises(RotationError):
            self.m.resolve_staged_secret(r["rotation_id"])

    def test_passd_style_commit_supersedes_old_item(self):
        be = FakeBackend([item("i1", "oldpass")], in_place=False)
        m = RotationManager(be, self.cfg, PasswordTool(self.cfg, use_binary=False))
        r = m.start_rotation("V", "i1")
        rc = m.commit_rotation(r["rotation_id"], True)
        self.assertEqual(rc["new_item_id"], "new1"); self.assertTrue(rc["superseded_old_item"])
        self.assertIn("V/i1", m.superseded())

    def test_api_key_flow_via_env_source(self):
        r = self.m.start_rotation("V", "i1", kind="api_key")
        self.assertEqual(r["status"], "awaiting_secret"); self.assertIsNone(r["handle_new"])
        os.environ["PR_TEST_KEY"] = "sk-ant-" + "Q" * 30
        try:
            rc = self.m.commit_rotation(r["rotation_id"], True, secret_source="env:PR_TEST_KEY")
        finally:
            os.environ.pop("PR_TEST_KEY")
        self.assertEqual(self.be.get_item("V", "i1").password, "sk-ant-" + "Q" * 30)
        self.assertNotIn("QQQQ", json.dumps(rc))

    def test_registers_redaction_and_rejects_bad_id(self):
        got = []
        set_redaction_registrar(got.append)
        r = self.m.start_rotation("V", "i1")
        self.assertEqual(len(got), 1)
        with self.assertRaises(RotationError):
            self.m.get_rotation("../etc/passwd")


if __name__ == "__main__":
    unittest.main()
