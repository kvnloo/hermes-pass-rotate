import os, stat, tempfile, unittest
from pathlib import Path
from _helpers import ROOT, make_config  # noqa: F401
from pass_rotate.backends import (BackendError, PasswordTool, PassdLocalBackend, UpstreamPassCliBackend,
                                  build_backend, fallback_score, resolve_pass_cli)
from pass_rotate.config import PassRotateConfig


def fake_cli(tmp, body):
    p = Path(tmp) / "pass-cli"
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(0o755)
    return str(p)


class PasswordToolTests(unittest.TestCase):
    def test_fallback_generate_and_score(self):
        with tempfile.TemporaryDirectory() as t:
            tool = PasswordTool(make_config(t), use_binary=False)
            pw = tool.generate(24)
            self.assertEqual(len(pw), 24)
            self.assertGreaterEqual(tool.score(pw)["score"], 70)
            self.assertLess(tool.score("password1")["score"], 40)
            self.assertEqual(tool.score(pw)["source"], "builtin")

    def test_fallback_is_deterministic(self):
        self.assertEqual(fallback_score("Tr0ub4dor&3xyzQ!")["score"], fallback_score("Tr0ub4dor&3xyzQ!")["score"])

    @unittest.skipUnless(resolve_pass_cli(PassRotateConfig()), "pass-cli not installed")
    def test_real_pass_cli(self):
        with tempfile.TemporaryDirectory() as t:
            tool = PasswordTool(make_config(t))
            pw = tool.generate(20)
            self.assertEqual(len(pw), 20)
            sc = tool.score(pw)
            self.assertEqual(sc["source"], "pass-cli")
            self.assertGreater(sc["score"], 50)
            self.assertLess(tool.score("123456")["score"], 40)


class UpstreamTests(unittest.TestCase):
    def test_commands_env_and_parsing(self):
        with tempfile.TemporaryDirectory() as t:
            log = Path(t) / "log"
            binary = fake_cli(t, f'''echo "$@|$PROTON_PASS_AGENT_REASON|$PROTON_PASS_DISABLE_TELEMETRY|$PROTON_PASS_NO_UPDATE_CHECK" >> {log}
case "$1 $2" in
 "vault list") echo '{{"vaults":[{{"name":"V","vault_id":"v1","share_id":"s1"}}]}}';;
 "item list") echo '{{"items":[{{"id":"i1","title":"GH","item_type":"login","create_time":"2025-01-01T00:00:00Z"}}]}}';;
 "item view") echo '{{"id":"i1","content":{{"title":"GH","note":"n","content":{{"Login":{{"username":"me","email":"","password":"pw-secret-1","urls":["https://github.com"],"totp_uri":"otpauth://x"}}}},"extra_fields":[]}}}}';;
 "item update") exit 0;;
 "item totp") echo '{{"totp":"123456"}}';;
esac
''')
            be = UpstreamPassCliBackend(make_config(t), binary)
            self.assertEqual(be.list_vaults()[0]["name"], "V")
            self.assertEqual(be.list_items("V")[0].id, "i1")
            it = be.get_item("V", "i1")
            self.assertEqual((it.password, it.username, it.has_totp), ("pw-secret-1", "me", True))
            self.assertNotIn("pw-secret-1", repr(it))
            self.assertNotIn("pw-secret-1", str(it.meta()))
            self.assertEqual(be.update_password("V", "i1", "NEWPW-123"), "i1")
            self.assertEqual(be.totp("V", "i1"), "123456")
            text = log.read_text()
            self.assertIn("item update --vault-name V --item-id i1 --field password=NEWPW-123", text)
            self.assertIn("Hermes pass-rotate", text)
            self.assertIn("|1|1", text)

    def test_errors_never_leak_secret(self):
        with tempfile.TemporaryDirectory() as t:
            binary = fake_cli(t, 'echo "bad value LEAKME-12345" >&2; exit 3\n')
            be = UpstreamPassCliBackend(make_config(t), binary)
            with self.assertRaises(BackendError) as cm:
                be.update_password("V", "i1", "LEAKME-12345")
            self.assertNotIn("LEAKME-12345", str(cm.exception))


class SelectionTests(unittest.TestCase):
    def test_explicit(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertIsInstance(build_backend(make_config(t, backend="pass-cli")), UpstreamPassCliBackend)
            self.assertIsInstance(build_backend(make_config(t, backend="pass-cli-local")), PassdLocalBackend)

    def test_auto_prefers_local_when_passd_env_and_not_logged_in(self):
        with tempfile.TemporaryDirectory() as t:
            binary = fake_cli(t, "exit 1\n")
            cfg = make_config(t, backend="auto", pass_cli_path=binary, passd_data_dir=t)
            self.assertIsInstance(build_backend(cfg, {}), PassdLocalBackend)

    def test_auto_upstream_without_passd(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = make_config(t, backend="auto")
            self.assertIsInstance(build_backend(cfg, {}), UpstreamPassCliBackend)

    def test_config_env_fallback_and_public_dict_hides_secrets(self):
        c = PassRotateConfig.from_plugin_config({}, env={"PASSD_MASTER_PASSWORD": "hunter2-master", "PASSD_DATA_DIR": "/x"})
        self.assertEqual(c.passd_data_dir, "/x")
        self.assertNotIn("hunter2-master", str(c.public_dict()) + repr(c))
        self.assertTrue(c.public_dict()["passd_admin_password_set"])


if __name__ == "__main__":
    unittest.main()
