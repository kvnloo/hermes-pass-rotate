import importlib.util, json, sys, tempfile, unittest
from pathlib import Path
from _helpers import ROOT

GH = "ghp_" + "a1B2c3D4" * 5


class FakeCtx:
    def __init__(self, cfg=None):
        self.tools, self.hooks, self.cli, self.skills, self.logins, self.patterns = {}, {}, {}, {}, [], []
        self.cfg = cfg or {}

    def get_config(self, key, default=None): return self.cfg.get(key, default)
    def register_tool(self, name, toolset, schema, handler, **kw): self.tools[name] = (schema, handler)
    def register_hook(self, name, cb): self.hooks[name] = cb
    def register_cli_command(self, name, help, setup_fn, handler_fn=None, description=""): self.cli[name] = setup_fn
    def register_skill(self, name, path, description="", frontmatter=None): self.skills[name] = path
    def register_login_backend(self, p): self.logins.append(p)
    def register_redaction_patterns(self, p): self.patterns += list(p)


def load():
    spec = importlib.util.spec_from_file_location("pass_rotate_plugin", ROOT / "__init__.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod


class DiscoveryTests(unittest.TestCase):
    def test_manifest(self):
        text = (ROOT / "plugin.yaml").read_text()
        for needle in ("manifest_version: 2", "name: pass-rotate", 'version: "0.2.0"', "kind: standalone",
                       'requires_hermes: ">=0.23.0"', "transform_tool_result", "pre_tool_call",
                       "pass_scan_pii_phi", "pass_seal_document"):
            self.assertIn(needle, text)

    def test_register_everything(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = FakeCtx({"state_dir": t, "backend": "pass-cli", "hibp_enabled": False})
            load().register(ctx)
            self.assertEqual(set(ctx.tools), {"pass_audit_vault", "pass_scan_leaks", "pass_rotate_start",
                                              "pass_rotate_commit", "pass_rotate_abort", "pass_rotate_status",
                                              "pass_scan_pii_phi", "pass_seal_document"})
            for schema, _ in ctx.tools.values():
                self.assertEqual(schema["parameters"]["type"], "object")
            self.assertEqual(ctx.logins, [])  # login backend is opt-in
            self.assertIn("pass-rotate", ctx.cli); self.assertIn("pass-rotate", ctx.skills)
            self.assertTrue(ctx.skills["pass-rotate"].exists())
            self.assertEqual(set(ctx.hooks), {"pre_tool_call", "transform_tool_result"}); self.assertTrue(ctx.patterns)
            import re
            for p in ctx.patterns: re.compile(p)

    def test_login_backend_opt_in(self):
        import os
        from unittest import mock
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, {"PASS_ROTATE_LOGIN_BACKEND": "1"}):
            ctx = FakeCtx({"state_dir": t, "backend": "pass-cli", "hibp_enabled": False})
            load().register(ctx)
            self.assertEqual(ctx.logins[0].name, "passrotate")

    def test_scan_tool_and_hook_never_echo_secret(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = FakeCtx({"state_dir": t, "backend": "pass-cli", "hibp_enabled": False})
            load().register(ctx)
            out = ctx.tools["pass_scan_leaks"][1]({"target": f"k={GH}"})
            self.assertNotIn(GH, out); self.assertEqual(json.loads(out)["leaks"], 1)
            hook = ctx.hooks["transform_tool_result"]
            res = hook(tool_name="terminal", args={}, result=f"output {GH}")
            self.assertIn("[pass-rotate]", res)
            self.assertIsNone(hook(tool_name="terminal", result="clean"))
            self.assertIsNone(hook(tool_name="terminal", result=json.dumps({"error": GH})))
            self.assertIsNone(hook(tool_name="pass_scan_leaks", result=GH))

    def test_hook_disabled(self):
        from pass_rotate.hooks import make_leak_watch_hook
        from _helpers import make_config
        with tempfile.TemporaryDirectory() as t:
            self.assertIsNone(make_leak_watch_hook(make_config(t, watch_tool_outputs=False))(tool_name="x", result=GH))

    def test_tool_error_is_json(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = FakeCtx({"state_dir": t, "backend": "pass-cli"})
            load().register(ctx)
            out = json.loads(ctx.tools["pass_rotate_commit"][1]({"rotation_id": "rot_bad", "confirmed": True}))
            self.assertIn("error", out)


if __name__ == "__main__":
    unittest.main()
