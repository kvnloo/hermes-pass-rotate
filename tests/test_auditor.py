import json, tempfile, unittest
from pathlib import Path
from _helpers import FakeBackend, item, make_config
from pass_rotate.auditor import Hibp, audit_vault, find_secrets, scan_leaks
from pass_rotate.backends import PasswordTool
from pass_rotate.util import sha1_hex_upper

STRONG = "Zx9$kQ2!mWp7#Lr4&Tn8vB3^"
GH = "ghp_" + "a1B2c3D4" * 5
ANT = "sk-ant-" + "Zz9Yy8Xx7" * 3
AKIA = "AKIA" + "ABCDEFGH12345678"[:16]


class AuditTests(unittest.TestCase):
    def test_audit_flags_without_leaking(self):
        with tempfile.TemporaryDirectory() as t:
            fx = Path(t) / "hibp.json"
            fx.write_text(json.dumps({sha1_hex_upper("Summer2024!x"): 1234}))
            cfg = make_config(t, hibp_fixture_path=str(fx))
            be = FakeBackend([item("weak", "pass1"), item("a", "SharedPw-Strong#99xQ"), item("b", "SharedPw-Strong#99xQ", urls=("https://x.com",)),
                              item("br", "Summer2024!x"), item("ok", STRONG),
                              item("old", STRONG + "z", created_at="2020-01-01T00:00:00Z")])
            r = audit_vault(be, cfg, "V", include_healthy=True, tool=PasswordTool(cfg, use_binary=False))
            kinds = {f["id"]: {i["type"] for i in f["issues"]} for f in r["findings"]}
            self.assertIn("weak", kinds["weak"])
            self.assertIn("reused", kinds["a"]); self.assertIn("reused", kinds["b"])
            self.assertIn("breached", kinds["br"])
            self.assertIn("stale", kinds["old"])
            self.assertNotIn("ok", kinds)
            self.assertEqual([h["id"] for h in r["healthy"]], ["ok"])
            blob = json.dumps(r)
            for pw in ("pass1", "SharedPw-Strong#99xQ", "Summer2024!x", STRONG):
                self.assertNotIn(pw, blob)
            self.assertEqual(r["findings"][0]["severity"], "critical")
            self.assertEqual(r["findings"][0]["playbook"]["service"], "github")

    def test_hibp_range_query_only_sends_prefix_and_fails_open(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = make_config(t, hibp_enabled=True)
            seen = []
            full = sha1_hex_upper("hunter2")

            class Resp:
                def __init__(s, b): s.b = b
                def __enter__(s): return s
                def __exit__(s, *a): return False
                def read(s): return s.b

            def opener(req, timeout):
                seen.append((req.full_url, timeout))
                return Resp(f"{full[5:]}:42\nAAAAA:1\n".encode())
            h = Hibp(cfg, opener)
            self.assertEqual(h.count("hunter2"), 42)
            self.assertEqual(seen[0][0], f"https://api.pwnedpasswords.com/range/{full[:5]}")
            self.assertEqual(seen[0][1], 5)
            self.assertNotIn(full[5:], seen[0][0])

            def boom(req, timeout): raise OSError("down")
            h2 = Hibp(cfg, boom)
            self.assertIsNone(h2.count("hunter2"))
            self.assertTrue(h2.warnings)


class ScanTests(unittest.TestCase):
    def test_find_secrets_all_prefixes(self):
        text = " ".join([GH, "github_pat_" + "A" * 50, ANT, "sk-proj-" + "a" * 30, "gsk_" + "b" * 30,
                          "sk-or-v1-" + "c" * 30, AKIA, "sk_live_" + "d" * 20, "acme_live_sk_" + "e" * 16])
        self.assertEqual(len(find_secrets(text)), 9)

    def test_scan_redacts_and_cross_matches(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = make_config(t)
            be = FakeBackend([item("k", GH)])
            f = Path(t) / "app.env"
            f.write_text(f"TOKEN={GH}\nOTHER={ANT}\n")
            r = scan_leaks(str(f), be, cfg, "V")
            self.assertEqual(r["leaks"], 2)
            self.assertNotIn(GH, json.dumps(r)); self.assertNotIn(ANT, json.dumps(r))
            gh = next(h for h in r["hits"] if h["kind"] == "github")
            self.assertTrue(gh["in_vault"]); self.assertEqual(gh["vault_item"]["id"], "k")
            self.assertRegex(gh["redacted"], r"^ghp_\*\*\*\*.{4}$")
            ant = next(h for h in r["hits"] if h["kind"] == "anthropic")
            self.assertFalse(ant["in_vault"]); self.assertTrue(ant["rotation_plan"]["change_url"])

    def test_scan_snippet_and_dir(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "a.txt").write_text("x " + AKIA)
            self.assertEqual(scan_leaks(t)["leaks"], 1)
            r = scan_leaks("export K=" + AKIA)
            self.assertEqual(r["leaks"], 1); self.assertNotIn(AKIA, json.dumps(r))


if __name__ == "__main__":
    unittest.main()
