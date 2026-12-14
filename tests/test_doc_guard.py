import json, tempfile, unittest
from pathlib import Path
from _helpers import ROOT, make_config  # noqa: F401
from pass_rotate import crypto, doc_guard as D, hooks

SSN = "123-45-6789"


class DocGuardTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        self.root = Path(self.t.name)
        self.fin = self.root / "Financials"; self.fin.mkdir()
        self.cfg = make_config(self.t.name, sensitive_doc_dirs=[str(self.fin)], doc_guard_enabled=True)
        self.enc = crypto.status(self.cfg.state_path, "auto")["encrypted"]

    def test_classify(self):
        self.assertIsNotNone(D.classify_sensitive_path(str(self.fin / "x.pdf"), [str(self.fin)]))
        self.assertIsNotNone(D.classify_sensitive_path("/tmp/2024_w2_tax_return.pdf", []))
        self.assertIsNone(D.classify_sensitive_path("/tmp/notes.txt", []))

    def test_seal_receipt_has_no_content(self):
        if not self.enc:
            self.skipTest("no encryption backend")
        src = self.fin / "stmt.txt"; src.write_text(f"ssn {SSN}")
        r = D.seal_document(str(src), "financial", self.cfg)
        self.assertTrue(r["handle"].startswith("doc://financial/"))
        self.assertNotIn(SSN, json.dumps(r))
        blobs = list((self.cfg.doc_store_path / "blobs").glob("*.enc"))
        self.assertEqual(len(blobs), 1); self.assertNotIn(SSN.encode(), blobs[0].read_bytes())
        self.assertNotIn(SSN, json.dumps(D.list_sealed_documents(self.cfg)))

    def test_delete_source(self):
        if not self.enc:
            self.skipTest("no encryption backend")
        src = self.fin / "a.txt"; src.write_text("x")
        D.seal_document(str(src), "tax", self.cfg, delete_source=True)
        self.assertFalse(src.exists())

    def test_bad_class_and_missing_file(self):
        with self.assertRaises(D.DocGuardError):
            D.seal_document(str(self.fin / "no"), "financial", self.cfg)
        with self.assertRaises(D.DocGuardError):
            D.seal_document(str(self.fin / "no"), "bogus", self.cfg)

    def test_refuses_plaintext_when_unencrypted(self):
        cfg = make_config(self.t.name, sensitive_doc_dirs=[str(self.fin)], encryption_mode="auto")
        src = self.fin / "a.txt"; src.write_text("x")
        orig = crypto.resolve_mode
        crypto.resolve_mode = lambda m="auto": "none"
        try:
            with self.assertRaises(D.DocGuardError):
                D.seal_document(str(src), "legal", cfg)
        finally:
            crypto.resolve_mode = orig

    def test_hook_blocks_only_and_fails_open(self):
        hook = D.make_doc_boundary_hook(self.cfg)
        r = hook(tool_name="read_file", args={"path": str(self.fin / "x.txt")})
        self.assertEqual(r["action"], "block"); self.assertTrue(r["message"])
        self.assertIsNone(hook(tool_name="read_file", args={"path": "/tmp/readme.md"}))
        self.assertIsNone(hook(tool_name="web_search", args={"path": str(self.fin / "x")}))
        self.assertIsNone(hook(tool_name="read_file", args="garbage"))
        self.assertIsNone(hook(tool_name="terminal", args={"command": f"ls {self.fin}"}))
        r = hook(tool_name="terminal", args={"command": f"cat {self.fin}/x.txt"})
        self.assertEqual(r["action"], "block")
        self.assertNotEqual(r.get("action"), "approve")

    def test_hook_disabled(self):
        cfg = make_config(self.t.name, sensitive_doc_dirs=[str(self.fin)], doc_guard_enabled=False)
        self.assertIsNone(D.make_doc_boundary_hook(cfg)(tool_name="read_file", args={"path": str(self.fin / "x")}))

    def test_leak_hook_redacts_pii(self):
        cfg = make_config(self.t.name, pii_egress_mode="redact")
        out = hooks.make_leak_watch_hook(cfg)(tool_name="terminal", args={}, result=f"ssn {SSN}")
        self.assertIsNotNone(out); self.assertNotIn(SSN, out)
        cfg = make_config(self.t.name, pii_egress_mode="off")
        self.assertIsNone(hooks.make_leak_watch_hook(cfg)(tool_name="terminal", args={}, result=f"ssn {SSN}"))


if __name__ == "__main__":
    unittest.main()
