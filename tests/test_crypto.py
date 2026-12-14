import json, os, stat, tempfile, unittest
from pathlib import Path
from _helpers import ROOT  # noqa: F401
from pass_rotate import crypto


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)

    def _modes(self):
        return [m for m, ok in (("age", crypto.available_backends().get("age")),
                                ("aesgcm", crypto.available_backends().get("aesgcm"))) if ok]

    def test_roundtrip_every_available_mode(self):
        for mode in self._modes():
            blob, info = crypto.seal_bytes(b"s3cret-value", "rotation:r1", self.t.name, mode)
            self.assertTrue(info["encrypted"]); self.assertNotIn(b"s3cret-value", blob)
            self.assertEqual(crypto.unseal_bytes(blob, "rotation:r1", self.t.name), b"s3cret-value")

    def test_aad_mismatch_rejected(self):
        for mode in self._modes():
            blob, _ = crypto.seal_bytes(b"x", "rotation:a", self.t.name, mode)
            with self.assertRaises(crypto.CryptoError):
                crypto.unseal_bytes(blob, "rotation:b", self.t.name)

    def test_none_mode_warns(self):
        blob, info = crypto.seal_bytes(b"x", "rotation:a", self.t.name, "none")
        self.assertFalse(info["encrypted"]); self.assertTrue(info["warning"])
        self.assertEqual(crypto.unseal_bytes(blob, "rotation:a", self.t.name), b"x")

    def test_parse_envelope_legacy_plaintext(self):
        self.assertIsNone(crypto.parse_envelope(b"plain-password"))
        with self.assertRaises(crypto.CryptoError):
            crypto.unseal_bytes(b"plain-password", "a", self.t.name)

    def test_tampered_ciphertext_fails(self):
        modes = self._modes()
        if not modes:
            self.skipTest("no encryption backend")
        blob, _ = crypto.seal_bytes(b"x" * 32, "a", self.t.name, modes[0])
        env = json.loads(blob); ct = env["ct_b64"]
        env["ct_b64"] = ("A" if ct[0] != "A" else "B") + ct[1:]
        with self.assertRaises(crypto.CryptoError):
            crypto.unseal_bytes(json.dumps(env).encode(), "a", self.t.name)

    def test_secure_wipe(self):
        p = Path(self.t.name) / "f"; p.write_bytes(b"secret")
        self.assertTrue(crypto.secure_wipe(p)); self.assertFalse(p.exists())
        self.assertTrue(crypto.secure_wipe(p))

    def test_key_files_private(self):
        if "aesgcm" not in self._modes():
            self.skipTest("cryptography missing")
        crypto.seal_bytes(b"x", "a", self.t.name, "aesgcm")
        for k in (Path(self.t.name) / "keys").glob("*"):
            if k.is_file():
                self.assertEqual(stat.S_IMODE(k.stat().st_mode), 0o600)

    def test_status_shape(self):
        st = crypto.status(self.t.name, "auto")
        for k in ("requested", "selected", "encrypted", "available"):
            self.assertIn(k, st)


if __name__ == "__main__":
    unittest.main()
