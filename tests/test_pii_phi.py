import os, tempfile, unittest
from pathlib import Path
from _helpers import ROOT  # noqa: F401
from pass_rotate import pii_phi as P

VISA = "4111111111111111"      # public test PAN, Luhn-valid
SSN = "123-45-6789"
IBAN = "GB82WEST12345698765432"  # published example IBAN
ABA = "021000021"


class ChecksumTests(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(P.luhn_ok(VISA)); self.assertFalse(P.luhn_ok("4111111111111112"))

    def test_aba(self):
        self.assertTrue(P.aba_ok(ABA)); self.assertFalse(P.aba_ok("021000022"))

    def test_iban(self):
        self.assertTrue(P.iban_ok(IBAN)); self.assertFalse(P.iban_ok("GB82WEST12345698765433"))

    def test_npi(self):
        self.assertTrue(P.npi_ok("1234567893")); self.assertFalse(P.npi_ok("1234567890"))

    def test_ssn_rejects_invalid_areas(self):
        self.assertTrue(P.ssn_ok("123", "45", "6789")); self.assertFalse(P.ssn_ok("000", "12", "3456"))
        self.assertFalse(P.ssn_ok("666", "12", "3456")); self.assertFalse(P.ssn_ok("900", "12", "3456"))


class SanitizeTests(unittest.TestCase):
    def test_redact(self):
        out, found = P.sanitize_egress(f"ssn {SSN} card {VISA}")
        self.assertNotIn(SSN, out); self.assertNotIn(VISA, out)
        self.assertIn("[REDACTED:US_SSN]", out)
        self.assertTrue(found)

    def test_pseudonymize_is_stable_tokens(self):
        out, _ = P.sanitize_egress(f"{SSN} and {SSN}", mode="pseudonymize")
        self.assertNotIn(SSN, out); self.assertIn("[PII_US_SSN_1]", out)

    def test_checksum_failures_not_flagged(self):
        out, found = P.sanitize_egress("order 4111111111111112 ref 000-12-3456")
        self.assertEqual(out, "order 4111111111111112 ref 000-12-3456"); self.assertFalse(found)

    def test_clean_text(self):
        out, found = P.sanitize_egress("hello world"); self.assertEqual(out, "hello world"); self.assertEqual(found, [])


class ScanTests(unittest.TestCase):
    def test_scan_text_never_returns_raw(self):
        r = P.scan_pii_phi(f"ssn {SSN} card {VISA}", is_path=False)
        blob = repr(r)
        self.assertNotIn(SSN, blob); self.assertNotIn(VISA, blob)
        self.assertFalse(r["frontier_safe"]); self.assertIn("privacy_tier", r)

    def test_scan_clean(self):
        r = P.scan_pii_phi("nothing sensitive", is_path=False)
        self.assertTrue(r["frontier_safe"]); self.assertEqual(r["entities"], {})

    def test_scan_file_and_dir(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "a.txt").write_text(f"x {SSN}")
            (Path(t) / "b.txt").write_text("clean")
            r = P.scan_pii_phi(t)
            self.assertNotIn(SSN, repr(r)); self.assertTrue(r["entities"])

    def test_engines_report(self):
        e = P.engines(); self.assertIn("presidio", e); self.assertIn("gliner", e)


if __name__ == "__main__":
    unittest.main()
