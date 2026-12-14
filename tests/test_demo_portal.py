"""Stdlib-only tests for the Acme demo portal and the CDP helper layer."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import socket
import sys
import threading
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from demo import cua_chrome_driver as cdpmod  # noqa: E402
from demo import portal_server as portal  # noqa: E402

STRONG = "Zx9#kLm2$Qr7!vTb4&Nw8@Hd"
STRONG2 = "Qp3!wErT7#yUi9$oPa5%sDfG"


class Client:
    """Tiny cookie-keeping, non-redirect-following HTTP client."""

    def __init__(self, port: int):
        self.port, self.cookie = port, None

    def req(self, method: str, path: str, form: dict | None = None, headers: dict | None = None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = dict(headers or {})
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            h["Content-Type"] = "application/x-www-form-urlencoded"
        if self.cookie:
            h["Cookie"] = self.cookie
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read().decode()
        sc = r.getheader("Set-Cookie")
        if sc:
            self.cookie = sc.split(";")[0] if not sc.split(";")[0].endswith("=") else None
        out = (r.status, data, r.getheader("Location"), sc)
        c.close()
        return out

    def login(self, email="alex@acme-dev.example", pw="summer2024!"):
        return self.req("POST", "/login", {"email": email, "password": pw})


class PortalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.state, _ = portal.serve_in_thread(0)
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def setUp(self):
        self.state.reset()
        self.c = Client(self.port)

    def test_health(self):
        s, body, *_ = self.c.req("GET", "/health")
        self.assertEqual((s, json.loads(body)), (200, {"ok": True}))

    def test_root_redirects_by_auth(self):
        s, _, loc, _ = self.c.req("GET", "/")
        self.assertEqual((s, loc), (302, "/login"))
        self.c.login()
        s, _, loc, _ = self.c.req("GET", "/")
        self.assertEqual((s, loc), (302, "/settings/security"))

    def test_login_form_markup(self):
        s, body, *_ = self.c.req("GET", "/login")
        self.assertEqual(s, 200)
        for needle in ('name="email"', 'name="password"', 'type="submit"', "Acme"):
            self.assertIn(needle, body)

    def test_login_success_sets_httponly_cookie_and_header(self):
        s, _, loc, cookie = self.c.login()
        self.assertEqual((s, loc), (302, "/settings/security"))
        self.assertIn("HttpOnly", cookie)
        _, body, *_ = self.c.req("GET", "/settings/security")
        self.assertIn("signed-in-email", body)
        self.assertIn("alex@acme-dev.example", body)

    def test_login_failure_401(self):
        s, body, *_ = self.c.login(pw="nope")
        self.assertEqual(s, 401)
        self.assertIn("Incorrect email or password", body)
        s, *_ = self.c.req("GET", "/settings/security")
        self.assertEqual(s, 302)  # still signed out

    def test_second_seeded_account(self):
        s, *_ = self.c.login("ops@acme-dev.example", "Password123!")
        self.assertEqual(s, 302)

    def test_well_known_change_password_redirects(self):
        s, _, loc, _ = self.c.req("GET", "/.well-known/change-password")
        self.assertEqual((s, loc), (302, "/settings/security"))

    def test_security_requires_login(self):
        s, _, loc, _ = self.c.req("GET", "/settings/security")
        self.assertEqual((s, loc), (302, "/login"))

    def test_security_page_fields(self):
        self.c.login()
        _, body, *_ = self.c.req("GET", "/settings/security")
        for needle in ('name="current_password"', 'autocomplete="current-password"', 'name="new_password"',
                       'name="confirm_password"', 'autocomplete="new-password"', "meter-bar", "acmeStrength"):
            self.assertIn(needle, body)

    def test_password_change_wrong_current(self):
        self.c.login()
        s, body, *_ = self.c.req("POST", "/settings/security", {
            "current_password": "wrong", "new_password": STRONG, "confirm_password": STRONG})
        self.assertEqual(s, 403)
        self.assertIn("Current password is incorrect", body)
        self.assertTrue(self.state.check_password("alex@acme-dev.example", "summer2024!"))

    def test_password_change_rejects_weak(self):
        self.c.login()
        for weak in ("short1!", "alllowercaseletters", "Password123!"):
            s, body, *_ = self.c.req("POST", "/settings/security", {
                "current_password": "summer2024!", "new_password": weak, "confirm_password": weak})
            self.assertEqual(s, 400, weak)
            self.assertIn("too weak", body)
        self.assertTrue(self.state.check_password("alex@acme-dev.example", "summer2024!"))

    def test_password_change_mismatch(self):
        self.c.login()
        s, body, *_ = self.c.req("POST", "/settings/security", {
            "current_password": "summer2024!", "new_password": STRONG, "confirm_password": STRONG2})
        self.assertEqual(s, 400)
        self.assertIn("do not match", body)

    def test_password_change_success_invalidates_old_sessions(self):
        other = Client(self.port); other.login()                 # a second, older session
        self.c.login()
        s, body, *_ = self.c.req("POST", "/settings/security", {
            "current_password": "summer2024!", "new_password": STRONG, "confirm_password": STRONG})
        self.assertEqual(s, 200)
        self.assertIn("Password rotated successfully — previous sessions invalidated", body)
        self.assertIn("STRONG", body)
        self.assertNotIn(STRONG, body)                            # never echoed back
        self.assertEqual(other.req("GET", "/settings/security")[0], 302)   # old session dead
        self.assertEqual(self.c.req("GET", "/settings/security")[0], 200)  # fresh session alive
        fresh = Client(self.port)
        self.assertEqual(fresh.login(pw="summer2024!")[0], 401)   # old password dead
        self.assertEqual(fresh.login(pw=STRONG)[0], 302)          # new password works

    def test_api_keys_before_rotation(self):
        self.c.login()
        _, body, *_ = self.c.req("GET", "/settings/api-keys")
        self.assertIn("LEAKED / COMPROMISED", body)
        self.assertIn("Exposed in demo repo", body)
        self.assertIn("rotate-api-key-btn", body)
        self.assertNotIn("newly-minted-api-key", body)
        self.assertNotIn(portal.LEAKED_API_KEY, body)             # list view masks the secret

    def test_whoami_leaked_then_rotated(self):
        auth = lambda k: {"Authorization": f"Bearer {k}"}         # noqa: E731
        s, body, *_ = self.c.req("GET", "/api/v1/whoami", headers=auth(portal.LEAKED_API_KEY))
        self.assertEqual(s, 200)
        j = json.loads(body)
        self.assertEqual((j["ok"], j["status"]), (True, "active"))
        self.c.login()
        s, body, *_ = self.c.req("POST", "/settings/api-keys/rotate", {})
        self.assertEqual(s, 200)
        self.assertIn("newly-minted-api-key", body)
        self.assertIn("REVOKED", body)
        self.assertIn("ACTIVE / ROTATED", body)
        new_key = body.split('id="newly-minted-api-key">')[1].split("<")[0]
        self.assertTrue(new_key.startswith("acme_live_sk_rot_"))
        s, body, *_ = self.c.req("GET", "/api/v1/whoami", headers=auth(portal.LEAKED_API_KEY))
        self.assertEqual((s, json.loads(body)), (401, {"ok": False, "error": "key_revoked"}))
        s, body, *_ = self.c.req("GET", "/api/v1/whoami", headers=auth(new_key))
        self.assertEqual(s, 200)
        self.assertTrue(json.loads(body)["ok"])
        _, body, *_ = self.c.req("GET", "/settings/api-keys")     # minted key shown once only
        self.assertNotIn("newly-minted-api-key", body)
        self.assertNotIn(new_key, body)

    def test_whoami_errors(self):
        self.assertEqual(self.c.req("GET", "/api/v1/whoami")[0], 401)
        self.assertEqual(self.c.req("GET", "/api/v1/whoami", headers={"Authorization": "Bearer bogus"})[0], 401)

    def test_rotate_requires_login(self):
        s, _, loc, _ = self.c.req("POST", "/settings/api-keys/rotate", {})
        self.assertEqual((s, loc), (302, "/login"))

    def test_strength_policy(self):
        self.assertFalse(portal.password_strength("summer2024!")["ok"])
        self.assertFalse(portal.password_strength("Password123!")["ok"])
        self.assertTrue(portal.password_strength(STRONG)["ok"])
        self.assertEqual(portal.password_strength(STRONG)["label"], "Strong")


class HibpFixtureTests(unittest.TestCase):
    def test_fixture_sha1s_are_exact(self):
        fx = json.loads((ROOT / "demo" / "hibp_demo_fixtures.json").read_text())
        for pw in ("Password123!", "summer2024!"):
            h = hashlib.sha1(pw.encode()).hexdigest().upper()
            self.assertGreater(fx[h], 0)  # flat {SHA1: count}: the format pass_rotate.auditor.Hibp loads
        self.assertTrue(hashlib.sha1(b"Password123!").hexdigest().upper().startswith("49EFEF5F"))

    def test_leaked_repo_contains_key(self):
        for name in ("app.py.sample", ".env.example", "deploy_notes.txt"):
            self.assertIn(portal.LEAKED_API_KEY, (ROOT / "demo" / "sample_leaked_repo" / name).read_text())


# --------------------------------------------------------------------------- #
# CDP helper units
# --------------------------------------------------------------------------- #
class FrameTests(unittest.TestCase):
    def _roundtrip(self, payload: bytes):
        a, b = socket.socketpair()
        b.settimeout(10)
        t = threading.Thread(target=a.sendall, args=(cdpmod.encode_frame(payload, 0x1, mask=True),))
        t.start()
        op, fin, data = cdpmod.read_frame(b)
        t.join()
        a.close(); b.close()
        return op, fin, data

    def test_small_medium_large_frames(self):
        for n in (5, 125, 126, 70_000):
            op, fin, data = self._roundtrip(b"x" * n)
            self.assertEqual((op, fin, len(data)), (1, True, n))

    def test_masked_payload_differs_on_wire(self):
        raw = cdpmod.encode_frame(b"hello", 0x1, mask=True)
        self.assertNotIn(b"hello", raw)
        self.assertEqual(raw[1] & 0x80, 0x80)


class FakeCDPServer:
    """Accepts one WS connection; answers each JSON request via `handler(msg)->result`."""

    def __init__(self, handler):
        self.handler = handler
        self.srv = socket.socket(); self.srv.bind(("127.0.0.1", 0)); self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.requests: list[dict] = []
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        conn, _ = self.srv.accept()
        req = b""
        while b"\r\n\r\n" not in req:
            req += conn.recv(4096)
        key = [l.split(b": ")[1] for l in req.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key")][0]
        acc = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + acc + b"\r\n\r\n")
        try:
            while True:
                op, _, data = cdpmod.read_frame(conn)
                if op == 8:
                    break
                msg = json.loads(data)
                self.requests.append(msg)
                conn.sendall(cdpmod.encode_frame(json.dumps({"id": msg["id"], "result": self.handler(msg)}).encode(), 1, mask=False))
        except Exception:
            pass
        finally:
            conn.close()
            self.srv.close()


class CDPHelperTests(unittest.TestCase):
    SECRET = "S3cr3t!Value#never-print-me-9911"

    def test_handshake_and_call(self):
        fake = FakeCDPServer(lambda m: {"echo": m["method"]})
        cdp = cdpmod.CDP(f"ws://127.0.0.1:{fake.port}/devtools/page/x")
        self.assertEqual(cdp.call("Page.enable"), {"echo": "Page.enable"})
        cdp.close()

    def test_fill_expression_binds_origin_and_escapes(self):
        expr = cdpmod.build_fill_expression("http://127.0.0.1:1", "[name=new_password]", 'a"b\\c')
        self.assertIn("window.location.origin !== expected", expr)
        self.assertIn(json.dumps("http://127.0.0.1:1"), expr)
        self.assertIn(json.dumps('a"b\\c'), expr)
        self.assertIn("HTMLInputElement.prototype", expr)   # native value setter (React-safe)
        self.assertIn("dispatchEvent(new Event('input'", expr)

    def test_fill_success_returns_no_secret(self):
        fake = FakeCDPServer(lambda m: {"result": {"type": "object", "value": {"ok": True, "length": len(self.SECRET), "origin": "http://x"}}})
        cdp = cdpmod.CDP(f"ws://127.0.0.1:{fake.port}/")
        out = cdpmod.fill_origin_bound_field(cdp, "http://x", "#p", self.SECRET)
        self.assertEqual(out["length"], len(self.SECRET))
        self.assertNotIn(self.SECRET, json.dumps(out))
        self.assertIn(self.SECRET, json.dumps(fake.requests[0]))  # only on the wire to the browser
        cdp.close()

    def test_fill_origin_mismatch_raises_without_secret(self):
        fake = FakeCDPServer(lambda m: {"result": {"type": "object", "value": {"ok": False, "reason": "origin_mismatch", "origin": "https://evil.example"}}})
        cdp = cdpmod.CDP(f"ws://127.0.0.1:{fake.port}/")
        with self.assertRaises(cdpmod.CDPError) as cm:
            cdpmod.fill_origin_bound_field(cdp, "http://x", "#p", self.SECRET)
        self.assertIn("origin_mismatch", str(cm.exception))
        self.assertNotIn(self.SECRET, str(cm.exception))
        cdp.close()

    def test_js_exception_is_redacted(self):
        d = {"exceptionDetails": {"exception": {"description": f"Error near {self.SECRET}"}}}
        fake = FakeCDPServer(lambda m: d)
        cdp = cdpmod.CDP(f"ws://127.0.0.1:{fake.port}/")
        with self.assertRaises(cdpmod.CDPError) as cm:
            cdp.evaluate("boom", secrets=(self.SECRET,))
        self.assertNotIn(self.SECRET, str(cm.exception))
        cdp.close()

    def test_redact(self):
        self.assertEqual(cdpmod.redact("a SECRET b", "SECRET"), "a [REDACTED] b")

    def test_chrome_args_are_isolated(self):
        s = cdpmod.ChromeSession()
        try:
            args = " ".join(s.chrome_args())
            for flag in ("--use-mock-keychain", "--password-store=basic", "--remote-debugging-port=",
                         "--window-size=1280,820", "--no-first-run", f"--user-data-dir={s.tmpdir}"):
                self.assertIn(flag, args)
            self.assertNotIn("Application Support/Google/Chrome", args)
        finally:
            cdpmod.shutil.rmtree(s.tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
