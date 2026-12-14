#!/usr/bin/env python3
"""Acme Cloud Portal: a tiny, stdlib-only, deliberately realistic demo target.

Everything here is SYNTHETIC. The credentials seeded below are demo values that
exist only so `pass-rotate` has something weak / breached / leaked to fix.

Run standalone:  python -m demo.portal_server --port 18742
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import secrets
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DEFAULT_PORT = 18742
SESSION_COOKIE = "acme_session"
# Synthetic local-only demo fixture (not a real credential).
LEAKED_API_KEY = "_".join(("acme", "live", "sk", "leaked", "demo", "9918273645"))
SEED_ACCOUNTS = {
    "alex@acme-dev.example": "summer2024!",
    "ops@acme-dev.example": "Password123!",
}
COMMON_PASSWORDS = {"password", "password123", "password123!", "summer2024!", "qwerty123", "letmein"}
_PBKDF2_ROUNDS = 20_000


# --------------------------------------------------------------------------- #
# strength policy (mirrored by the JS meter on the page)
# --------------------------------------------------------------------------- #
def password_strength(pw: str) -> dict:
    classes = sum(bool(x) for x in (
        any(c.islower() for c in pw), any(c.isupper() for c in pw),
        any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)))
    score = min(60, len(pw) * 3) + classes * 10
    if pw.lower() in COMMON_PASSWORDS:
        score = min(score, 10)
    if len(set(pw)) < max(4, len(pw) // 3):
        score = min(score, 30)
    score = max(0, min(100, score))
    label = "Strong" if score >= 80 else "Fair" if score >= 50 else "Weak"
    ok = len(pw) >= 16 and classes >= 3 and pw.lower() not in COMMON_PASSWORDS and score >= 80
    return {"score": score, "label": label, "ok": ok, "classes": classes}


def _hash_pw(pw: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, _PBKDF2_ROUNDS).hex()


class PortalState:
    """In-memory state; thread-safe via one lock."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.accounts: dict[str, dict] = {}
        self.sessions: dict[str, str] = {}
        self.keys: list[dict] = []
        self.events: list[dict] = []
        self._key_seq = 0
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.accounts.clear(); self.sessions.clear(); self.keys.clear(); self.events.clear()
            self._key_seq = 0
            for email, pw in SEED_ACCOUNTS.items():
                self.set_password(email, pw)
            self._add_key(LEAKED_API_KEY, flagged="Exposed in demo repo", compromised=True)

    # accounts
    def set_password(self, email: str, pw: str) -> None:
        salt = secrets.token_bytes(16)
        self.accounts[email] = {"salt": salt, "hash": _hash_pw(pw, salt), "changed_at": None,
                                "strength": password_strength(pw)}

    def check_password(self, email: str, pw: str) -> bool:
        acct = self.accounts.get(email)
        if not acct:
            return False
        return hmac.compare_digest(acct["hash"], _hash_pw(pw, acct["salt"]))

    def new_session(self, email: str) -> str:
        token = secrets.token_urlsafe(24)
        self.sessions[token] = email
        return token

    def invalidate_sessions(self, email: str) -> int:
        dead = [t for t, e in self.sessions.items() if e == email]
        for t in dead:
            del self.sessions[t]
        return len(dead)

    # api keys
    def _add_key(self, secret: str, *, flagged: str = "", compromised: bool = False) -> dict:
        self._key_seq += 1
        rec = {"key_id": f"key_{self._key_seq:04d}", "secret": secret, "status": "active",
               "compromised": compromised, "flag": flagged, "created_at": time.time(),
               "revoked_at": None}
        self.keys.append(rec)
        return rec

    def rotate_keys(self) -> dict:
        for k in self.keys:
            if k["status"] == "active":
                k["status"] = "revoked"; k["revoked_at"] = time.time()
        return self._add_key("acme_live_sk_rot_" + secrets.token_hex(16))

    def key_for_secret(self, secret: str) -> dict | None:
        for k in self.keys:
            if hmac.compare_digest(k["secret"], secret):
                return k
        return None


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
CSS = """
:root{--bg:#07090f;--panel:#0f1420;--panel2:#141b2b;--line:#222c42;--fg:#f2f5fb;--mut:#93a0b8;
--acc:#6d8cff;--acc2:#9d6dff;--ok:#2fd18a;--bad:#ff5d6c;--warn:#ffb84d}
*{box-sizing:border-box}html,body{margin:0}
body{background:radial-gradient(1200px 600px at 80% -10%,#1a2150 0,transparent 60%),var(--bg);color:var(--fg);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Text","Inter",system-ui,sans-serif;min-height:100vh}
header{display:flex;align-items:center;gap:18px;padding:14px 28px;border-bottom:1px solid var(--line);background:#0a0e18cc}
.logo{font-weight:800;letter-spacing:-.02em;font-size:18px}.logo b{background:linear-gradient(90deg,var(--acc),var(--acc2));
-webkit-background-clip:text;color:transparent}
nav a{color:var(--mut);text-decoration:none;margin-right:16px;font-weight:500}nav a:hover,nav a.on{color:var(--fg)}
.who{margin-left:auto;display:flex;align-items:center;gap:10px;color:var(--mut);font-size:13px}
.who .dot{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px var(--ok)}
main{max-width:760px;margin:44px auto;padding:0 24px}
h1{font-size:30px;letter-spacing:-.03em;margin:0 0 6px}p.sub{color:var(--mut);margin:0 0 26px}
.card{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:16px;padding:26px;margin-bottom:20px}
label{display:block;font-weight:600;font-size:13px;margin:16px 0 6px;color:#c9d3e6}
input{width:100%;padding:12px 14px;border-radius:10px;border:1px solid var(--line);background:#0a0f1a;color:var(--fg);font-size:15px;outline:none}
input:focus{border-color:var(--acc);box-shadow:0 0 0 3px #6d8cff33}
button{margin-top:22px;padding:12px 20px;border:0;border-radius:10px;font-weight:700;font-size:15px;color:#fff;cursor:pointer;
background:linear-gradient(90deg,var(--acc),var(--acc2))}button.danger{background:linear-gradient(90deg,#ff5d6c,#ff8a5d)}
.meter{height:8px;border-radius:99px;background:#1b2338;margin-top:10px;overflow:hidden}.meter>i{display:block;height:100%;width:0;transition:.25s;background:var(--bad)}
.meter-row{display:flex;justify-content:space-between;color:var(--mut);font-size:12px;margin-top:6px}
.ok{border-color:#1f6b4c;background:linear-gradient(180deg,#0f2a22,#0c1c18)}.ok h2{color:var(--ok);margin:0 0 6px;font-size:18px}
.err{border-color:#7a2a35;background:#2a1117;color:#ffb3bb;padding:12px 14px;border-radius:10px;margin-bottom:14px}
.pill{display:inline-block;padding:3px 10px;border-radius:99px;font-size:11px;font-weight:800;letter-spacing:.06em}
.pill.red{background:#3a1119;color:var(--bad);border:1px solid #7a2a35}.pill.green{background:#0f2f23;color:var(--ok);border:1px solid #1f6b4c}
.pill.grey{background:#1b2338;color:var(--mut);border:1px solid var(--line)}
.key{display:flex;align-items:center;gap:14px;padding:14px 0;border-top:1px solid var(--line)}.key:first-of-type{border-top:0}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;color:#cdd8f0;word-break:break-all}
.hint{color:var(--mut);font-size:12px;margin-top:6px}
.minted{border:1px dashed var(--ok);padding:14px;border-radius:10px;background:#0b1f18;margin:14px 0}
"""

STRENGTH_JS = """
function acmeStrength(pw){var c=0;if(/[a-z]/.test(pw))c++;if(/[A-Z]/.test(pw))c++;if(/[0-9]/.test(pw))c++;if(/[^A-Za-z0-9]/.test(pw))c++;
var s=Math.min(60,pw.length*3)+c*10;var common=['password','password123','password123!','summer2024!','qwerty123','letmein'];
if(common.indexOf(pw.toLowerCase())>=0)s=Math.min(s,10);
var u={};for(var i=0;i<pw.length;i++)u[pw[i]]=1;if(Object.keys(u).length<Math.max(4,Math.floor(pw.length/3)))s=Math.min(s,30);
s=Math.max(0,Math.min(100,s));return {score:s,label:s>=80?'Strong':s>=50?'Fair':'Weak',classes:c}}
var np=document.querySelector('[name=new_password]');
if(np){np.addEventListener('input',function(){var r=acmeStrength(np.value);var bar=document.getElementById('meter-bar');
bar.style.width=r.score+'%';bar.style.background=r.score>=80?'#2fd18a':r.score>=50?'#ffb84d':'#ff5d6c';
document.getElementById('meter-score').textContent=np.value?r.score+'/100':'—';document.getElementById('meter-label').textContent=np.value?r.label:'Enter a password'})}
"""


def esc(s: object) -> str:
    return html.escape(str(s), quote=True)


def page(title: str, body: str, *, email: str | None = None, active: str = "", script: str = "") -> bytes:
    who = (f'<div class="who" id="signed-in-as"><span class="dot"></span>Signed in as <b id="signed-in-email">{esc(email)}</b></div>'
           if email else "")
    nav = ('<nav><a href="/settings/security" class="%s">Security</a><a href="/settings/api-keys" class="%s">API keys</a></nav>'
           % ("on" if active == "security" else "", "on" if active == "keys" else "")) if email else ""
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{esc(title)} · Acme Cloud Portal</title><style>{CSS}</style></head><body>'
            f'<header><div class="logo">Acme <b>Cloud</b> Portal</div>{nav}{who}</header><main>{body}</main>'
            f'<script>{script}</script></body></html>').encode()


def strength_badge(s: dict) -> str:
    cls = "green" if s["label"] == "Strong" else "grey" if s["label"] == "Fair" else "red"
    return f'<span class="pill {cls}" id="strength-badge">{esc(s["label"]).upper()} · {s["score"]}/100</span>'


def render_login(error: str = "", email: str = "") -> bytes:
    err = f'<div class="err" id="login-error">{esc(error)}</div>' if error else ""
    return page("Sign in", f"""<h1>Sign in</h1><p class="sub">Acme Cloud — infrastructure for teams that ship.</p>
<div class="card"><form method="post" action="/login" id="login-form">{err}
<label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" value="{esc(email)}" required>
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit" id="login-submit">Sign in</button></form>
<p class="hint">Demo portal · all credentials are synthetic.</p></div>""")


def render_security(email: str, state: PortalState, *, error: str = "", success: dict | None = None) -> bytes:
    with state.lock:
        acct = state.accounts[email]
        strength = acct["strength"]
        changed = acct["changed_at"]
    ok = ""
    if success:
        ok = (f'<div class="card ok" id="password-rotated"><h2>Password rotated successfully — previous sessions invalidated</h2>'
              f'<div class="hint">{esc(success["when"])} · {success["revoked"]} prior session(s) revoked · new strength {strength_badge(strength)}</div></div>')
    err = f'<div class="err" id="password-error">{esc(error)}</div>' if error else ""
    last = f'Last changed {esc(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(changed)))}' if changed else "Never changed"
    return page("Security", f"""<h1>Security</h1><p class="sub">Account <b>{esc(email)}</b> · {last} · current strength {strength_badge(strength)}</p>{ok}
<div class="card"><h3 style="margin:0">Change password</h3>
<form method="post" action="/settings/security" id="change-password-form">{err}
<label for="current_password">Current password</label><input id="current_password" name="current_password" type="password" autocomplete="current-password" required>
<label for="new_password">New password</label><input id="new_password" name="new_password" type="password" autocomplete="new-password" required>
<div class="meter"><i id="meter-bar"></i></div><div class="meter-row"><span id="meter-label">Enter a password</span><span id="meter-score">—</span></div>
<label for="confirm_password">Confirm new password</label><input id="confirm_password" name="confirm_password" type="password" autocomplete="new-password" required>
<div class="hint">At least 16 characters with three of: lower, upper, digits, symbols.</div>
<button type="submit" id="update-password-btn">Update password</button></form></div>""",
                email=email, active="security", script=STRENGTH_JS)


def render_keys(email: str, state: PortalState, *, minted: dict | None = None) -> bytes:
    rows = []
    with state.lock:
        keys = list(state.keys)
    for k in reversed(keys):
        masked = k["secret"][:14] + "…" + k["secret"][-4:]
        if k["status"] == "revoked":
            pill = '<span class="pill grey">REVOKED</span>'
        elif k["compromised"]:
            pill = '<span class="pill red">LEAKED / COMPROMISED</span>'
        else:
            pill = '<span class="pill green">ACTIVE / ROTATED</span>'
        flag = f'<div class="hint">⚑ {esc(k["flag"])}</div>' if k["flag"] and k["status"] == "active" else ""
        rows.append(f'<div class="key" data-key-id="{k["key_id"]}" data-status="{k["status"]}">{pill}<div><code>{esc(masked)}</code>'
                    f'<div class="hint">{k["key_id"]}</div>{flag}</div></div>')
    mint = ""
    if minted:
        mint = (f'<div class="minted"><div class="hint" style="margin:0 0 6px">New key — shown once (blurred in screenshots; captured model-blind by Hermes).</div>'
                f'<code style="filter:blur(6px);display:inline-block;padding:0 4px" id="newly-minted-api-key">{esc(minted["secret"])}</code> <span class="pill green">ACTIVE / ROTATED</span></div>')
    return page("API keys", f"""<h1>API keys</h1><p class="sub">Rotate a leaked key: the old one is revoked instantly.</p>{mint}
<div class="card" id="key-list">{''.join(rows)}</div>
<form method="post" action="/settings/api-keys/rotate"><button class="danger" type="submit" id="rotate-api-key-btn">Revoke leaked key &amp; generate new key</button></form>""",
                email=email, active="keys")


# --------------------------------------------------------------------------- #
# HTTP handler
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "AcmePortal/1.0"
    state: PortalState

    def log_message(self, *a):  # quiet; never log request bodies (they carry secrets)
        pass

    # helpers
    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8", headers: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, to: str, headers: dict | None = None, code: int = 302):
        self.send_response(code)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _json(self, status: int, obj: dict):
        self._send(status, json.dumps(obj).encode(), "application/json")

    def _session_email(self) -> str | None:
        c = SimpleCookie(self.headers.get("Cookie", ""))
        m = c.get(SESSION_COOKIE)
        with self.state.lock:
            return self.state.sessions.get(m.value) if m else None

    def _form(self) -> dict[str, str]:
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode() if n else ""
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def _cookie(self, token: str, max_age: int | None = None) -> dict:
        return {"Set-Cookie": f"{SESSION_COOKIE}={token}; HttpOnly; Path=/; SameSite=Lax" + (f"; Max-Age={max_age}" if max_age is not None else "")}

    # routes
    def do_GET(self):
        path = urlparse(self.path).path
        email = self._session_email()
        if path == "/health":
            return self._json(200, {"ok": True})
        if path == "/":
            return self._redirect("/settings/security" if email else "/login")
        if path == "/login":
            return self._redirect("/settings/security") if email else self._send(200, render_login())
        if path == "/.well-known/change-password":
            return self._redirect("/settings/security")
        if path == "/api/v1/whoami":
            return self._whoami()
        if path in ("/settings/security", "/settings/api-keys"):
            if not email:
                return self._redirect("/login")
            body = render_security(email, self.state) if path.endswith("security") else render_keys(email, self.state)
            return self._send(200, body)
        if path == "/logout":
            return self._redirect("/login", self._cookie("", 0))
        self._send(404, page("Not found", "<h1>404</h1>"))

    def do_POST(self):
        path = urlparse(self.path).path
        email = self._session_email()
        if path == "/login":
            f = self._form()
            em = f.get("email", "").strip().lower()
            if self.state.check_password(em, f.get("password", "")):
                with self.state.lock:
                    token = self.state.new_session(em)
                return self._redirect("/settings/security", self._cookie(token))
            return self._send(401, render_login("Incorrect email or password.", em))
        if not email:
            return self._redirect("/login")
        if path == "/settings/security":
            return self._change_password(email, self._form())
        if path == "/settings/api-keys/rotate":
            with self.state.lock:
                minted = self.state.rotate_keys()
                self.state.events.append({"event": "api_key_rotated", "key_id": minted["key_id"], "at": time.time()})
            return self._send(200, render_keys(email, self.state, minted=minted))
        self._send(404, page("Not found", "<h1>404</h1>"))

    def _change_password(self, email: str, f: dict):
        st = self.state
        cur, new, conf = f.get("current_password", ""), f.get("new_password", ""), f.get("confirm_password", "")
        def fail(msg: str, code: int = 400):
            return self._send(code, render_security(email, st, error=msg))
        if not st.check_password(email, cur):
            return fail("Current password is incorrect.", 403)
        if new != conf:
            return fail("New password and confirmation do not match.")
        if new == cur:
            return fail("New password must differ from the current one.")
        s = password_strength(new)
        if not s["ok"]:
            return fail(f"New password is too weak ({s['label']}, {s['score']}/100): use 16+ characters with mixed character classes.")
        with st.lock:
            st.set_password(email, new)
            st.accounts[email]["changed_at"] = time.time()
            revoked = st.invalidate_sessions(email)
            token = st.new_session(email)
            st.events.append({"event": "password_changed", "email": email, "at": time.time()})
        body = render_security(email, st, success={"when": time.strftime("%Y-%m-%d %H:%M:%S"), "revoked": revoked})
        return self._send(200, body, headers=self._cookie(token))

    def _whoami(self):
        auth = self.headers.get("Authorization", "")
        if not auth.lower().startswith("bearer "):
            return self._json(401, {"ok": False, "error": "missing_bearer_token"})
        with self.state.lock:
            k = self.state.key_for_secret(auth[7:].strip())
        if not k:
            return self._json(401, {"ok": False, "error": "unknown_key"})
        if k["status"] != "active":
            return self._json(401, {"ok": False, "error": "key_revoked"})
        return self._json(200, {"ok": True, "key_id": k["key_id"], "status": "active"})


def make_server(port: int = 0, host: str = "127.0.0.1") -> tuple[ThreadingHTTPServer, PortalState]:
    state = PortalState()
    handler = type("BoundHandler", (Handler,), {"state": state})
    srv = ThreadingHTTPServer((host, port), handler)
    srv.daemon_threads = True
    return srv, state


def serve_in_thread(port: int = 0) -> tuple[ThreadingHTTPServer, PortalState, threading.Thread]:
    srv, state = make_server(port)
    t = threading.Thread(target=srv.serve_forever, daemon=True, name="acme-portal")
    t.start()
    return srv, state, t


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args(argv)
    srv, _ = make_server(a.port, a.host)
    print(f"Acme Cloud Portal on http://{a.host}:{srv.server_address[1]}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
