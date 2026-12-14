"""Isolated Chrome + real cua-driver + model-blind CDP fill, stdlib only.

Security model (mirrors Hermes `browser_vault`):
  * Chrome is launched with a throwaway --user-data-dir, --use-mock-keychain and
    --password-store=basic: it never touches a real profile or the macOS Keychain.
  * Secrets are written into DOM inputs by `fill_origin_bound_field`, which checks
    `window.location.origin` *inside the browser* before touching the field.
    The secret value is never printed, logged, or echoed in an exception.
  * cua-driver provides background window discovery, AX clicks (no cursor theft)
    and window screenshots; CDP is the fallback for each.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

def _default_cua_bin() -> str:
    env = os.environ.get("CUA_DRIVER_BIN")
    if env:
        return env
    found = shutil.which("cua-driver")
    if found:
        return found
    tools_dir = Path.home() / ".hermes" / "tools"
    if tools_dir.is_dir():
        for cand in sorted(tools_dir.glob("cua-driver-*/CuaDriver.app/Contents/MacOS/cua-driver"), reverse=True):
            if cand.is_file():
                return str(cand)
    return "/Applications/CuaDriver.app/Contents/MacOS/cua-driver"


CHROME_BIN = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
CUA_BIN = _default_cua_bin()
WINDOW_W, WINDOW_H = 1280, 820


class CDPError(RuntimeError):
    pass


def redact(text: str, *secrets: str) -> str:
    """Strip any secret values from a string before it can reach a log/exception."""
    for s in secrets:
        if s:
            text = text.replace(s, "[REDACTED]")
    return text


# --------------------------------------------------------------------------- #
# Minimal RFC 6455 WebSocket client
# --------------------------------------------------------------------------- #
def encode_frame(payload: bytes, opcode: int = 0x1, mask: bool = True) -> bytes:
    n = len(payload)
    head = bytes([0x80 | opcode])
    mbit = 0x80 if mask else 0
    if n < 126:
        head += bytes([mbit | n])
    elif n < 65536:
        head += bytes([mbit | 126]) + struct.pack(">H", n)
    else:
        head += bytes([mbit | 127]) + struct.pack(">Q", n)
    if not mask:
        return head + payload
    key = os.urandom(4)
    return head + key + bytes(b ^ key[i % 4] for i, b in enumerate(payload))


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise CDPError("websocket closed")
        buf += chunk
    return bytes(buf)


def read_frame(sock: socket.socket) -> tuple[int, bool, bytes]:
    b1, b2 = _read_exact(sock, 2)
    fin, opcode = bool(b1 & 0x80), b1 & 0x0F
    n, masked = b2 & 0x7F, bool(b2 & 0x80)
    if n == 126:
        n = struct.unpack(">H", _read_exact(sock, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", _read_exact(sock, 8))[0]
    key = _read_exact(sock, 4) if masked else b""
    data = _read_exact(sock, n)
    if masked:
        data = bytes(b ^ key[i % 4] for i, b in enumerate(data))
    return opcode, fin, data


class WebSocket:
    def __init__(self, url: str, timeout: float = 30.0):
        u = urlparse(url)
        self.sock = socket.create_connection((u.hostname, u.port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CDPError("handshake closed")
            resp += chunk
        if b" 101 " not in resp.split(b"\r\n", 1)[0]:
            raise CDPError("websocket handshake refused: " + resp.split(b"\r\n", 1)[0].decode(errors="replace"))

    def send_text(self, text: str) -> None:
        self.sock.sendall(encode_frame(text.encode(), 0x1, mask=True))

    def recv_text(self) -> str:
        parts: list[bytes] = []
        while True:
            opcode, fin, data = read_frame(self.sock)
            if opcode == 0x9:                       # ping -> pong
                self.sock.sendall(encode_frame(data, 0xA, mask=True)); continue
            if opcode == 0x8:
                raise CDPError("websocket closed by peer")
            if opcode in (0x1, 0x0, 0x2):
                parts.append(data)
                if fin:
                    return b"".join(parts).decode()

    def close(self) -> None:
        try:
            self.sock.sendall(encode_frame(b"", 0x8, mask=True))
        except OSError:
            pass
        self.sock.close()


class CDP:
    def __init__(self, ws_url: str, timeout: float = 30.0):
        self.ws = WebSocket(ws_url, timeout)
        self._id = 0

    def call(self, method: str, params: dict | None = None, *, secrets: tuple[str, ...] = ()) -> dict:
        self._id += 1
        mid = self._id
        self.ws.send_text(json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(self.ws.recv_text())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise CDPError(redact(f"{method}: {msg['error']}", *secrets))
                return msg.get("result", {})

    def evaluate(self, expression: str, *, secrets: tuple[str, ...] = (), await_promise: bool = False):
        r = self.call("Runtime.evaluate", {"expression": expression, "returnByValue": True,
                                           "awaitPromise": await_promise}, secrets=secrets)
        if "exceptionDetails" in r:
            raise CDPError(redact("js exception: " + json.dumps(r["exceptionDetails"].get("exception", {}).get("description", "?")), *secrets))
        return r["result"].get("value")

    def close(self) -> None:
        self.ws.close()


# --------------------------------------------------------------------------- #
# Model-blind, origin-bound DOM helpers
# --------------------------------------------------------------------------- #
_FILL_JS = """(function(expected, selector, value){
  if (window.location.origin !== expected) return {ok:false, reason:'origin_mismatch', origin: window.location.origin};
  var el = document.querySelector(selector);
  if (!el) return {ok:false, reason:'selector_not_found'};
  var proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  var setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
  el.focus(); setter.call(el, value);
  el.dispatchEvent(new Event('input', {bubbles:true})); el.dispatchEvent(new Event('change', {bubbles:true}));
  return {ok:true, length: el.value.length, origin: window.location.origin};
})"""

_READ_JS = """(function(expected, selector){
  if (window.location.origin !== expected) return {ok:false, reason:'origin_mismatch', origin: window.location.origin};
  var el = document.querySelector(selector);
  if (!el) return {ok:false, reason:'selector_not_found'};
  return {ok:true, text: (el.value !== undefined && el.tagName==='INPUT' ? el.value : el.textContent).trim()};
})"""


def build_fill_expression(expected_origin: str, selector: str, secret_value: str) -> str:
    return f"{_FILL_JS}({json.dumps(expected_origin)},{json.dumps(selector)},{json.dumps(secret_value)})"


def fill_origin_bound_field(cdp: CDP, expected_origin: str, selector: str, secret_value: str) -> dict:
    """Fill `selector` only if the page origin matches. Returns metadata, never the secret."""
    res = cdp.evaluate(build_fill_expression(expected_origin, selector, secret_value), secrets=(secret_value,))
    if not res or not res.get("ok"):
        raise CDPError(redact(f"fill refused: {(res or {}).get('reason', 'unknown')} "
                              f"(origin={(res or {}).get('origin')})", secret_value))
    return {"ok": True, "selector": selector, "length": res["length"], "origin": res["origin"]}


def read_origin_bound_text(cdp: CDP, expected_origin: str, selector: str) -> str:
    """Return a field/element's text for the *caller to vault* (never to print)."""
    res = cdp.evaluate(f"{_READ_JS}({json.dumps(expected_origin)},{json.dumps(selector)})")
    if not res or not res.get("ok"):
        raise CDPError(f"read refused: {(res or {}).get('reason', 'unknown')}")
    return res["text"]


# --------------------------------------------------------------------------- #
# cua-driver
# --------------------------------------------------------------------------- #
class CuaDriver:
    def __init__(self, binary: str = CUA_BIN, session: str = "pass-rotate-demo"):
        self.binary, self.session = binary, session

    @property
    def available(self) -> bool:
        return os.access(self.binary, os.X_OK)

    def call(self, tool: str, args: dict | None = None, *, screenshot_out: str | None = None, timeout: float = 40.0) -> dict:
        cmd = [self.binary, "call", tool, json.dumps(args or {})]
        if screenshot_out:
            cmd += ["--screenshot-out-file", screenshot_out]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if p.returncode != 0:
            raise CDPError(f"cua-driver {tool} failed rc={p.returncode}: {p.stderr.strip()[:300]}")
        try:
            return json.loads(p.stdout)
        except json.JSONDecodeError:
            return {"raw": p.stdout}

    def health(self) -> dict:
        r = self.call("health_report")
        checks = r.get("checks", [])
        return {"version": r.get("build", {}).get("version"),
                "checks": {c["name"]: c["status"] for c in checks if "name" in c}}

    def find_window(self, pid: int, retries: int = 20) -> dict | None:
        for _ in range(retries):
            r = self.call("list_windows", {"pid": pid})
            wins = [w for w in r.get("windows", []) if w.get("layer", 0) == 0]
            if wins:
                return max(wins, key=lambda w: (w.get("bounds", {}).get("width", 0) or 0))
            time.sleep(0.5)
        return None

    def screenshot(self, pid: int, window_id: int, out: Path) -> bool:
        self.call("get_window_state", {"pid": pid, "window_id": window_id, "include_accessibility_tree": False,
                                       "screenshot_out_file": str(out)}, timeout=15.0)
        return out.exists() and out.stat().st_size > 0

    def click_label(self, pid: int, window_id: int, label: str) -> bool:
        """AX press on the first element whose label contains `label` (no cursor/focus theft)."""
        r = self.call("get_window_state", {"pid": pid, "window_id": window_id, "query": label,
                                           "tree_format": "elements", "include_screenshot": False}, timeout=15.0)
        if r.get("degraded"):
            raise CDPError("cua-driver degraded: " + str(r.get("degraded_reason", "?"))[:120])
        for el in r.get("elements", []):
            if label.lower() in str(el.get("label", "")).lower() and "AXPress" in json.dumps(el.get("actions", [])):
                self.call("click", {"pid": pid, "window_id": window_id, "element_token": el["element_token"]})
                return True
        return False


# --------------------------------------------------------------------------- #
# Chrome session
# --------------------------------------------------------------------------- #
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(url: str, timeout: float = 5.0):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read())


class ChromeSession:
    """One throwaway Chrome. Use as a context manager; always cleans up."""

    def __init__(self, chrome_bin: str = CHROME_BIN, cua: CuaDriver | None = None, headless: bool = False,
                 no_sandbox: bool | None = None):
        self.chrome_bin, self.cua, self.headless = chrome_bin, cua, headless
        # Chrome cannot start its own sandbox when this process already runs inside a macOS seatbelt
        # (agent sandboxes). Opt in via arg or PASS_ROTATE_CHROME_NO_SANDBOX=1; only ever used for the
        # throwaway profile visiting the localhost demo portal.
        self.no_sandbox = (os.environ.get("PASS_ROTATE_CHROME_NO_SANDBOX") == "1") if no_sandbox is None else no_sandbox
        self.tmpdir = Path(tempfile.mkdtemp(prefix="pass-rotate-chrome-"))
        self.port = free_port()
        self.proc: subprocess.Popen | None = None
        self.cdp: CDP | None = None
        self.window: dict | None = None
        self.screenshot_sources: list[str] = []
        self.cua_disabled_reason: str | None = None   # set when cua-driver is degraded (e.g. screen locked)

    def chrome_args(self) -> list[str]:
        a = [self.chrome_bin, f"--user-data-dir={self.tmpdir}", f"--remote-debugging-port={self.port}",
             "--remote-allow-origins=*", "--no-first-run", "--no-default-browser-check", "--password-store=basic",
             "--use-mock-keychain", f"--window-size={WINDOW_W},{WINDOW_H}", "--window-position=60,60",
             "--disable-sync", "--disable-background-networking", "--disable-save-password-bubble",
             "--disable-features=PasswordManagerOnboarding,PasswordLeakDetection,AutofillServerCommunication,Translate",
             "--disable-component-update", "--disable-breakpad", f"--crash-dumps-dir={self.tmpdir}/crashes",
             "--disable-extensions", "about:blank"]
        if self.headless:
            a.insert(1, "--headless=new")
        if self.no_sandbox:
            a.insert(1, "--no-sandbox")
        return a

    def __enter__(self) -> "ChromeSession":
        prefs = self.tmpdir / "Default"
        prefs.mkdir(parents=True, exist_ok=True)
        (prefs / "Preferences").write_text(json.dumps({"credentials_enable_service": False,
                                                       "profile": {"password_manager_enabled": False}}))
        self.proc = subprocess.Popen(self.chrome_args(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                http_json(f"http://127.0.0.1:{self.port}/json/version", 1)
                break
            except Exception:
                time.sleep(0.25)
        else:
            self.close()
            raise CDPError("Chrome did not expose CDP in time")
        try:
            self._attach_page()
        except Exception:
            self.close()
            raise
        if self.cua and self.cua.available:
            try:
                self.window = self.cua.find_window(self.proc.pid)
            except Exception:
                self.window = None
        return self

    def _attach_page(self, timeout: float = 30.0) -> None:
        end, last = time.time() + timeout, None
        while time.time() < end:
            try:
                pages = [t for t in http_json(f"http://127.0.0.1:{self.port}/json/list")
                         if t.get("type") == "page" and not t.get("url", "").startswith("chrome-extension")]
                if pages:
                    self.cdp = CDP(pages[0]["webSocketDebuggerUrl"])
                    self.cdp.call("Page.enable")
                    return
            except Exception as e:  # target still settling: retry
                last = e
                if self.cdp:
                    try: self.cdp.close()
                    except Exception: pass
                    self.cdp = None
            time.sleep(0.5)
        raise CDPError(f"could not attach to a Chrome page target: {last}")

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        if self.cdp:
            try:
                self.cdp.call("Browser.close")
            except Exception:
                pass
            try:
                self.cdp.close()
            except Exception:
                pass
            self.cdp = None
        if self.proc:
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except Exception:
                    self.proc.kill()
            self.proc = None
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    # navigation / interaction
    def navigate(self, url: str, settle: float = 0.6) -> str:
        assert self.cdp
        self.cdp.call("Page.navigate", {"url": url})
        self.wait_ready()
        time.sleep(settle)
        return self.cdp.evaluate("location.href")

    def wait_ready(self, timeout: float = 15.0) -> None:
        end = time.time() + timeout
        while time.time() < end:
            try:
                if self.cdp.evaluate("document.readyState") == "complete":
                    return
            except CDPError:
                pass
            time.sleep(0.1)
        raise CDPError("page did not reach readyState=complete")

    def origin(self) -> str:
        return self.cdp.evaluate("window.location.origin")

    def exists(self, selector: str) -> bool:
        return bool(self.cdp.evaluate(f"!!document.querySelector({json.dumps(selector)})"))

    def text(self, selector: str) -> str | None:
        return self.cdp.evaluate(f"(function(e){{return e?e.textContent.trim():null}})(document.querySelector({json.dumps(selector)}))")

    def click(self, selector: str, label: str | None = None, prefer_cua: bool = True) -> str:
        """Click via cua-driver AX press when possible, else CDP. Returns the method used."""
        before = self.cdp.evaluate("location.href")
        self.cdp.evaluate(f"document.querySelector({json.dumps(selector)}).scrollIntoView({{block:'center'}})")
        if prefer_cua and label and self.cua and self.window and not self.cua_disabled_reason:
            try:
                if self.cua.click_label(self.proc.pid, self.window["window_id"], label):
                    time.sleep(0.8)
                    self._wait_nav_idle()
                    return "cua-driver:ax-press"
            except Exception as e:
                self.cua_disabled_reason = str(e)[:160]
        r = self.cdp.evaluate(f"""(function(){{var e=document.querySelector({json.dumps(selector)});
          if(!e) return null; var b=e.getBoundingClientRect(); return {{x:b.left+b.width/2,y:b.top+b.height/2}}}})()""")
        if not r:
            raise CDPError(f"click target not found: {selector}")
        self.cdp.evaluate("window.__pr_marker = 1")
        for typ in ("mouseMoved", "mousePressed", "mouseReleased"):
            self.cdp.call("Input.dispatchMouseEvent", {"type": typ, "x": r["x"], "y": r["y"], "button": "left",
                                                       "clickCount": 1, "buttons": 1 if typ == "mousePressed" else 0})
        time.sleep(0.8)
        self._wait_nav_idle()
        try:  # a synthetic mouse click can be swallowed when the window is occluded: fall back to a DOM click
            if self.cdp.evaluate("window.__pr_marker === 1") and selector.startswith("#") and \
                    self.cdp.evaluate(f"!!document.querySelector({json.dumps(selector)})"):
                self.cdp.evaluate(f"document.querySelector({json.dumps(selector)}).click()")
                time.sleep(0.8)
                self._wait_nav_idle()
                return "cdp:dom-click"
        except CDPError:
            pass
        return "cdp:mouse"

    def _wait_nav_idle(self) -> None:
        try:
            self.wait_ready()
        except CDPError:
            pass

    def screenshot(self, out: Path) -> str:
        """PNG of the Chrome window: cua-driver window capture, falling back to CDP. Returns the source."""
        out.parent.mkdir(parents=True, exist_ok=True)
        if self.cua and self.window and not self.cua_disabled_reason:
            try:
                if self.cua.screenshot(self.proc.pid, self.window["window_id"], out):
                    return "cua-driver:get_window_state"
            except Exception as e:
                self.cua_disabled_reason = str(e)[:160]
        data = self.cdp.call("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False})["data"]
        out.write_bytes(base64.b64decode(data))
        return "cdp:Page.captureScreenshot"
