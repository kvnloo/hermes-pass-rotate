#!/usr/bin/env python3
"""End-to-end demo: audit -> rotate password in a real browser (model-blind) -> rotate leaked API key -> re-audit.

    python -m demo.run_e2e_demo                       # --mode local-fork (default): ephemeral passd + pass-cli-local
    python -m demo.run_e2e_demo --mode upstream-pass-cli   # the user's authenticated upstream pass-cli (throwaway vault)

Everything is synthetic (Acme Cloud portal on 127.0.0.1) and ephemeral: passd, portal and Chrome are created in
temp dirs and torn down in ``finally``. Secrets never reach stdout, the terminal log or the run report.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from demo import portal_server  # noqa: E402
from demo.cua_chrome_driver import ChromeSession, CuaDriver, fill_origin_bound_field, read_origin_bound_text  # noqa: E402
from pass_rotate import auditor as _auditor  # noqa: E402
from pass_rotate.auditor import audit_vault, scan_leaks  # noqa: E402
from pass_rotate.backends import (KNOWN_LOCAL, KNOWN_PASS_CLI, PasswordTool, PassdLocalBackend,  # noqa: E402
                                  UpstreamPassCliBackend)
from pass_rotate.config import PassRotateConfig  # noqa: E402
from pass_rotate.login_backend import PassRotateLoginBackend  # noqa: E402
from pass_rotate.rotator import RotationManager  # noqa: E402

OUT = ROOT / "demo" / "out"
FRAMES = OUT / "frames"
PASSD_REPO = Path(os.environ.get("PASSD_REPO") or (Path.home() / "workspace" / "repos" / "passd"))
MASTER = "demo-master-" + hashlib.sha256(str(os.getpid()).encode()).hexdigest()[:10]
FIXTURE = ROOT / "demo" / "hibp_demo_fixtures.json"
LEAKED_REPO = ROOT / "demo" / "sample_leaked_repo"

TITLE_ADMIN = "Acme Cloud (Admin)"
TITLE_OPS = "Acme Cloud (Ops)"
TITLE_KEY = "Acme Cloud API Key"
TITLE_HEALTHY = "Internal Wiki"


class Log:
    """Terminal log with hard redaction of every secret ever registered."""

    def __init__(self, path: Path):
        self.path, self.secrets, self.lines = path, set(), []

    def register(self, *vals: str) -> None:
        self.secrets.update(v for v in vals if v and len(v) >= 6)

    def scrub(self, s: str) -> str:
        for v in sorted(self.secrets, key=len, reverse=True):
            s = s.replace(v, "[REDACTED]")
        return s

    def __call__(self, msg: str = "") -> None:
        line = self.scrub(str(msg))
        self.lines.append(line)
        print(line, flush=True)

    def flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("\n".join(self.lines) + "\n")


class VisibleBackendMixin:
    """passd has no in-place update: committed rotations leave a superseded item. Hide those from audits."""
    hidden: set = set()

    def list_items(self, vault):
        return [i for i in super().list_items(vault) if f"{vault}/{i.id}" not in self.hidden]


class VisiblePassd(VisibleBackendMixin, PassdLocalBackend):
    pass


class VisibleUpstream(VisibleBackendMixin, UpstreamPassCliBackend):
    pass


def http_req(origin: str, method: str, path: str, body: str | None = None, headers: dict | None = None):
    host = origin.split("//", 1)[1]
    c = http.client.HTTPConnection(host, timeout=10)
    try:
        h = dict(headers or {})
        if body is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        return r.status, r.read().decode("utf-8", "replace")
    finally:
        c.close()


def can_login(origin: str, email: str, password: str) -> int:
    from urllib.parse import urlencode
    return http_req(origin, "POST", "/login", urlencode({"email": email, "password": password}))[0]


def whoami(origin: str, key: str) -> tuple[int, str]:
    st, body = http_req(origin, "GET", "/api/v1/whoami", headers={"Authorization": f"Bearer {key}"})
    try:
        return st, str(json.loads(body).get("error") or json.loads(body).get("status") or "")
    except ValueError:
        return st, ""


def wait_for(fn, timeout=12.0, step=0.15):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(step)
    return False


class Demo:
    def __init__(self, mode: str, headless: bool, keep: bool):
        self.mode, self.headless, self.keep = mode, headless, keep
        self.log = Log(OUT / "terminal_log.txt")
        self.report: dict = {"mode": mode, "steps": [], "checks": {}, "frames": [], "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        self.tmp = Path(tempfile.mkdtemp(prefix="prd", dir="/tmp"))
        self.daemon = None
        self.srv = None
        self.upstream_vault = ""
        self.frame_n = 0

    # ------------------------------------------------------------------ helpers
    def step(self, name: str, **info) -> None:
        self.log(f"\n== {name}")
        self.report["steps"].append({"step": name, **info})

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        self.report["checks"][name] = bool(ok)
        self.log(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" - {detail}" if detail else ""))
        if not ok:
            raise AssertionError(f"check failed: {name} {detail}")

    def frame(self, chrome: ChromeSession, slug: str) -> None:
        self.frame_n += 1
        FRAMES.mkdir(parents=True, exist_ok=True)
        p = FRAMES / f"{self.frame_n:02d}_{slug}.png"
        src = chrome.screenshot(p)
        self.report["frames"].append({"file": f"frames/{p.name}", "source": src})
        self.log(f"  frame {p.name} via {src}")

    # ------------------------------------------------------------------ setup
    def setup_backend(self, origin: str):
        gen = PasswordTool(PassRotateConfig.from_plugin_config({"state_dir": str(self.tmp / "tmpstate")}, env={}))
        self.log(f"  password tool: {'real pass-cli ' + str(gen.binary) if gen.binary else 'python fallback'}")
        self.report["password_tool"] = "pass-cli" if gen.binary else "fallback"
        healthy_pw = gen.generate(28)
        self.log.register(healthy_pw)
        state = str(self.tmp / "state")
        seeds = [
            (TITLE_ADMIN, "alex@acme-dev.example", portal_server.SEED_ACCOUNTS["alex@acme-dev.example"], origin + "/login"),
            (TITLE_OPS, "ops@acme-dev.example", portal_server.SEED_ACCOUNTS["ops@acme-dev.example"], origin + "/login"),
            (TITLE_HEALTHY, "kevin@acme-dev.example", healthy_pw, "https://wiki.acme-dev.example/login"),
            (TITLE_KEY, "api", portal_server.LEAKED_API_KEY, origin + "/settings/api-keys"),
        ]
        if self.mode == "local-fork":
            if not PASSD_REPO.is_dir() or not KNOWN_LOCAL.is_file():
                raise SystemExit("local-fork mode needs passd and pass-cli-local (see docs/cua-spaces-workflow.md)")
            data = str(self.tmp / "d")
            env = {**os.environ, "PYTHONPATH": str(PASSD_REPO), "PASSD_MASTER_PASSWORD": MASTER}
            self.log.register(MASTER)
            subprocess.run([sys.executable, "-m", "passd", "--data-dir", data, "init"], cwd=PASSD_REPO, env=env,
                           capture_output=True, text=True, timeout=30, check=True)
            self.daemon = subprocess.Popen([sys.executable, "-m", "passd", "--data-dir", data, "serve"], cwd=PASSD_REPO,
                                           env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if not wait_for(lambda: (Path(data) / "passd.sock").exists(), 8):
                raise SystemExit("passd socket did not appear")
            cfg = PassRotateConfig.from_plugin_config({
                "backend": "pass-cli-local", "passd_data_dir": data, "passd_admin_password": MASTER,
                "default_vault": "Personal", "state_dir": state, "hibp_enabled": False,
                "hibp_fixture_path": str(self.tmp / "hibp.json")}, env={})
            self._write_fixture()
            be = VisiblePassd(cfg)
            be._json(["vault", "create", "Personal"], "setup")
            for title, user, pw, url in seeds:
                self.log.register(pw)
                f = self.tmp / "seed.pw"
                f.write_text(pw); os.chmod(f, 0o600)
                args = ["item", "put-login", "--vault", "Personal", "--title", title, "--password-file", str(f), "--url", url]
                args += ["--email", user] if "@" in user else ["--username", user]
                be._json(args, "seed demo item", [pw])
                f.unlink()
        else:
            cli = str(KNOWN_PASS_CLI)
            if not Path(cli).is_file():
                raise SystemExit("upstream mode needs pass-cli at ~/.local/bin/pass-cli (see docs)")
            self.upstream_vault = "pass-rotate-demo-" + str(int(time.time()))
            cfg = PassRotateConfig.from_plugin_config({
                "backend": "pass-cli", "pass_cli_path": cli, "default_vault": self.upstream_vault, "state_dir": state,
                "hibp_enabled": False, "hibp_fixture_path": str(self.tmp / "hibp.json")}, env={})
            self._write_fixture()
            be = VisibleUpstream(cfg)
            self._pc(cli, ["vault", "create", "--name", self.upstream_vault])
            for title, user, pw, url in seeds:
                self.log.register(pw)
                a = ["item", "create", "login", "--vault-name", self.upstream_vault, "--title", title, "--password", pw, "--url", url]
                a += ["--email", user] if "@" in user else ["--username", user]
                self._pc(cli, a)
        return cfg, be

    def _pc(self, cli: str, args: list):
        env = {**os.environ, "PROTON_PASS_DISABLE_TELEMETRY": "1", "PROTON_PASS_NO_UPDATE_CHECK": "1"}
        p = subprocess.run([cli, *args], env=env, capture_output=True, text=True, timeout=90)
        if p.returncode != 0:
            raise SystemExit("pass-cli " + " ".join(args[:3]) + " failed: " + self.log.scrub(p.stderr[-300:]))

    def _write_fixture(self) -> None:
        shutil.copy(FIXTURE, self.tmp / "hibp.json")

    # ------------------------------------------------------------------ run
    def run(self) -> int:
        rc = 1
        chrome = None
        try:
            OUT.mkdir(parents=True, exist_ok=True)
            if FRAMES.exists():
                shutil.rmtree(FRAMES)
            FRAMES.mkdir(parents=True)
            self.srv, pstate, _ = portal_server.serve_in_thread(0)
            origin = f"http://127.0.0.1:{self.srv.server_address[1]}"
            self.log(f"Acme Cloud portal at {origin}  (mode={self.mode})")
            self.report["portal_origin"] = origin
            for e, pw in portal_server.SEED_ACCOUNTS.items():
                self.log.register(pw)
            self.log.register(portal_server.LEAKED_API_KEY)

            cfg, be = self.setup_backend(origin)
            tool = PasswordTool(cfg)
            mgr = RotationManager(be, cfg, tool)
            be.hidden = set()
            lb = PassRotateLoginBackend(be, mgr, cfg)
            refresh_hidden = lambda: setattr(be, "hidden", mgr.superseded())  # noqa: E731
            items = {i.title: i for i in be.list_items(cfg.default_vault)}
            vault = cfg.default_vault

            # ---- Step 1: audit + leak scan
            self.step("1. Audit vault + scan repo for leaked secrets")
            before = audit_vault(be, cfg, include_healthy=True, tool=tool)
            leaks = scan_leaks(str(LEAKED_REPO), be, cfg, vault)
            by_title = {f["title"]: f for f in before["findings"]}
            kinds = lambda t: {i["type"] for i in by_title.get(t, {}).get("issues", [])}  # noqa: E731
            self.log(f"  audit summary: {before['summary']}")
            self.log(f"  leak scan: {leaks['leaks']} hits in {leaks['scanned_sources']} files")
            self.check("weak login detected", "weak" in kinds(TITLE_ADMIN), str(sorted(kinds(TITLE_ADMIN))))
            self.check("breached login detected", "breached" in kinds(TITLE_OPS), str(sorted(kinds(TITLE_OPS))))
            self.check("healthy login untouched", TITLE_HEALTHY not in by_title)
            self.check("leaked API key found and matched to vault item",
                       any(h["in_vault"] and (h["vault_item"] or {}).get("title") == TITLE_KEY for h in leaks["hits"]))
            self.report["audit_before"] = {"summary": before["summary"], "findings": [
                {"title": f["title"], "severity": f["severity"], "issues": [i["type"] for i in f["issues"]]} for f in before["findings"]]}
            self.report["leak_scan"] = {"leaks": leaks["leaks"], "hits": [
                {"source": os.path.relpath(h["source"], ROOT), "line": h["line"], "kind": h["kind"], "redacted": h["redacted"],
                 "in_vault": h["in_vault"]} for h in leaks["hits"]]}

            cua = CuaDriver()
            chrome = ChromeSession(cua=cua, headless=self.headless).__enter__()
            self.report["cua_driver"] = {"available": cua.available, "disabled_reason": chrome.cua_disabled_reason}

            def login(email: str, handle: str) -> None:
                chrome.navigate(origin + "/login")
                fill_origin_bound_field(chrome.cdp, origin, "#email", email)
                pw = lb.resolve_password(handle)   # python-side only; goes straight into the DOM
                self.log.register(pw)
                fill_origin_bound_field(chrome.cdp, origin, "#password", pw)
                how = chrome.click("#login-submit", label="Sign in")
                self.log(f"  login submit via {how}")
                wait_for(lambda: chrome.exists("#signed-in-email"))
                got = (chrome.text("#signed-in-email") or "").strip()
                self.check(f"signed in as {email}", got == email,
                           f"got={got!r} url={chrome.cdp.evaluate('location.href')} err={chrome.text('#login-error')!r}")

            def rotate_password(title: str, email: str, slug: str, shots: bool) -> dict:
                item = items[title]
                r = mgr.start_rotation(vault, item.id, reason=f"demo rotate {title}")
                self.log(f"  rotation {r['rotation_id']}: old score {r['old_score']:.0f} -> staged new score {r['new_score']:.0f}")
                self.check(f"{title}: staged password scores ~100", r["new_score"] >= 95, str(r["new_score"]))
                handle_now, handle_new = r["handle_current"], r["handle_new"]
                chrome.navigate(origin + "/logout") if chrome.exists("#signed-in-email") else None
                login(email, handle_now)
                if shots:
                    self.frame(chrome, "portal_signed_in_with_weak_password")
                chrome.navigate(origin + "/.well-known/change-password")
                path = chrome.cdp.evaluate("location.pathname")
                self.check("well-known change-password redirects to /settings/security", path == "/settings/security", path)
                fill_origin_bound_field(chrome.cdp, origin, "#current_password", lb.resolve_password(handle_now))
                newpw = lb.resolve_password(handle_new)
                self.log.register(newpw)
                fill_origin_bound_field(chrome.cdp, origin, "#new_password", newpw)
                fill_origin_bound_field(chrome.cdp, origin, "#confirm_password", newpw)
                if shots:
                    self.frame(chrome, "model_blind_fill_masked")
                how = chrome.click("#update-password-btn", label="Update password")
                self.log(f"  clicked Update via {how}")
                ok = wait_for(lambda: chrome.exists("#password-rotated"))
                self.check(f"{title}: green confirmation shown", ok)
                if shots:
                    self.frame(chrome, "portal_confirms_rotation")
                old_pw = lb.resolve_password(handle_now)
                rc = mgr.commit_rotation(r["rotation_id"], confirmed=True,
                                         evidence="Acme portal showed #password-rotated confirmation")
                refresh_hidden()
                self.check(f"{title}: vault read-back digest verified", rc["verified"])
                new_item = be.get_item(vault, rc["new_item_id"])
                self.log.register(new_item.password)
                self.check(f"{title}: new password logs in", can_login(origin, email, new_item.password) in (200, 302, 303))
                self.check(f"{title}: old password rejected (401)", can_login(origin, email, old_pw) == 401)
                items[title] = new_item
                self.report["steps"][-1].setdefault("rotations", []).append(
                    {"title": title, "rotation_id": rc["rotation_id"], "old_score": rc["old_score"], "new_score": rc["new_score"],
                     "new_item_id": rc["new_item_id"], "superseded_old_item": rc["superseded_old_item"]})
                return rc

            # ---- Steps 2-4: admin password
            self.step("2-4. Rotate 'Acme Cloud (Admin)' in Chrome (model-blind), commit, verify")
            chrome.navigate(origin + "/login")
            self.frame(chrome, "portal_login")
            rotate_password(TITLE_ADMIN, "alex@acme-dev.example", "admin", True)

            # ---- Step 5: ops password then API key
            self.step("5. Rotate ops login, then revoke + regenerate the leaked API key")
            chrome.navigate(origin + "/logout")
            rotate_password(TITLE_OPS, "ops@acme-dev.example", "ops", False)
            key_item = items[TITLE_KEY]
            old_key = be.get_item(vault, key_item.id).password
            kr = mgr.start_rotation(vault, key_item.id, kind="api_key", reason="demo rotate leaked API key")
            self.check("api key rotation awaits a captured secret", kr["status"] == "awaiting_secret")
            chrome.navigate(origin + "/settings/api-keys")
            self.frame(chrome, "api_keys_leaked_key_flagged")
            how = chrome.click("#rotate-api-key-btn", label="Revoke and regenerate")
            self.log(f"  clicked Revoke & regenerate via {how}")
            self.check("new API key displayed once", wait_for(lambda: chrome.exists("#newly-minted-api-key")))
            self.frame(chrome, "new_api_key_minted_model_blind")
            minted = read_origin_bound_text(chrome.cdp, origin, "#newly-minted-api-key").strip()
            self.log.register(minted)
            kf = self.tmp / "key.stage"
            kf.write_text(minted); os.chmod(kf, 0o600)
            try:
                mgr.stage_external_secret(kr["rotation_id"], f"file:{kf}")
            finally:
                kf.write_text("0" * len(minted)); kf.unlink()
            krc = mgr.commit_rotation(kr["rotation_id"], confirmed=True, evidence="Portal minted a new key and revoked the exposed one")
            refresh_hidden()
            new_key = be.get_item(vault, krc["new_item_id"]).password
            self.log.register(new_key)
            self.check("API key read-back digest verified", krc["verified"] and new_key == minted)
            st_old = whoami(origin, old_key)
            st_new = whoami(origin, new_key)
            self.log(f"  whoami(old key) -> {st_old[0]} {st_old[1]};  whoami(new key) -> {st_new[0]} {st_new[1]}")
            self.check("old key: 401 key_revoked", st_old == (401, "key_revoked"), str(st_old))
            self.check("new key: 200", st_new[0] == 200, str(st_new))
            chrome.navigate(origin + "/settings/api-keys")
            self.frame(chrome, "old_key_revoked_new_key_active")
            self.report["api_key_rotation"] = {"old_key_status": st_old[0], "old_key_error": st_old[1], "new_key_status": st_new[0],
                                              "digest": krc.get("rotation_id") and mgr.get_rotation(kr["rotation_id"]).get("new_digest")}

            # ---- Step 6: re-audit
            self.step("6. Re-run audit")
            after = audit_vault(be, cfg, include_healthy=True, tool=tool)
            labels = []
            for stub in be.list_items(vault):
                labels.append(tool.score(be.get_item(vault, stub.id).password)["label"])
            strong = sum(1 for l in labels if l.lower() == "strong")
            pct = round(100 * strong / max(1, len(labels)))
            s = after["summary"]
            self.log(f"  audit summary: {s}; strong {strong}/{len(labels)} = {pct}%")
            self.check("0 weak, 0 breached, 0 reused", s["weak"] == 0 and s["breached"] == 0 and s["reused"] == 0, str(s))
            self.check("100% Strong", pct == 100, f"{strong}/{len(labels)} labels={sorted(set(labels))}")
            leaks_after = scan_leaks(str(LEAKED_REPO), be, cfg, vault)
            self.report["leak_scan_after"] = {"leaks": leaks_after["leaks"],
                                             "still_matching_vault": sum(1 for h in leaks_after["hits"] if h["in_vault"])}
            self.check("leaked key no longer matches any live vault secret", self.report["leak_scan_after"]["still_matching_vault"] == 0)
            self.report["audit_after"] = {"summary": s, "strong_percent": pct, "items": len(labels)}
            self.frame(chrome, "final_state")
            self.report["result"] = "pass"
            rc = 0
        except BaseException as exc:  # noqa: BLE001
            self.report["result"] = "fail"
            self.report["error"] = self.log.scrub(f"{type(exc).__name__}: {exc}")[:400]
            self.log("FAILED: " + self.report["error"])
            self.log.scrub(traceback.format_exc())
            if os.environ.get("PASS_ROTATE_DEMO_TRACE"):
                self.log(traceback.format_exc())
        finally:
            self.cleanup(chrome)
            self.finish()
        return rc

    # ------------------------------------------------------------------ teardown / outputs
    def cleanup(self, chrome) -> None:
        if chrome is not None:
            try:
                self.report["cua_driver"]["disabled_reason"] = chrome.cua_disabled_reason
                chrome.close()
            except Exception:
                pass
        if self.upstream_vault:
            try:
                self._pc(str(KNOWN_PASS_CLI), ["vault", "delete", "--vault-name", self.upstream_vault])
            except BaseException:
                self.log("  WARNING: could not delete throwaway vault " + self.upstream_vault)
        if self.srv:
            try:
                self.srv.shutdown(); self.srv.server_close()
            except Exception:
                pass
        if self.daemon:
            self.daemon.terminate()
            try:
                self.daemon.wait(5)
            except subprocess.TimeoutExpired:
                self.daemon.kill()
        if not self.keep:
            shutil.rmtree(self.tmp, ignore_errors=True)

    def finish(self) -> None:
        self.report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        text = json.dumps(self.report, indent=2)
        leaked = [s for s in self.log.secrets if s in text]
        if leaked:
            self.log(f"REFUSING to write report: {len(leaked)} secret value(s) present")
            text = json.dumps({"result": "fail", "error": "report contained secrets; withheld"}, indent=2)
        (OUT / "run_report.json").write_text(text + "\n")
        self.log(f"\nreport: {OUT / 'run_report.json'}  result={self.report.get('result')}")
        self.log.flush()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=("local-fork", "upstream-pass-cli"), default="local-fork")
    ap.add_argument("--headless", action="store_true", help="headless Chrome (no cua-driver window capture)")
    ap.add_argument("--keep-tmp", action="store_true")
    a = ap.parse_args(argv)
    return Demo(a.mode, a.headless, a.keep_tmp).run()


if __name__ == "__main__":
    sys.exit(main())
