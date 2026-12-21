"""Tests for Reload 7.5: One Tap typing (POST /api/agent-browser/tap/type) over CDP Input.insertText
and Backspace/Enter/Tab key events, pure-CDP focus verification (zero JS eval), cross-origin iframe
support, owner-only / Reload 7.3 fail-closed gates, and zero-plaintext / zero-hash 0600 audit.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import base64
import hashlib
import http.server
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import agent_browser as ab
from fleetd import browser_tap as tap
from fleetd import config, security, server
from fleetd import tap_server as tap_http

ALLOWED_TYPING_CDP_METHODS = frozenset(
    {
        "Page.getFrameTree",
        "Page.getLayoutMetrics",
        "Page.captureScreenshot",
        "Accessibility.getFullAXTree",
        "Input.dispatchMouseEvent",
        "Input.insertText",
        "Input.dispatchKeyEvent",
    }
)

DNS = "fixture.test.ts.net"
KEY = "C" * 32
JPEG = base64.b64encode(b"fixture-jpeg").decode("ascii")
TABS = [{"id": KEY, "url": "https://example.test/challenge/step", "title": "Challenge"}]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _ax_tree_for(mode: str, *, has_iframe: bool = False) -> dict[str, Any]:
    """Synthetic pure-CDP Accessibility.getFullAXTree response for unit/HTTP tests."""
    nodes: list[dict[str, Any]] = []
    if mode == "none":
        pass
    elif mode == "root_only":
        nodes.append(
            {
                "role": {"type": "role", "value": "RootWebArea"},
                "properties": [{"name": "focused", "value": {"type": "boolean", "value": True}}],
            }
        )
    elif mode == "button":
        nodes.append(
            {
                "role": {"type": "role", "value": "RootWebArea"},
                "properties": [{"name": "focused", "value": {"type": "boolean", "value": True}}],
            }
        )
        nodes.append(
            {
                "role": {"type": "role", "value": "button"},
                "properties": [{"name": "focused", "value": {"type": "boolean", "value": True}}],
            }
        )
    elif mode == "readonly":
        nodes.append(
            {
                "role": {"type": "role", "value": "textbox"},
                "properties": [
                    {"name": "focused", "value": {"type": "boolean", "value": True}},
                    {"name": "editable", "value": {"type": "token", "value": "plaintext"}},
                    {"name": "readonly", "value": {"type": "boolean", "value": True}},
                ],
            }
        )
    elif mode == "textbox":
        nodes.append(
            {
                "role": {"type": "role", "value": "RootWebArea"},
                "properties": [{"name": "focused", "value": {"type": "boolean", "value": True}}],
            }
        )
        nodes.append(
            {
                "role": {"type": "role", "value": "textbox"},
                "properties": [
                    {"name": "focused", "value": {"type": "boolean", "value": True}},
                    {"name": "editable", "value": {"type": "token", "value": "plaintext"}},
                    {"name": "readonly", "value": {"type": "boolean", "value": False}},
                ],
            }
        )
    if has_iframe:
        nodes.append({"role": {"type": "role", "value": "Iframe"}, "properties": []})
    return {"nodes": nodes}


class TestOneTapTypingChromeForTesting(unittest.IsolatedAsyncioTestCase):
    async def test_01_real_chrome_for_testing_typing_keys_focus_scroll_and_cross_origin_iframe(self) -> None:
        """End-to-end against real isolated Chrome for Testing: focus checks, typing, keys, scroll, cross-origin iframe, zero JS eval, 0600 audit."""
        try:
            exe = ab.verify_cft_binary()
        except Exception as exc:
            self.skipTest(f"Chrome for Testing unavailable: {exc}")

        p_child = _free_port()
        p_main = _free_port()

        class _ChildHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = (
                    b'<!doctype html><input id="ci" type="text" '
                    b'style="position:fixed;left:0;top:0;width:200px;height:40px">'
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a: Any) -> None:
                pass

        class _MainHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/same":
                    body = (
                        b'<!doctype html><input id="si" type="text" '
                        b'style="position:fixed;left:0;top:0;width:100px;height:40px">'
                        b'<button id="sb" style="position:fixed;left:110px;top:0;width:80px;height:40px">SB</button>'
                    )
                elif self.path == "/nav2":
                    body = b'<!doctype html><input id="n2" type="text">'
                else:
                    body = f"""<!doctype html>
<html><body style="margin:0;height:2000px">
  <button id="btn" style="position:fixed;left:10px;top:10px;width:100px;height:30px">Btn</button>
  <form id="frm" onsubmit="window.__submitted=true;return false;">
    <input id="inp1" type="text" style="position:fixed;left:10px;top:60px;width:200px;height:30px">
    <input id="inp2" type="text" style="position:fixed;left:10px;top:105px;width:200px;height:30px">
    <button type="submit" style="position:fixed;left:220px;top:105px;width:60px;height:30px">Go</button>
  </form>
  <input id="ro" type="text" readonly style="position:fixed;left:10px;top:150px;width:200px;height:30px">
  <textarea id="ta" style="position:fixed;left:10px;top:195px;width:200px;height:35px"></textarea>
  <div id="ce" contenteditable="true" style="position:fixed;left:10px;top:245px;width:200px;height:30px"></div>
  <iframe id="frs" src="/same" style="position:fixed;left:10px;top:290px;width:220px;height:55px"></iframe>
  <iframe id="frx" src="http://localhost:{p_child}/" style="position:fixed;left:10px;top:360px;width:220px;height:55px"></iframe>
</body></html>""".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a: Any) -> None:
                pass

        srv_c = http.server.ThreadingHTTPServer(("127.0.0.1", p_child), _ChildHandler)
        srv_m = http.server.ThreadingHTTPServer(("127.0.0.1", p_main), _MainHandler)
        threading.Thread(target=srv_c.serve_forever, daemon=True).start()
        threading.Thread(target=srv_m.serve_forever, daemon=True).start()

        cdp_port = _free_port()
        with tempfile.TemporaryDirectory(prefix="fleet-cft-typing-") as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            profile_dir = root / "chrome-profile"
            proc = subprocess.Popen(
                [
                    exe,
                    "--headless=new",
                    f"--remote-debugging-port={cdp_port}",
                    f"--user-data-dir={profile_dir}",
                    "--disable-features=AperitifHelpers",
                    "--window-size=1000,700",
                    "--no-first-run",
                    "--no-default-browser-check",
                    f"http://127.0.0.1:{p_main}/",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                page_tab = None
                for _ in range(80):
                    try:
                        raw_tabs = json.loads(
                            urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0).read()
                        )
                        page_tab = next(
                            (t for t in raw_tabs if t.get("type") == "page" and str(p_main) in str(t.get("url") or "")),
                            None,
                        )
                        if page_tab:
                            break
                    except Exception:
                        pass
                    await asyncio.sleep(0.1)
                self.assertIsNotNone(page_tab, "Chrome for Testing did not open test page")
                ws_url = str(page_tab["webSocketDebuggerUrl"])
                target_id = str(page_tab["id"])
                await asyncio.sleep(0.7)

                methods_used_by_tap: list[str] = []
                real_cdp = ab._cdp_send_commands

                def _recording_cdp(ws: str, commands: list[dict[str, Any]], *, timeout: float = 3.0, batch: bool = False) -> list[dict[str, Any]]:
                    for c in commands:
                        m = str(c.get("method") or "")
                        methods_used_by_tap.append(m)
                        self.assertIn(m, ALLOWED_TYPING_CDP_METHODS, f"Forbidden CDP method in One Tap: {m}")
                    return real_cdp(ws, commands, timeout=timeout, batch=batch)

                def _eval_page(expr: str) -> Any:
                    rep = real_cdp(ws_url, [{"method": "Runtime.evaluate", "params": {"expression": expr}}], timeout=3, batch=False)
                    return rep[0]["result"]["result"].get("value")

                def _click_px(x: float, y: float) -> None:
                    real_cdp(
                        ws_url,
                        [
                            {"method": "Input.dispatchMouseEvent", "params": {"type": "mouseMoved", "x": x, "y": y}},
                            {"method": "Input.dispatchMouseEvent", "params": {"type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1}},
                            {"method": "Input.dispatchMouseEvent", "params": {"type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1}},
                        ],
                        timeout=3,
                        batch=True,
                    )

                with (
                    patch.dict(os.environ, {"FLEET_STATE_DIR": str(state_dir)}),
                    patch.object(tap, "AGENT_BROWSER_PORT", cdp_port),
                    patch.object(tap, "get_active_cdp_tabs", side_effect=lambda port=cdp_port: ab.get_active_cdp_tabs(cdp_port)),
                    patch.object(tap, "_cdp_send_commands", side_effect=_recording_cdp),
                    patch.object(tap, "send_message", return_value={"ok": True}),
                    patch.object(tap, "send_owner_webpush", return_value={"ok": False, "reason": "not_configured"}),
                ):
                    relay = tap.TapRelay()
                    try:
                        created = await relay.create(
                            {"selector": target_id, "who": "demo-worker", "why": "Type challenge code"},
                            DNS,
                        )
                        req_key = created["id"]
                        req_obj = relay.live[req_key]
                        req_audit_id = req_obj.notify_id

                        f1 = await relay.handle("frame", {"id": req_key})
                        frame_tok = f1["frame"]

                        # 1. Nothing focused initially (even though cross-origin iframe exists!) -> 409 no_text_field
                        with self.assertRaises(tap.TapError) as cm0:
                            await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "Nope1"})
                        self.assertEqual(cm0.exception.status, 409)
                        self.assertEqual(cm0.exception.reason, "no_text_field")

                        # 2. Non-editable button focused -> 409 no_text_field
                        _click_px(50, 25)
                        await asyncio.sleep(0.1)
                        with self.assertRaises(tap.TapError) as cm_btn:
                            await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "Nope2"})
                        self.assertEqual(cm_btn.exception.status, 409)
                        self.assertEqual(cm_btn.exception.reason, "no_text_field")

                        # 3. Readonly input focused -> 409 no_text_field
                        _click_px(50, 165)
                        await asyncio.sleep(0.1)
                        with self.assertRaises(tap.TapError) as cm_ro:
                            await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "Nope3"})
                        self.assertEqual(cm_ro.exception.status, 409)
                        self.assertEqual(cm_ro.exception.reason, "no_text_field")

                        # 4. Focused text input -> type text -> value matches!
                        _click_px(50, 75)
                        await asyncio.sleep(0.1)
                        r_t1 = await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "K9X4q!"})
                        self.assertEqual(r_t1, {"ok": True, "taps": 1})
                        self.assertEqual(_eval_page('document.getElementById("inp1").value'), "K9X4q!")

                        # 5. Scroll page (pageY changes!) -> typing on SAME frame still succeeds!
                        _eval_page("window.scrollTo(0, 420)")
                        await asyncio.sleep(0.05)
                        r_t2 = await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "7"})
                        self.assertEqual(r_t2, {"ok": True, "taps": 2})
                        self.assertEqual(_eval_page('document.getElementById("inp1").value'), "K9X4q!7")

                        # 6. Repeated Backspace keys on SAME frame (token NOT consumed!)
                        r_bs1 = await relay.handle("type", {"id": req_key, "frame": frame_tok, "key": "Backspace"})
                        r_bs2 = await relay.handle("type", {"id": req_key, "frame": frame_tok, "key": "Backspace"})
                        self.assertEqual(r_bs1["taps"], 3)
                        self.assertEqual(r_bs2["taps"], 4)
                        self.assertEqual(_eval_page('document.getElementById("inp1").value'), "K9X4q")

                        # 7. Tab moves focus to inp2, then typing lands in inp2, then Enter submits form!
                        await relay.handle("type", {"id": req_key, "frame": frame_tok, "key": "Tab"})
                        await asyncio.sleep(0.05)
                        await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "NEXT99"})
                        self.assertEqual(_eval_page('document.getElementById("inp2").value'), "NEXT99")
                        await relay.handle("type", {"id": req_key, "frame": frame_tok, "key": "Enter"})
                        await asyncio.sleep(0.05)
                        self.assertTrue(_eval_page("Boolean(window.__submitted)"))

                        # 8. Textarea & contenteditable both accepted
                        _click_px(50, 210)
                        await asyncio.sleep(0.1)
                        await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "MemoLine"})
                        self.assertEqual(_eval_page('document.getElementById("ta").value'), "MemoLine")

                        _click_px(50, 260)
                        await asyncio.sleep(0.1)
                        await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "RichBox"})
                        self.assertEqual(_eval_page('document.getElementById("ce").textContent'), "RichBox")

                        # 9. Same-origin iframe: button -> 409 no_text_field; input -> typed!
                        _click_px(150, 315)
                        await asyncio.sleep(0.1)
                        with self.assertRaises(tap.TapError) as cm_sb:
                            await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "NopeSB"})
                        self.assertEqual(cm_sb.exception.status, 409)
                        self.assertEqual(cm_sb.exception.reason, "no_text_field")

                        _click_px(40, 315)
                        await asyncio.sleep(0.1)
                        await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "SameFr"})
                        self.assertEqual(
                            _eval_page('document.getElementById("frs").contentDocument.getElementById("si").value'),
                            "SameFr",
                        )

                        # 10. Cross-origin iframe (captcha shape): top frame loses focus, has Iframe -> ALLOWED & lands!
                        _click_px(40, 380)
                        await asyncio.sleep(0.15)
                        await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "4291"})
                        await asyncio.sleep(0.1)
                        tabs_now = json.loads(
                            urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0).read()
                        )
                        child_t = next((t for t in tabs_now if t.get("type") == "iframe" and str(p_child) in str(t.get("url") or "")), None)
                        self.assertIsNotNone(child_t, tabs_now)
                        iv = real_cdp(
                            child_t["webSocketDebuggerUrl"],
                            [{"method": "Runtime.evaluate", "params": {"expression": 'document.getElementById("ci").value'}}],
                            timeout=3,
                            batch=False,
                        )
                        self.assertEqual(iv[0]["result"]["result"].get("value"), "4291")

                        # 11. Page navigation changes loaderId -> old frame gets 409 WITHOUT no_text_field!
                        _eval_page('window.location.href = "/nav2"')
                        await asyncio.sleep(0.4)
                        with self.assertRaises(tap.TapError) as cm_nav:
                            await relay.handle("type", {"id": req_key, "frame": frame_tok, "text": "AfterNav"})
                        self.assertEqual(cm_nav.exception.status, 409)
                        self.assertIsNone(cm_nav.exception.reason)

                        # 12. Audit file is 0600, has req id / length / key names / result, ZERO plain text, ZERO hashes, ZERO url secret!
                        audit_path = state_dir / "logs" / "agent-browser-audit.jsonl"
                        self.assertEqual(audit_path.stat().st_mode & 0o777, 0o600)
                        audit_txt = audit_path.read_text(encoding="utf-8")
                        self.assertIn(f"req={req_audit_id}", audit_txt)
                        self.assertIn("op=text len=6 result=ok", audit_txt)
                        self.assertIn("op=key key=Backspace result=ok", audit_txt)
                        self.assertIn("op=key key=Tab result=ok", audit_txt)
                        self.assertIn("op=key key=Enter result=ok", audit_txt)
                        self.assertIn("result=refused:no_text_field", audit_txt)
                        for secret_val in ("K9X4q!", "NEXT99", "MemoLine", "RichBox", "SameFr", "4291", "Nope1", req_key):
                            self.assertNotIn(secret_val, audit_txt)
                            self.assertNotIn(hashlib.sha256(secret_val.encode()).hexdigest(), audit_txt)
                        self.assertNotIn("Runtime.evaluate", methods_used_by_tap)
                    finally:
                        relay.close()
            finally:
                # Close Chrome for Testing gracefully via CDP Browser.close + wait before any terminate/kill
                # so renderer/helper processes never get orphaned mid-init and emit SIGABRT crash reports.
                if proc.poll() is None:
                    try:
                        ver = ab._cdp_get_json(f"http://127.0.0.1:{cdp_port}/json/version", timeout=1.0)
                        b_ws = ver.get("webSocketDebuggerUrl") if isinstance(ver, dict) else None
                        if isinstance(b_ws, str) and b_ws:
                            ab._cdp_send_commands(b_ws, [{"method": "Browser.close"}], timeout=3.0)
                    except Exception:
                        pass
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3.0)
                        except Exception:
                            proc.kill()
                            try:
                                proc.wait(timeout=2.0)
                            except Exception:
                                pass
                child_deadline = time.monotonic() + 1.5
                while time.monotonic() < child_deadline:
                    try:
                        r_ch = subprocess.run(
                            ["pgrep", "-P", str(proc.pid)],
                            capture_output=True,
                            text=True,
                            timeout=1.0,
                        )
                        if r_ch.returncode != 0 or not (r_ch.stdout or "").strip():
                            break
                    except Exception:
                        break
                    time.sleep(0.1)
                srv_c.shutdown()
                srv_m.shutdown()
                srv_c.server_close()
                srv_m.server_close()


class TestOneTapTypingValidationAndHTTPGates(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-tap-type-http-")
        self.root = Path(self._tmp.name)
        self.sd = self.root / "state"
        self.sd.mkdir(mode=0o700)
        self._prev_env = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_ISOLATED",
                "FLEET_INPROCESS_STATE_REFRESH",
                "FLEET_TAP_PORT",
                "FLEET_DISABLE_AUTO_VAPID",
            )
        }
        os.environ["FLEET_STATE_DIR"] = str(self.sd)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
        os.environ["FLEET_DISABLE_AUTO_VAPID"] = "1"
        config.write_json_atomic(
            self.sd / "passkeys.json",
            [{"id": "pk-1", "label": "Phone Face ID", "public_key_pem": "PEM", "sign_count": 1, "created_at": time.time()}],
            mode=0o600,
        )
        config.write_json_atomic(self.sd / "accounts.json", [], mode=0o600)

        self.ax_mode = "textbox"
        self.has_iframe = False
        self.loader_id = "ldr-1"
        self.fail_on_insert = False
        self.inserted_texts: list[str] = []
        self.dispatched_keys: list[str] = []

        def _fake_cdp(ws: str, commands: list[dict[str, Any]], *, timeout: float = 3.0, batch: bool = False) -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            for c in commands:
                m = c["method"]
                self.assertIn(m, ALLOWED_TYPING_CDP_METHODS, f"Forbidden CDP method: {m}")
                if m == "Page.getFrameTree":
                    out.append({"result": {"frameTree": {"frame": {"id": "top", "loaderId": self.loader_id, "url": TABS[0]["url"]}}}})
                elif m == "Page.getLayoutMetrics":
                    out.append({"result": {"cssVisualViewport": {"clientWidth": 1200, "clientHeight": 800, "pageX": 0, "pageY": 0}}})
                elif m == "Page.captureScreenshot":
                    out.append({"result": {"data": JPEG}})
                elif m == "Accessibility.getFullAXTree":
                    out.append({"result": _ax_tree_for(self.ax_mode, has_iframe=self.has_iframe)})
                elif m == "Input.insertText":
                    if self.fail_on_insert:
                        return []
                    self.inserted_texts.append(str(c["params"]["text"]))
                    out.append({"result": {}})
                elif m == "Input.dispatchKeyEvent":
                    if self.fail_on_insert:
                        return []
                    if c["params"].get("type") == "keyDown":
                        self.dispatched_keys.append(str(c["params"]["key"]))
                    out.append({"result": {}})
                else:
                    out.append({"result": {}})
            return out

        self._patches = [
            patch.object(tap, "get_active_cdp_tabs", return_value=TABS),
            patch.object(tap, "_cdp_send_commands", side_effect=_fake_cdp),
            patch.object(tap, "send_message", return_value={"ok": True}),
            patch.object(tap, "send_owner_webpush", return_value={"ok": False, "reason": "not_configured"}),
            patch("fleetd.usage.collect_all_usage", return_value={"accounts": [], "updated_at": time.time(), "system": {}}),
            patch("fleetd.messaging.list_sessions", return_value=[]),
        ]
        for p in self._patches:
            p.start()

        # Start real TapServer on ephemeral port + real FleetHTTPServer on ephemeral port!
        self.tap_srv = tap_http.TapServer()
        self.tap_listener = await asyncio.start_server(self.tap_srv.handle_client, "127.0.0.1", 0)
        self.tap_port = int(self.tap_listener.sockets[0].getsockname()[1])
        os.environ["FLEET_TAP_PORT"] = str(self.tap_port)

        self.srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        self.srv._allow_loopback_peer_auth = False
        self._p_stepup = patch.object(self.srv.backend, "consume_step_up_proof", side_effect=lambda p: p == "valid-proof")
        self._p_stepup.start()
        self._p_deck_pid = patch.object(tap_http, "is_fleetd_server_process", return_value=(True, os.getpid(), "test"))
        self._p_deck_pid.start()
        await self.srv.start()
        self.port = int(self.srv._bound_port)

    async def asyncTearDown(self) -> None:
        self.tap_srv.taps.close()
        self.tap_listener.close()
        await self.tap_listener.wait_closed()
        await self.srv.close()
        self._p_stepup.stop()
        self._p_deck_pid.stop()
        for p in reversed(self._patches):
            p.stop()
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    async def _req(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        headers: dict[str, str] | None = None,
        port: int | None = None,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        tgt_port = port or self.port
        reader, writer = await asyncio.open_connection("127.0.0.1", tgt_port, limit=1024 * 1024)
        try:
            raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
            hdrs = {
                "Host": f"127.0.0.1:{tgt_port}",
                "Authorization": f"Bearer {self.srv.owner_token}",
                "Content-Length": str(len(raw_body)),
            }
            if body is not None:
                hdrs["Content-Type"] = "application/json"
            if headers:
                hdrs.update(headers)
            head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
            writer.write(head.encode("utf-8") + raw_body)
            await writer.drain()
            status_line = (await asyncio.wait_for(reader.readline(), timeout=15.0)).decode("utf-8", errors="replace").strip()
            code = int(status_line.split()[1])
            resp_hdrs: dict[str, str] = {}
            clen = 0
            while True:
                line = (await asyncio.wait_for(reader.readline(), timeout=15.0)).decode("utf-8", errors="replace")
                if line in ("\r\n", "\n", ""):
                    break
                k, v = line.split(":", 1)
                resp_hdrs[k.strip().lower()] = v.strip()
                if k.strip().lower() == "content-length":
                    clen = int(v.strip())
            payload_b = await asyncio.wait_for(reader.readexactly(clen), timeout=15.0) if clen else b"{}"
            return code, json.loads(payload_b.decode("utf-8")), resp_hdrs
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_02_validation_400_409_410_and_502_mid_typing_transport_error(self) -> None:
        """Exact refusals: 400 invalid text/key, 200 on 200-char limit, 410 on ended/expired, 502 on mid-typing disconnect."""
        relay = self.tap_srv.taps
        created = await relay.create({"selector": KEY, "who": "demo-worker", "why": "Captcha text"}, DNS)
        req_id = created["id"]
        f1 = await relay.handle("frame", {"id": req_id})
        ftok = f1["frame"]

        # 400 validation cases
        for bad_body in (
            {"id": req_id, "frame": ftok},
            {"id": req_id, "frame": ftok, "text": ""},
            {"id": req_id, "frame": ftok, "text": "a" * 201},
            {"id": req_id, "frame": ftok, "text": "line1\nline2"},
            {"id": req_id, "frame": ftok, "text": "line1\rline2"},
            {"id": req_id, "frame": ftok, "text": "bad\x07ctrl"},
            {"id": req_id, "frame": ftok, "text": 123},
            {"id": req_id, "frame": ftok, "text": "ok", "key": "Enter"},
            {"id": req_id, "frame": ftok, "key": "Escape"},
            {"id": req_id, "frame": ftok, "key": "ArrowDown"},
        ):
            with self.assertRaises(tap.TapError) as cm:
                await relay.handle("type", bad_body)
            self.assertEqual(cm.exception.status, 400, bad_body)

        # Boundary 200 chars -> 200 OK
        exact_200 = "z" * 200
        ok200 = await relay.handle("type", {"id": req_id, "frame": ftok, "text": exact_200})
        self.assertEqual(ok200, {"ok": True, "taps": 1})
        self.assertEqual(self.inserted_texts[-1], exact_200)

        # Mid-typing CDP disconnect -> 502 (NEVER 400 or no_text_field!)
        self.fail_on_insert = True
        with self.assertRaises(tap.TapError) as cm502:
            await relay.handle("type", {"id": req_id, "frame": ftok, "text": "PartialSecret"})
        self.assertEqual(cm502.exception.status, 502)
        self.assertNotEqual(cm502.exception.reason, "no_text_field")
        self.assertNotIn("PartialSecret", str(cm502.exception))
        self.fail_on_insert = False

        # Expired request -> 410
        relay.live[req_id].expires = time.time() - 1.0
        with self.assertRaises(tap.TapError) as cm410:
            await relay.handle("type", {"id": req_id, "frame": ftok, "text": "TooLate"})
        self.assertEqual(cm410.exception.status, 410)

        # Audit holds zero plain text and zero text hash
        audit_txt = (self.sd / "logs" / "agent-browser-audit.jsonl").read_text(encoding="utf-8")
        for s in (exact_200, "PartialSecret", "TooLate", req_id):
            self.assertNotIn(s, audit_txt)
            self.assertNotIn(hashlib.sha256(s.encode()).hexdigest(), audit_txt)

    async def test_03_http_server_and_tap_server_gates_agent_403_could_not_check_503_passkey_428_owner_200(self) -> None:
        """Full Deck -> TapServer HTTP lifecycle: agent 403, could_not_check 503, passkey 428, owner unlock -> 200, done -> 410."""
        created = await self.tap_srv.taps.create({"selector": KEY, "who": "demo-worker", "why": "Solve captcha"}, DNS)
        req_id = created["id"]

        browser_hdrs = {
            "Origin": f"http://127.0.0.1:{self.port}",
            "Sec-Fetch-Site": "same-origin",
        }

        # 1. Agent header -> 403
        c_ag, d_ag, _ = await self._req(
            "POST",
            "/api/agent-browser/tap/type",
            headers={**browser_hdrs, "X-Fleet-Caller-Kind": "agent"},
            body={"id": req_id, "frame": "f", "text": "abc"},
        )
        self.assertEqual(c_ag, 403, d_ag)
        self.assertEqual(d_ag.get("reason"), "agent_caller_refused")

        # 2. Loopback browser classified as agent (7.3) -> 403
        with patch.object(server, "classify_loopback_peer", return_value={"outcome": "agent", "label": "agent-browser"}):
            c_lb_ag, d_lb_ag, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                headers=browser_hdrs,
                body={"id": req_id, "frame": "f", "text": "abc"},
            )
        self.assertEqual(c_lb_ag, 403, d_lb_ag)
        self.assertEqual(d_lb_ag.get("reason"), "agent_caller_refused")

        # 3. Loopback peer check unavailable (7.3 fail-closed) -> 503
        with patch.object(server, "classify_loopback_peer", return_value={"outcome": "could_not_check", "reason": "lsof_timeout"}):
            c_503, d_503, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                headers=browser_hdrs,
                body={"id": req_id, "frame": "f", "text": "abc"},
            )
        self.assertEqual(c_503, 503, d_503)
        self.assertEqual(d_503.get("reason"), "peer_check_unavailable")

        # 4. Owner browser path (classify_loopback_peer -> owner)
        with patch.object(server, "classify_loopback_peer", return_value={"outcome": "owner", "pid": os.getpid()}):
            # Missing Origin -> 403
            c_noorig, _, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                headers={},
                body={"id": req_id, "frame": "f", "text": "abc"},
            )
            self.assertEqual(c_noorig, 403)

            # Before unlock -> 428 passkey_required
            c_428, d_428, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                headers=browser_hdrs,
                body={"id": req_id, "frame": "f", "text": "abc"},
            )
            self.assertEqual(c_428, 428, d_428)
            self.assertTrue(d_428.get("passkey_required"))

            # Unlock via /tap/open with passkey proof -> gets Set-Cookie + frame token
            c_open, d_open, h_open = await self._req(
                "POST",
                "/api/agent-browser/tap/open",
                headers={**browser_hdrs, "X-Fleet-Passkey-Proof": "valid-proof"},
                body={"id": req_id},
            )
            self.assertEqual(c_open, 200, d_open)
            ftok = d_open["frame"]
            cookie_val = h_open["set-cookie"].split(";", 1)[0]
            unlocked_hdrs = {**browser_hdrs, "Cookie": cookie_val}

            # Unfocused page -> 409 {reason: "no_text_field"}
            self.ax_mode = "root_only"
            c_nofoc, d_nofoc, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                headers=unlocked_hdrs,
                body={"id": req_id, "frame": ftok, "text": "SecretCode42"},
            )
            self.assertEqual(c_nofoc, 409, d_nofoc)
            self.assertEqual(d_nofoc.get("reason"), "no_text_field")

            # Focused textbox -> 200 {ok: True, taps: 1}
            self.ax_mode = "textbox"
            c_ok, d_ok, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                headers=unlocked_hdrs,
                body={"id": req_id, "frame": ftok, "text": "SecretCode42"},
            )
            self.assertEqual(c_ok, 200, d_ok)
            self.assertTrue(d_ok["ok"])
            self.assertEqual(d_ok["taps"], 1)
            self.assertEqual(self.inserted_texts, ["SecretCode42"])

            # Repeated Backspace + Enter on SAME frame token -> 200
            c_bs, d_bs, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                headers=unlocked_hdrs,
                body={"id": req_id, "frame": ftok, "key": "Backspace"},
            )
            self.assertEqual(c_bs, 200, d_bs)
            self.assertEqual(d_bs["taps"], 2)
            c_ent, d_ent, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                headers=unlocked_hdrs,
                body={"id": req_id, "frame": ftok, "key": "Enter"},
            )
            self.assertEqual(c_ent, 200, d_ent)
            self.assertEqual(d_ent["taps"], 3)
            self.assertEqual(self.dispatched_keys, ["Backspace", "Enter"])

            # Page navigation (loaderId changes) -> 409 WITHOUT no_text_field
            self.loader_id = "ldr-2"
            c_nav, d_nav, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                headers=unlocked_hdrs,
                body={"id": req_id, "frame": ftok, "text": "AfterNav"},
            )
            self.assertEqual(c_nav, 409, d_nav)
            self.assertNotEqual(d_nav.get("reason"), "no_text_field")

            # /api/state leaks ZERO typed text and ZERO hash of typed text
            c_st, d_st, _ = await self._req("GET", "/api/state")
            self.assertEqual(c_st, 200)
            st_blob = json.dumps(d_st)
            self.assertNotIn("SecretCode42", st_blob)
            self.assertNotIn(hashlib.sha256(b"SecretCode42").hexdigest(), st_blob)

            # Done -> subsequent type refused (428 because unlock revoked, or 410 on relay directly)
            c_done, _, _ = await self._req("POST", "/api/agent-browser/tap/done", headers=unlocked_hdrs, body={"id": req_id})
            self.assertEqual(c_done, 200)

        # Direct TapServer relay from non-fleetd process -> 403!
        with patch.object(tap_http, "is_fleetd_server_process", return_value=(False, os.getpid(), "cli")):
            c_raw, d_raw, _ = await self._req(
                "POST",
                "/api/agent-browser/tap/type",
                port=self.tap_port,
                headers={"X-Fleet-Deck-Relay": "1"},
                body={"id": req_id, "frame": "f", "text": "nope"},
            )
        self.assertEqual(c_raw, 403, d_raw)


class TestStdlibCDPWebSocketAndTestModeDeviceSeed(unittest.TestCase):
    def test_04_stdlib_cdp_websocket_fragmented_ping_pong_batch_non_loopback_and_zero_node_spawn(self) -> None:
        """Pure-stdlib RFC 6455 loopback WS handles Ping/Pong, events, large fragmented frames, batching, and never spawns node."""
        pongs_seen: list[bytes] = []
        big_blob = "X" * 70000

        def _recv_exact(conn: socket.socket, n: int) -> bytes:
            out = bytearray()
            while len(out) < n:
                ch = conn.recv(n - len(out))
                if not ch:
                    raise EOFError("closed")
                out.extend(ch)
            return bytes(out)

        def _read_client_frame(conn: socket.socket) -> tuple[int, bytes]:
            b0, b1 = _recv_exact(conn, 2)
            opcode = b0 & 0x0F
            self.assertTrue(b1 & 0x80, "Client frames MUST be masked per RFC 6455")
            plen = b1 & 0x7F
            if plen == 126:
                plen = struct.unpack("!H", _recv_exact(conn, 2))[0]
            elif plen == 127:
                plen = struct.unpack("!Q", _recv_exact(conn, 8))[0]
            mask = _recv_exact(conn, 4)
            data = _recv_exact(conn, plen) if plen else b""
            unmasked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
            return opcode, unmasked

        def _send_server_frame(conn: socket.socket, opcode: int, payload: bytes, *, fin: bool = True) -> None:
            hdr = bytearray([(0x80 if fin else 0x00) | (opcode & 0x0F)])
            n = len(payload)
            if n < 126:
                hdr.append(n)
            elif n < 65536:
                hdr.append(126)
                hdr.extend(struct.pack("!H", n))
            else:
                hdr.append(127)
                hdr.extend(struct.pack("!Q", n))
            conn.sendall(bytes(hdr) + payload)

        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(4)
        ws_port = int(srv_sock.getsockname()[1])
        stop_evt = threading.Event()

        def _serve() -> None:
            srv_sock.settimeout(0.2)
            while not stop_evt.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(3.0)
                    raw_req = b""
                    while b"\r\n\r\n" not in raw_req:
                        raw_req += conn.recv(4096)
                    headers = {}
                    for ln in raw_req.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")[1:]:
                        if ":" in ln:
                            k, v = ln.split(":", 1)
                            headers[k.strip().lower()] = v.strip()
                    accept = base64.b64encode(
                        hashlib.sha1((headers["sec-websocket-key"] + ab._WS_GUID).encode("ascii")).digest()
                    ).decode("ascii")
                    conn.sendall(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode("ascii")
                    )
                    mode_batch = b"/batch" in raw_req.split(b"\r\n", 1)[0]
                    if mode_batch:
                        msgs = []
                        while len(msgs) < 3:
                            op, pl = _read_client_frame(conn)
                            if op == 0x1:
                                msgs.append(json.loads(pl.decode("utf-8")))
                        # Reply out of order (3, 1, 2) with an unsolicited event mixed in!
                        _send_server_frame(conn, 0x1, json.dumps({"method": "Page.navigated"}).encode("utf-8"))
                        for idx in (2, 0, 1):
                            m = msgs[idx]
                            _send_server_frame(conn, 0x1, json.dumps({"id": m["id"], "result": {"m": m["method"]}}).encode("utf-8"))
                    else:
                        op, pl = _read_client_frame(conn)
                        req1 = json.loads(pl.decode("utf-8"))
                        # Send unsolicited event + Ping + 3-fragment large (>64KB) response!
                        _send_server_frame(conn, 0x1, json.dumps({"method": "DOM.documentUpdated"}).encode("utf-8"))
                        _send_server_frame(conn, 0x9, b"ping-xyz")
                        pong_op, pong_pl = _read_client_frame(conn)
                        if pong_op == 0xA:
                            pongs_seen.append(pong_pl)
                        full_reply = json.dumps({"id": req1["id"], "result": {"blob": big_blob}}).encode("utf-8")
                        _send_server_frame(conn, 0x1, full_reply[:100], fin=False)
                        _send_server_frame(conn, 0x0, full_reply[100:40000], fin=False)
                        _send_server_frame(conn, 0x0, full_reply[40000:], fin=True)
                except Exception:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            with patch.object(ab.subprocess, "run", side_effect=AssertionError("must not spawn node")):
                # Sequential: Ping/Pong + unsolicited event + 3-fragment >64KB payload
                r1 = ab._cdp_send_commands(
                    f"ws://127.0.0.1:{ws_port}/seq",
                    [{"method": "Page.captureScreenshot"}],
                    timeout=3.0,
                    batch=False,
                )
                self.assertEqual(len(r1), 1)
                self.assertEqual(r1[0]["result"]["blob"], big_blob)
                self.assertEqual(pongs_seen, [b"ping-xyz"])

                # Batch: out-of-order replies returned in exact command order
                r2 = ab._cdp_send_commands(
                    f"ws://127.0.0.1:{ws_port}/batch",
                    [{"method": "A"}, {"method": "B"}, {"method": "C"}],
                    timeout=3.0,
                    batch=True,
                )
                self.assertEqual([x["result"]["m"] for x in r2], ["A", "B", "C"])

                # Non-loopback & non-ws schemes MUST be refused
                self.assertEqual(ab._cdp_send_commands("ws://10.0.0.1:9222/x", [{"method": "A"}]), [])
                self.assertEqual(ab._cdp_send_commands(f"wss://127.0.0.1:{ws_port}/x", [{"method": "A"}]), [])
        finally:
            stop_evt.set()
            srv_sock.close()
            t.join(timeout=2.0)

    def test_05_test_mode_never_seeds_live_tailscale_devices_into_trusted_devices_json(self) -> None:
        """FLEET_TEST_ROOT or FLEET_ISOLATED=1 must skip live Tailscale device seeding on a fresh state dir."""
        with tempfile.TemporaryDirectory(prefix="fleet-test-seed-") as td:
            root = Path(td)
            for label, env_patch in (
                ("test_root", {"FLEET_TEST_ROOT": str(root), "FLEET_ISOLATED": ""}),
                ("isolated", {"FLEET_TEST_ROOT": "", "FLEET_ISOLATED": "1"}),
            ):
                sd = root / f"state-{label}"
                sd.mkdir(mode=0o700)
                with (
                    patch.dict(os.environ, {"FLEET_STATE_DIR": str(sd), **env_patch}),
                    patch.object(security, "tailscale_localapi_get", side_effect=AssertionError("must not query live Tailscale")),
                    patch.object(security.subprocess, "run", side_effect=AssertionError("must not run tailscale CLI")),
                ):
                    security._TRUSTED_DEVICES_CACHE = None
                    data = security.load_trusted_devices()
                self.assertEqual(data["enrolled"], [], label)
                self.assertEqual(data["pending"], [], label)
                on_disk = json.loads((sd / "trusted_devices.json").read_text(encoding="utf-8"))
                self.assertEqual(on_disk["enrolled"], [], label)

            # With neither FLEET_TEST_ROOT nor FLEET_ISOLATED set, production seeding still runs!
            sd_prod = root / "state-prod"
            sd_prod.mkdir(mode=0o700)
            fake_ts = {
                "Self": {"ID": "self-1", "PublicKey": "nodekey:1", "HostName": "demo-mac", "OS": "macOS", "TailscaleIPs": ["100.64.0.1"], "UserID": 7},
                "Peer": {},
            }
            with (
                patch.dict(os.environ, {"FLEET_STATE_DIR": str(sd_prod), "FLEET_TEST_ROOT": "", "FLEET_ISOLATED": ""}),
                patch.object(security, "tailscale_localapi_get", return_value=fake_ts),
            ):
                security._TRUSTED_DEVICES_CACHE = None
                prod_data = security.load_trusted_devices()
            self.assertEqual([d["stable_id"] for d in prod_data["enrolled"]], ["self-1"])


if __name__ == "__main__":
    unittest.main()
