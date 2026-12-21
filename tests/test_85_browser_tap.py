"""One Tap lifecycle, target isolation, phone-only input and CLI handoff."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fleetd import browser_tap as tap, messaging, tap_server as http

ROOT = Path(__file__).resolve().parents[1]
DNS = "fixture.test.ts.net"
ORIGIN = f"https://{DNS}:{tap.HTTPS_PORT}"
KEY = "A" * 32
TABS = [{"id": KEY, "url": "https://example.test/one/secret", "title": "private title"},
        {"id": "B" * 32, "url": "https://example.test/two", "title": "private"}]
JPEG = base64.b64encode(b"fixture-image").decode()
REQUEST = {"who": "sample-session", "why": "Check the test button", "selector": "/one/"}
TREE = {"frameTree": {"frame": {"loaderId": "one", "url": TABS[0]["url"]}}}
LAYOUT = {"cssVisualViewport": {"clientWidth": 1360, "clientHeight": 750, "pageX": 12, "pageY": 333}}


class TestRelay(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.enterContext(patch.dict(os.environ, FLEET_STATE_DIR=tmp.name))
        self.enterContext(patch.object(tap, "get_active_cdp_tabs", return_value=TABS))
        self.sender = self.enterContext(patch.object(tap, "send_message", return_value={"ok": True}))
        self.enterContext(patch.object(tap.tempfile, "gettempdir", return_value=tmp.name))
        self.inputs = []
        self.tree = TREE
        self.layout = LAYOUT

        def cdp(ws, commands, *, timeout, batch):
            self.assertEqual(ws, f"ws://127.0.0.1:{tap.AGENT_BROWSER_PORT}/devtools/page/{KEY}")
            responses = []
            for c in commands:
                method = c["method"]
                if method == "Page.captureScreenshot":
                    self.assertFalse(c["params"]["captureBeyondViewport"])
                    result = {"data": JPEG}
                elif method == "Page.getFrameTree":
                    result = self.tree
                elif method == "Page.getLayoutMetrics":
                    result = self.layout
                else:
                    self.assertEqual(method, "Input.dispatchMouseEvent")
                    self.assertTrue(batch)
                    self.inputs.append(c["params"])
                    result = {}
                responses.append({"result": result})
            return responses

        self.enterContext(patch.object(tap, "_cdp_send_commands", side_effect=cdp))
        self.srv = http.TapServer()
        self.relay = self.srv.taps
        self.addCleanup(self.relay.close)

    async def create(self):
        result = await self.relay.create(REQUEST, DNS)
        self.key = result["url"].split("#")[-1]
        self.assertEqual(result["url"], ORIGIN + "/tap#" + self.key)
        self.assertAlmostEqual(result["expires"] - time.time(), 180, delta=2)
        return self.relay.live[self.key]

    async def test_lifecycle_replay_follow_up_done_no_secrets(self):
        r = await self.create()
        self.assertIsNone(r.preview)
        self.sender.assert_called_once()
        notify_args, notify_kw = self.sender.call_args
        self.assertEqual(notify_args[0], "chief-of-staff")
        self.assertEqual(notify_kw, {"sender": "one-tap", "exact": True})
        notify_text = notify_args[1]
        self.assertIn(r.why, notify_text)
        self.assertIn(r.who, notify_text)
        for leak in (self.key, DNS, "https://", "8479", "preview-", str(self.dir)):
            self.assertNotIn(leak, notify_text)
        with self.assertRaisesRegex(tap.TapError, "already"):
            await self.relay.create(REQUEST, DNS)
        self.assertEqual(len(self.relay.cards()), 1)
        self.assertNotIn("jpeg", self.relay.cards()[0])
        self.assertEqual(self.inputs, [])
        for count in [1, 2]:
            frame = await self.relay.handle("frame", {"id": self.key})
            self.assertEqual(frame["jpeg"], JPEG)
            data = {"id": self.key, "frame": frame["frame"], "x": .25, "y": .8}
            # A background frame in flight must not invalidate the user's displayed image.
            await self.relay.handle("frame", {"id": self.key})
            results = await asyncio.gather(self.relay.handle("input", data), self.relay.handle("input", data),
                                           return_exceptions=True)
            self.assertEqual(results[0]["taps"], count)
            self.assertEqual(results[1].status, 409)
        self.assertEqual([i["type"] for i in self.inputs], ["mouseMoved", "mousePressed", "mouseReleased"] * 2)
        for c in self.inputs:
            self.assertEqual((c["x"], c["y"]), (340, 600))
        await self.relay.handle("done", {"id": self.key})
        self.assertEqual(self.relay.cards(), [])
        with self.assertRaises(tap.TapError) as cm:
            await self.relay.handle("frame", {"id": self.key})
        self.assertEqual(cm.exception.status, 410)
        audit = (self.dir / "logs/agent-browser-audit.jsonl").read_text()
        for text in (self.key, "private title", "secret", KEY, "fixture-image", JPEG, frame["frame"], DNS):
            self.assertNotIn(text, audit)
        self.assertIn("taps=2 Check the test button", audit)
        self.assertIn("sample-session", audit)

    async def test_expired_without_traffic_and_shutdown_cleanup(self):
        with patch.object(tap, "TTL", .12):
            result = await self.relay.create(REQUEST, DNS)
            r = self.relay.live[result["url"].split("#")[-1]]
            await asyncio.sleep(.2)
        self.assertIsNone(r.preview)
        self.assertFalse(self.relay.cards())
        self.assertFalse(self.relay.live)
        r = await self.create()
        self.relay.close()
        self.assertFalse(self.relay.live)
        orphan = tap._previews() / "preview-crash.jpg"
        orphan.touch()
        self.relay.clear_orphans()
        self.assertFalse(orphan.exists())

    async def test_fail_closed(self):
        for selector in ["example.test", "absent", "9", "", "A" * 31 + "C"]:
            with self.assertRaises(tap.TapError):
                await self.relay.create({**REQUEST, "selector": selector}, DNS)
        with self.assertRaises(tap.TapError):
            await self.relay.create({**REQUEST, "why": "line\ntwo"}, DNS)
        with self.assertRaises(tap.TapError):
            await self.relay.create(REQUEST, "evil.example")
        self.sender.assert_not_called()
        # Local Deck mode (dns=None) works cleanly without emitting a Tailscale URL
        local_res = await self.relay.create(REQUEST, None)
        self.assertTrue(local_res["ok"])
        self.assertNotIn("url", local_res)
        await self.relay.handle("done", {"id": local_res["id"]})
        self.sender.side_effect = ValueError("chief-of-staff missing")
        with self.assertRaisesRegex(tap.TapError, "notify"):
            await self.relay.create(REQUEST, DNS)
        self.assertFalse(self.relay.live)
        self.assertFalse(list(tap._previews().glob("*.jpg")))

    async def test_mcp_numbers_session_scoped_no_url_persistence(self):
        tap.remember_pages("session", [{"id": 7, "url": TABS[0]["url"]}], 9333)
        self.assertEqual(tap._resolve_target("7", "session"), KEY)
        self.assertEqual(tap._resolve_target(KEY.lower(), "other"), KEY)
        with self.assertRaises(tap.TapError):
            tap._resolve_target("7", "other")
        self.assertNotIn("secret", next(tap._page_maps("session").glob("*.json")).read_text())
        with patch.object(tap, "get_active_cdp_tabs", return_value=TABS + [TABS[0]]):
            tap.remember_pages("session", [{"id": 7, "url": TABS[0]["url"]}], 9333)
        with self.assertRaises(tap.TapError):
            tap._resolve_target("7", "session")

    async def test_newest_pending_then_done_expiry_and_empty(self):
        self.assertEqual(await self.relay.handle("pending", {}), {"next": None, "count": 0, "requests": []})
        first = await self.create()
        with patch.object(tap, "_capture", return_value=(tap._view(TREE, LAYOUT), JPEG)):
            second = await self.relay.create({**REQUEST, "selector": "/two", "why": "Second"}, DNS)
        key = second["url"].split("#")[-1]
        pending = await self.relay.handle("pending", {})
        self.assertEqual(
            pending,
            {"next": self.relay.live[key].info(), "count": 2, "requests": [first.info(), self.relay.live[key].info()]},
        )
        self.assertNotIn("jpeg", pending["next"])
        # Pending info never grants a click, and a pinned link never changes its target.
        self.assertEqual(self.inputs, [])
        old = await self.relay.handle("frame", {"id": first.key})
        self.assertEqual(old["id"], first.key)
        self.assertNotIn("waiting", old)
        queued = await self.relay.handle("frame", {"id": first.key, "queue": True})
        self.assertEqual(queued["waiting"], 1)
        await self.relay.handle("done", {"id": key})
        self.assertEqual((await self.relay.handle("pending", {}))["next"]["id"], first.key)
        first.expires = time.time() - 1
        self.assertEqual(await self.relay.handle("pending", {}), {"next": None, "count": 0, "requests": []})

    async def test_invalid_input_navigation_and_expiry(self):
        r = await self.create()
        f = await self.relay.handle("frame", {"id": self.key})
        data = {"id": self.key, "frame": f["frame"], "x": .8, "y": .6}
        for x in [False, True, 1, -1, float("nan"), float("inf"), [1], "1", None]:
            with self.assertRaises(tap.TapError):
                await self.relay.handle("input", {**data, "x": x})
        self.tree = {"frameTree": {"frame": {**TREE["frameTree"]["frame"], "loaderId": "other"}}}
        with self.assertRaisesRegex(tap.TapError, "changed"):
            await self.relay.handle("input", data)
        data["frame"] = (await self.relay.handle("frame", {"id": self.key}))["frame"]
        self.layout = {"cssVisualViewport": {**LAYOUT["cssVisualViewport"], "pageX": 51}}
        with self.assertRaisesRegex(tap.TapError, "changed"):
            await self.relay.handle("input", data)
        with patch.object(tap, "MAX_FRAME_AGE", -1):
            data["frame"] = (await self.relay.handle("frame", {"id": self.key}))["frame"]
        with self.assertRaisesRegex(tap.TapError, "Stale"):
            await self.relay.handle("input", data)
        r.expires = time.time() - 1
        with self.assertRaises(tap.TapError) as cm:
            await self.relay.handle("input", data)
        self.assertEqual(cm.exception.status, 410)
        self.assertIsNone(r.preview)
        self.assertEqual(self.inputs, [])

    async def test_exact_message_never_falls_back_to_prefix(self):
        with patch.object(messaging, "list_sessions", return_value=[{"name": "chief-of-staff-other"}]):
            with self.assertRaisesRegex(ValueError, "Live session not found"):
                messaging.send_message("chief-of-staff", "test", sender="one-tap", exact=True)

    async def test_http_auth_cors_cli_no_other_fleet_routes(self):
        self.enterContext(patch.object(http, "_active_https_dns", return_value=DNS))
        self.enterContext(patch.object(http, "_owner_tailscale_login", return_value="fixture"))
        verify = self.enterContext(patch.object(http, "verify_tailscale_serve_request", return_value={"ok": False}))
        srv = await asyncio.start_server(self.srv.handle_client, "127.0.0.1", 0)
        self.addCleanup(srv.close)
        port = srv.sockets[0].getsockname()[1]

        async def call(path, headers=None, body=None):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            payload = b"" if body is None else json.dumps(body).encode()
            method = "GET" if body is None else "POST"
            hdrs = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
            writer.write(f"{method} {path} HTTP/1.1\r\n{hdrs}Content-Length: {len(payload)}\r\n\r\n".encode() + payload)
            await writer.drain()
            reply = await reader.read()
            writer.close()
            await writer.wait_closed()
            return int(reply.split()[1]), reply

        cli = {"Authorization": "Bearer " + self.srv.owner_token}
        phone = {"Tailscale-User-Login": "fixture", "X-Forwarded-Proto": "https", "X-Forwarded-For": "100.64.0.1"}
        post = {**phone, "Origin": ORIGIN, "X-Fleet-Tap": "1"}
        for headers in ({}, {**cli, "Origin": ORIGIN}, {**cli, **phone}):
            self.assertEqual((await call(http.PREFIX+"request", headers, REQUEST))[0], 403)
        for headers in ({}, cli, phone, {**cli, **phone}):
            self.assertEqual((await call("/tap", headers))[0], 403)
        verify.return_value = {"ok": True}
        self.assertEqual((await call("/api/state", phone))[0], 403)
        self.assertEqual((await call("/../web/index.html", phone))[0], 403)
        status, page = await call("/tap", phone)
        self.assertEqual(status, 200)
        self.assertIn(b"Cache-Control: no-store", page)
        self.assertIn(b"frame-ancestors 'none'", page)
        self.assertIn(b"apple-touch-icon", page)
        self.assertNotIn(b"__BUILD__", page)
        self.assertIn(self.srv.ui_version.encode(), page)
        status, raw = await call("/tap.webmanifest?v=check", phone)
        self.assertEqual(status, 200)
        self.assertIn(b"Cache-Control: no-store", raw)
        manifest = json.loads(raw.split(b"\r\n\r\n", 1)[1])
        self.assertEqual(manifest["start_url"], "/tap")
        self.assertEqual(manifest["display"], "standalone")
        for icon in ["/icon-180.png", *(item["src"] for item in manifest["icons"])]:
            status, png = await call(icon, phone)
            self.assertEqual(status, 200)
            self.assertIn(b"Content-Type: image/png", png)
        env = dict(os.environ, FLEET_SESSION_NAME=REQUEST["who"], FLEET_TAP_PORT=str(port))
        env.pop("FLEET_OWNER_TOKEN", None)
        proc = await asyncio.create_subprocess_exec(str(ROOT / "bin/fleet"), "browser", "tap-request",
            REQUEST["selector"], REQUEST["why"], env=env, stdout=asyncio.subprocess.PIPE)
        stdout, _ = await proc.communicate()
        self.assertEqual(proc.returncode, 0)
        key = next(iter(self.relay.live))
        self.assertEqual(stdout.decode().strip(), ORIGIN + "/tap#" + key)
        self.assertEqual((await call("/cards", post))[0], 403)
        status, cards = await call("/cards", {**phone, "Origin": "https://" + DNS})
        self.assertEqual(status, 200)
        self.assertIn(b"Access-Control-Allow-Origin: https://" + DNS.encode(), cards)
        self.assertIn(key.encode(), cards)
        for headers in (cli, phone, {**post, "Origin": "https://other.test"}, {**post, "X-Fleet-Tap": ""}):
            self.assertEqual((await call(http.PREFIX+"frame", headers, {"id": key}))[0], 403)
            self.assertEqual((await call(http.PREFIX+"pending", headers, {}))[0], 403)
        status, pending = await call(http.PREFIX+"pending", post, {})
        self.assertEqual(status, 200)
        self.assertIn(key.encode(), pending)
        self.assertIn(b"Cache-Control: no-store", pending)
        self.assertEqual((await call(http.PREFIX+"frame", post, {"id": key}))[0], 200)
        self.assertEqual((await call(http.PREFIX+"done", post, {"id": key}))[0], 200)
        self.assertEqual((await call(http.PREFIX+"frame", post, {"id": key}))[0], 410)
