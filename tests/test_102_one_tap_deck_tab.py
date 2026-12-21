"""Failing-first tests for Item 2: One Tap integrated as a Fleet Deck tab behind Deck auth, f1ae342 guard, and Face ID once."""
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
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import browser_tap as tap
from fleetd import config, server
from fleetd import tap_server as tap_http

_QB_ENV = (os.environ.get("FLEET_QUIET_BROWSER_MJS") or "").strip()
QUIET_BROWSER_MJS = Path(_QB_ENV).expanduser() if _QB_ENV else Path("/dev/null/missing-quiet-browser.mjs")

DNS = "fixture.test.ts.net"
KEY = "A" * 32
TABS = [{"id": KEY, "url": "https://example.test/captcha/secret-path", "title": "private tab"}]
JPEG = base64.b64encode(b"fixture-jpeg-bytes").decode("ascii")
TREE = {"frameTree": {"frame": {"loaderId": "ldr-1", "url": TABS[0]["url"]}}}
LAYOUT = {"cssVisualViewport": {"clientWidth": 1200, "clientHeight": 800, "pageX": 0, "pageY": 0}}
ALLOWED_CDP_METHODS = frozenset(
    {"Page.getFrameTree", "Page.getLayoutMetrics", "Page.captureScreenshot", "Input.dispatchMouseEvent"}
)


class TestOneTapDeckTab(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-one-tap-deck-")
        self._state_dir = Path(self._tmp.name)
        self._prev_env = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_ISOLATED",
                "FLEET_INPROCESS_STATE_REFRESH",
                "FLEET_TAP_PORT",
                "FLEET_VAULT_NO_NOTIFY",
            )
        }
        os.environ["FLEET_STATE_DIR"] = str(self._state_dir)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
        os.environ["FLEET_VAULT_NO_NOTIFY"] = "1"

        # Seed a dummy passkey so remote Face ID step-up enforces 428
        config.write_json_atomic(
            self._state_dir / "passkeys.json",
            [{"id": "pk-iphone-1", "label": "iPhone Face ID", "public_key_pem": "DUMMY", "sign_count": 1, "created_at": time.time()}],
            mode=0o600,
        )

        self.cdp_methods_seen: list[str] = []
        self.cdp_inputs: list[dict[str, Any]] = []
        self.notified_messages: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self._proof_calls: list[str | None] = []
        self._allow_proof_token = "valid-faceid-proof-once"

        def _fake_cdp(ws: str, commands: list[dict[str, Any]], *, timeout: float, batch: bool) -> list[dict[str, Any]]:
            out = []
            for c in commands:
                m = c["method"]
                self.cdp_methods_seen.append(m)
                if m == "Page.captureScreenshot":
                    out.append({"result": {"data": JPEG}})
                elif m == "Page.getFrameTree":
                    out.append({"result": TREE})
                elif m == "Page.getLayoutMetrics":
                    out.append({"result": LAYOUT})
                elif m == "Input.dispatchMouseEvent":
                    self.cdp_inputs.append(c["params"])
                    out.append({"result": {}})
                else:
                    raise AssertionError(f"Forbidden CDP method called: {m}")
            return out

        def _fake_notify_send(*args: Any, **kwargs: Any) -> dict[str, Any]:
            self.notified_messages.append((args, kwargs))
            return {"ok": True}

        def _fake_consume_proof(proof: str | None) -> bool:
            self._proof_calls.append(proof)
            if proof and proof == self._allow_proof_token:
                # Single-use proof: consume once!
                self._allow_proof_token = ""
                return True
            return False

        self._fake_state = {
            "sessions": [],
            "parked": [],
            "briefs": [],
            "stale_briefs": [],
            "accounts": [],
            "proposals": [],
            "nodes": [],
            "system": {"host": "studio"},
            "vault": {},
            "updated_at": 1765700000.0,
        }

        self._patches = [
            patch.object(tap, "get_active_cdp_tabs", return_value=TABS),
            patch.object(tap, "_cdp_send_commands", side_effect=_fake_cdp),
            patch.object(tap, "send_message", side_effect=_fake_notify_send),
            patch.object(tap.tempfile, "gettempdir", return_value=str(self._state_dir)),
            patch.object(server, "build_state_payload", side_effect=lambda *a, **kw: dict(self._fake_state)),
            patch.object(server, "consume_step_up_proof", side_effect=_fake_consume_proof),
            patch.object(server, "_active_https_dns", return_value=DNS),
            patch.object(server, "_owner_tailscale_login", return_value="owner@example.test"),
            patch.object(tap_http, "_active_https_dns", return_value=DNS),
            patch.object(tap_http, "_owner_tailscale_login", return_value="owner@example.test"),
        ]
        for p in self._patches:
            p.start()

        # Start real TapServer on ephemeral loopback port
        self.tap_srv = tap_http.TapServer()
        self.tap_tcp = await asyncio.start_server(self.tap_srv.handle_client, "127.0.0.1", 0)
        self.tap_port = int(self.tap_tcp.sockets[0].getsockname()[1])
        os.environ["FLEET_TAP_PORT"] = str(self.tap_port)

        # Start real FleetHTTPServer on ephemeral loopback port
        self.fleet_srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.fleet_srv.start()
        assert self.fleet_srv.server is not None and self.fleet_srv.server.sockets
        self.fleet_port = int(self.fleet_srv.server.sockets[0].getsockname()[1])
        self.owner_token = self.fleet_srv.owner_token

    async def asyncTearDown(self) -> None:
        await self.fleet_srv.close()
        self.tap_srv.taps.close()
        self.tap_tcp.close()
        await self.tap_tcp.wait_closed()
        for p in reversed(self._patches):
            p.stop()
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    async def _raw_http(
        self,
        port: int,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            hdrs = dict(headers or {})
            lower_keys = {k.lower() for k in hdrs}
            if "host" not in lower_keys:
                hdrs["Host"] = f"127.0.0.1:{port}"
            if body and "content-length" not in lower_keys:
                hdrs["Content-Length"] = str(len(body))
            if "connection" not in lower_keys:
                hdrs["Connection"] = "close"
            lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
            await writer.drain()
            status_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not status_line:
                return 0, {}, b""
            code = int(status_line.decode("latin-1").split(" ", 2)[1])
            resp_hdrs: dict[str, str] = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not line or line in (b"\r\n", b"\n"):
                    break
                if b":" in line:
                    k, v = line.decode("latin-1").split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            resp_body = await asyncio.wait_for(reader.read(), timeout=5.0)
            return code, resp_hdrs, resp_body
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _create_tap_request(self, why: str = "Tap verify checkbox") -> str:
        res = await self.tap_srv.taps.create({"who": "demo-worker", "why": why, "selector": "/captcha/"}, DNS)
        return str(res.get("id") or res["url"].split("#")[-1])

    async def test_notification_contains_no_token_secret_host_or_address(self) -> None:
        """A tap request notification carries NO token, URL secret, hostname, IP/port, or file path."""
        tap_id = await self._create_tap_request("Solve checkbox")
        self.assertEqual(len(self.notified_messages), 1)
        args, kwargs = self.notified_messages[0]
        msg_text = str(args[1])
        self.assertIn("Solve checkbox", msg_text)
        self.assertIn("demo-worker", msg_text)
        for forbidden in (
            tap_id,
            DNS,
            ".ts.net",
            "https://",
            "http://",
            "8479",
            "7401",
            "127.0.0.1",
            "/var/",
            "/tmp/",
            "preview-",
            str(self._state_dir),
            self.owner_token,
        ):
            self.assertNotIn(forbidden, msg_text, f"Notification leaked {forbidden!r}: {msg_text!r}")

    async def test_remote_face_id_once_then_taps_without_reprompt_and_done_revokes(self) -> None:
        """Remote Deck asks Face ID ONCE on open; subsequent frames & taps succeed without re-prompt; Done ends access."""
        tap_id = await self._create_tap_request("Tap Verify button")
        ts_origin = f"https://{DNS}"
        remote_hdrs = {
            "Host": DNS,
            "Tailscale-User-Login": "owner@example.test",
            "X-Forwarded-For": "100.77.88.99",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": DNS,
            "Origin": ts_origin,
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
            "X-Fleet-Tap": "1",
        }
        with (
            patch.object(server, "verify_tailscale_serve_request", return_value={"ok": True, "device": {"stable_id": "iphone-1"}}),
            patch.object(tap_http, "is_fleetd_server_process", return_value=(True, os.getpid(), "python3")),
        ):
            # 1. GET /api/state exposes state.one_tap + capability (NO JPEGs or URLs!)
            st_code, _, st_raw = await self._raw_http(self.fleet_port, "GET", "/api/state", remote_hdrs)
            self.assertEqual(st_code, 200)
            st_json = json.loads(st_raw.decode("utf-8"))
            self.assertTrue((st_json.get("capabilities") or {}).get("one_tap_in_deck"))
            ot = st_json.get("one_tap") or {}
            self.assertTrue(ot.get("available"))
            self.assertEqual(ot.get("count"), 1)
            self.assertEqual(ot["requests"][0]["id"], tap_id)
            self.assertFalse(ot["requests"][0]["unlocked"])
            self.assertNotIn("jpeg", ot["requests"][0])

            # 2. POST /api/agent-browser/tap/pending lists requests with no Face ID needed
            p_code, _, p_raw = await self._raw_http(
                self.fleet_port, "POST", "/api/agent-browser/tap/pending", remote_hdrs, b"{}"
            )
            self.assertEqual(p_code, 200)
            p_json = json.loads(p_raw.decode("utf-8"))
            self.assertEqual(p_json["count"], 1)
            self.assertEqual(p_json["requests"][0]["id"], tap_id)

            # 3. Remote /open (and /frame and /input) WITHOUT Face ID proof -> 428!
            for ep, payload in (
                ("/api/agent-browser/tap/open", {"id": tap_id, "queue": True}),
                ("/api/agent-browser/tap/frame", {"id": tap_id, "queue": True}),
                ("/api/agent-browser/tap/input", {"id": tap_id, "frame": "bogus", "x": 0.5, "y": 0.5}),
            ):
                c428, _, b428 = await self._raw_http(
                    self.fleet_port, "POST", ep, remote_hdrs, json.dumps(payload).encode("utf-8")
                )
                self.assertEqual(c428, 428, f"{ep} without proof must return 428, got {c428}: {b428!r}")
                j428 = json.loads(b428.decode("utf-8"))
                self.assertTrue(j428.get("passkey_required"))
                self.assertEqual(j428.get("action"), f"tap-open:{tap_id}")
            self.assertEqual(self.cdp_inputs, [])

            # 4. Remote /open WITH ONE Face ID proof -> 200, unlocked, returns live frame + HttpOnly fleet_tap_session cookie!
            c_open, h_open, b_open = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/open",
                {**remote_hdrs, "X-Fleet-Passkey-Proof": "valid-faceid-proof-once"},
                json.dumps({"id": tap_id, "queue": True}).encode("utf-8"),
            )
            self.assertEqual(c_open, 200, b_open.decode("utf-8", errors="replace"))
            j_open = json.loads(b_open.decode("utf-8"))
            self.assertTrue(j_open["ok"])
            self.assertTrue(j_open["unlocked"])
            self.assertEqual(j_open["jpeg"], JPEG)
            frame1 = j_open["frame"]
            set_cookie = h_open.get("set-cookie", "")
            self.assertIn("fleet_tap_session=", set_cookie)
            self.assertIn("HttpOnly", set_cookie)
            tap_cookie_pair = set_cookie.split(";", 1)[0].strip()
            remote_unlocked_hdrs = {**remote_hdrs, "Cookie": tap_cookie_pair}

            # 5. Subsequent /input AND /frame inside the session window WITHOUT any proof header -> 200 (NO re-prompt!)
            c_in1, _, b_in1 = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/input",
                remote_unlocked_hdrs,
                json.dumps({"id": tap_id, "frame": frame1, "x": 0.25, "y": 0.5}).encode("utf-8"),
            )
            self.assertEqual(c_in1, 200, b_in1.decode("utf-8", errors="replace"))
            self.assertEqual(json.loads(b_in1.decode("utf-8"))["taps"], 1)

            c_fr2, _, b_fr2 = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/frame",
                remote_unlocked_hdrs,
                json.dumps({"id": tap_id, "queue": True}).encode("utf-8"),
            )
            self.assertEqual(c_fr2, 200)
            frame2 = json.loads(b_fr2.decode("utf-8"))["frame"]

            c_in2, _, b_in2 = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/input",
                remote_unlocked_hdrs,
                json.dumps({"id": tap_id, "frame": frame2, "x": 0.5, "y": 0.75}).encode("utf-8"),
            )
            self.assertEqual(c_in2, 200)
            self.assertEqual(json.loads(b_in2.decode("utf-8"))["taps"], 2)
            # Only 2 mouse sequences dispatched; strictly allowed CDP methods only (ZERO focus/activate!)
            self.assertEqual(len(self.cdp_inputs), 6)
            self.assertTrue(
                set(self.cdp_methods_seen).issubset(ALLOWED_CDP_METHODS),
                f"Unexpected CDP methods: {set(self.cdp_methods_seen) - ALLOWED_CDP_METHODS}",
            )

            # 6. A DIFFERENT remote device still gets 428 even while iphone-1 is unlocked (even if it guessed/had cookie)!
            with patch.object(
                server, "verify_tailscale_serve_request", return_value={"ok": True, "device": {"stable_id": "other-ipad"}}
            ):
                c_other, _, _ = await self._raw_http(
                    self.fleet_port,
                    "POST",
                    "/api/agent-browser/tap/frame",
                    remote_unlocked_hdrs,
                    json.dumps({"id": tap_id}).encode("utf-8"),
                )
                self.assertEqual(c_other, 428)

            # 7. POST /api/agent-browser/tap/done ends access immediately -> subsequent /frame gets 410 (or 428 after unlock cleared)
            c_done, _, b_done = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/done",
                remote_unlocked_hdrs,
                json.dumps({"id": tap_id}).encode("utf-8"),
            )
            self.assertEqual(c_done, 200, b_done.decode("utf-8", errors="replace"))
            self.assertEqual(self.tap_srv.taps.cards(), [])

            # Direct local check with fresh proof confirms request is gone (410)
            self._allow_proof_token = "proof-check-410"
            local_hdrs = {
                "Host": f"127.0.0.1:{self.fleet_port}",
                "Origin": f"http://127.0.0.1:{self.fleet_port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
                "X-Fleet-Passkey-Proof": "proof-check-410",
            }
            c_gone, _, _ = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/frame",
                local_hdrs,
                json.dumps({"id": tap_id}).encode("utf-8"),
            )
            self.assertEqual(c_gone, 410)

    async def test_loopback_agent_cannot_open_frame_or_tap_with_or_without_bearer(self) -> None:
        """Blocker A: loopback agent POSTs (no Origin or spoofed Origin, with/without Bearer) get 403/428 with 0 taps & 0 frames."""
        tap_id = await self._create_tap_request("Loopback agent attack test")
        with patch.object(tap_http, "is_fleetd_server_process", return_value=(True, os.getpid(), "python3")):
            # 1. Agent-style curl on loopback: NO Origin (with AND without Bearer) -> 403, 0 frames, 0 taps!
            for extra in ({}, {"Authorization": f"Bearer {self.owner_token}"}):
                for ep, body in (
                    ("/api/agent-browser/tap/open", {"id": tap_id}),
                    ("/api/agent-browser/tap/frame", {"id": tap_id}),
                    ("/api/agent-browser/tap/input", {"id": tap_id, "frame": "any", "x": 0.5, "y": 0.5}),
                ):
                    code, _, raw = await self._raw_http(
                        self.fleet_port,
                        "POST",
                        ep,
                        {"Content-Type": "application/json", **extra},
                        json.dumps(body).encode("utf-8"),
                    )
                    self.assertIn(code, (403, 428), f"Loopback agent {ep} ({extra}) must be refused, got {code}: {raw!r}")
                    self.assertNotIn(JPEG.encode(), raw, f"Frame bytes leaked on {ep}!")

            # 2. Agent spoofing same-origin local browser headers WITHOUT Touch ID proof -> 428, 0 frames, 0 taps!
            spoof_local_hdrs = {
                "Host": f"127.0.0.1:{self.fleet_port}",
                "Origin": f"http://127.0.0.1:{self.fleet_port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.owner_token}",
            }
            for ep, body in (
                ("/api/agent-browser/tap/open", {"id": tap_id}),
                ("/api/agent-browser/tap/frame", {"id": tap_id}),
                ("/api/agent-browser/tap/input", {"id": tap_id, "frame": "any", "x": 0.5, "y": 0.5}),
            ):
                code, _, raw = await self._raw_http(
                    self.fleet_port, "POST", ep, spoof_local_hdrs, json.dumps(body).encode("utf-8")
                )
                self.assertEqual(code, 428, f"Spoofed local browser {ep} without passkey must return 428, got {code}: {raw!r}")
                self.assertNotIn(JPEG.encode(), raw)

            # 3. Legitimate Mac Desktop browser unlocks with Touch ID proof -> gets HttpOnly fleet_tap_session cookie
            self._allow_proof_token = "mac-touch-id-proof"
            c_mac, h_mac, b_mac = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/open",
                {
                    "Host": f"127.0.0.1:{self.fleet_port}",
                    "Origin": f"http://127.0.0.1:{self.fleet_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                    "X-Fleet-Passkey-Proof": "mac-touch-id-proof",
                },
                json.dumps({"id": tap_id}).encode("utf-8"),
            )
            self.assertEqual(c_mac, 200, b_mac.decode("utf-8", errors="replace"))
            mac_frame = json.loads(b_mac.decode("utf-8"))["frame"]
            mac_cookie = h_mac.get("set-cookie", "").split(";", 1)[0].strip()
            self.assertTrue(mac_cookie.startswith("fleet_tap_session="))

            # 4. EVEN WHILE Mac Desktop is unlocked, a local agent WITHOUT that HttpOnly cookie STILL gets 428!
            c_piggy, _, b_piggy = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/input",
                spoof_local_hdrs,
                json.dumps({"id": tap_id, "frame": mac_frame, "x": 0.5, "y": 0.5}).encode("utf-8"),
            )
            self.assertEqual(c_piggy, 428, f"Agent must NOT piggyback on unlocked local Mac session: {c_piggy} {b_piggy!r}")
            self.assertEqual(self.cdp_inputs, [])

            # 5. The real Mac browser WITH its HttpOnly cookie taps cleanly without a second Touch ID prompt!
            c_tap_ok, _, b_tap_ok = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/input",
                {
                    "Host": f"127.0.0.1:{self.fleet_port}",
                    "Origin": f"http://127.0.0.1:{self.fleet_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                    "Cookie": mac_cookie,
                },
                json.dumps({"id": tap_id, "frame": mac_frame, "x": 0.4, "y": 0.6}).encode("utf-8"),
            )
            self.assertEqual(c_tap_ok, 200, b_tap_ok.decode("utf-8", errors="replace"))
            self.assertEqual(json.loads(b_tap_ok.decode("utf-8"))["taps"], 1)

            # 6. Pending & Done remain open to authed loopback callers (no biometric required to list or stop)
            c_pend, _, _ = await self._raw_http(self.fleet_port, "POST", "/api/agent-browser/tap/pending", {}, b"{}")
            self.assertEqual(c_pend, 200)
            c_done, _, _ = await self._raw_http(
                self.fleet_port, "POST", "/api/agent-browser/tap/done", {}, json.dumps({"id": tap_id}).encode("utf-8")
            )
            self.assertEqual(c_done, 200)

            # 7. When 0 passkeys are registered, One Tap open/frame/input STILL fails closed (403)!
            (self._state_dir / "passkeys.json").write_text("[]", encoding="utf-8")
            tap_id2 = await self._create_tap_request("Zero passkey fail-closed test")
            c_nopk, _, b_nopk = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/open",
                spoof_local_hdrs,
                json.dumps({"id": tap_id2}).encode("utf-8"),
            )
            self.assertEqual(c_nopk, 403, f"Expected 403 fail-closed when 0 passkeys registered, got {c_nopk}: {b_nopk!r}")
            self.assertNotIn(JPEG.encode(), b_nopk)

    async def test_tap_server_rejects_direct_cli_bearer_relay_impersonation(self) -> None:
        """A local CLI/script holding owner_token CANNOT impersonate fleetd.server directly on TapServer."""
        tap_id = await self._create_tap_request("Direct CLI guard test")
        with patch.object(tap_http, "is_fleetd_server_process", return_value=(False, os.getpid(), "python3")):
            for action in ("pending", "frame", "input", "done"):
                code, _, _ = await self._raw_http(
                    self.tap_port,
                    "POST",
                    f"/api/agent-browser/tap/{action}",
                    {
                        "Host": f"127.0.0.1:{self.tap_port}",
                        "Authorization": f"Bearer {self.owner_token}",
                        "X-Fleet-Deck-Relay": "1",
                        "Content-Type": "application/json",
                    },
                    json.dumps({"id": tap_id, "frame": "x", "x": 0.5, "y": 0.5}).encode("utf-8"),
                )
                self.assertEqual(code, 403, f"Non-fleetd.server peer must get 403 on TapServer /{action}, got {code}")
        self.assertEqual(self.cdp_inputs, [])

    async def test_other_local_port_and_rebinding_host_cannot_open_or_relay_tap_including_real_chrome(self) -> None:
        """Neither a page on another localhost port (HTTP + real headless Chrome) nor a rebinding host can open or relay a tap."""
        tap_id = await self._create_tap_request("CSRF guard test")
        with patch.object(tap_http, "is_fleetd_server_process", return_value=(True, os.getpid(), "python3")):
            # First get a real valid frame via legitimate local Deck origin + Touch ID proof so attacker knows a valid frame token!
            self._allow_proof_token = "csrf-setup-proof"
            local_ok_hdrs = {
                "Host": f"127.0.0.1:{self.fleet_port}",
                "Origin": f"http://127.0.0.1:{self.fleet_port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
                "X-Fleet-Passkey-Proof": "csrf-setup-proof",
            }
            c_fr, _, b_fr = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/open",
                local_ok_hdrs,
                json.dumps({"id": tap_id}).encode("utf-8"),
            )
            self.assertEqual(c_fr, 200)
            valid_frame = json.loads(b_fr.decode("utf-8"))["frame"]

            # 1. Cross-port local page (text/plain & JSON) -> 403 on open, frame, input, done
            for ep, payload in (
                ("/api/agent-browser/tap/open", {"id": tap_id}),
                ("/api/agent-browser/tap/frame", {"id": tap_id}),
                ("/api/agent-browser/tap/input", {"id": tap_id, "frame": valid_frame, "x": 0.5, "y": 0.5}),
                ("/api/agent-browser/tap/done", {"id": tap_id}),
            ):
                for bad_hdrs in (
                    {"Origin": "http://127.0.0.1:7612", "Content-Type": "text/plain"},
                    {"Origin": "http://127.0.0.1:7612", "Sec-Fetch-Site": "same-site", "Content-Type": "application/json"},
                    {
                        "Host": f"evil.example:{self.fleet_port}",
                        "Origin": f"http://evil.example:{self.fleet_port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                    },
                ):
                    code, _, _ = await self._raw_http(
                        self.fleet_port, "POST", ep, bad_hdrs, json.dumps(payload).encode("utf-8")
                    )
                    self.assertEqual(code, 403, f"Expected 403 on {ep} with {bad_hdrs}, got {code}")

            # Same-origin text/plain -> 415
            c_415, _, _ = await self._raw_http(
                self.fleet_port,
                "POST",
                "/api/agent-browser/tap/input",
                {
                    "Host": f"127.0.0.1:{self.fleet_port}",
                    "Origin": f"http://127.0.0.1:{self.fleet_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "text/plain",
                },
                json.dumps({"id": tap_id, "frame": valid_frame, "x": 0.5, "y": 0.5}).encode("utf-8"),
            )
            self.assertEqual(c_415, 415)
            self.assertEqual(self.cdp_inputs, [])

            # 2. Real headless Chrome (quiet-browser.mjs) on another localhost port trying no-cors text/plain & JSON!
            node_bin = shutil.which("node")
            if node_bin and QUIET_BROWSER_MJS.is_file():
                attack_html = f"""<!doctype html><html><body><script>
window.__run = async () => {{
  const base = {json.dumps(f"http://127.0.0.1:{self.fleet_port}")};
  await fetch(base + "/api/agent-browser/tap/open", {{
    method: "POST", mode: "no-cors", headers: {{ "Content-Type": "text/plain" }},
    body: JSON.stringify({{ id: {json.dumps(tap_id)} }})
  }}).catch(() => null);
  await fetch(base + "/api/agent-browser/tap/input", {{
    method: "POST", mode: "no-cors", headers: {{ "Content-Type": "text/plain" }},
    body: JSON.stringify({{ id: {json.dumps(tap_id)}, frame: {json.dumps(valid_frame)}, x: 0.5, y: 0.5 }})
  }}).catch(() => null);
  return "done";
}};
</script></body></html>""".encode("utf-8")

                async def _att_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                    try:
                        await asyncio.wait_for(reader.readline(), timeout=3.0)
                        while True:
                            ln = await asyncio.wait_for(reader.readline(), timeout=3.0)
                            if not ln or ln in (b"\r\n", b"\n"):
                                break
                        writer.write(
                            f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(attack_html)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                            + attack_html
                        )
                        await writer.drain()
                    finally:
                        writer.close()
                        try:
                            await writer.wait_closed()
                        except Exception:
                            pass

                att_srv = await asyncio.start_server(_att_handler, "127.0.0.1", 0)
                att_port = int(att_srv.sockets[0].getsockname()[1])
                script = self._state_dir / "chrome_tap_attack.mjs"
                script.write_text(
                    f"""
import {{ pathToFileURL }} from "node:url";
const {{ chromium }} = await import(pathToFileURL({json.dumps(str(QUIET_BROWSER_MJS))}).href);
const browser = await chromium.launch({{ headless: true }});
try {{
  const page = await (await browser.newContext()).newPage();
  await page.goto({json.dumps(f"http://127.0.0.1:{att_port}/")}, {{ waitUntil: "domcontentloaded", timeout: 15000 }});
  await page.evaluate(() => window.__run());
  await page.waitForTimeout(200);
}} finally {{
  await browser.close();
}}
""",
                    encoding="utf-8",
                )
                try:
                    proc = await asyncio.create_subprocess_exec(
                        node_bin, str(script), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                    )
                    out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=25.0)
                    self.assertEqual(proc.returncode, 0, f"quiet-browser failed:\n{out_b.decode()}\n{err_b.decode()}")
                finally:
                    att_srv.close()
                    await att_srv.wait_closed()
                self.assertEqual(self.cdp_inputs, [], "Cross-origin Chrome page MUST NOT relay a single tap!")

    async def test_real_kernel_pid_check_allows_fleetd_server_and_refuses_cli_subprocess(self) -> None:
        """Blocker B: unmocked XNU proc_pidinfo listener check allows real Deck listener PID and refuses argv-spoofing `fleetd.server` subprocess!"""
        tap_id = await self._create_tap_request("Kernel PID check")
        # Allocate side port for our test Deck daemon and tell TapServer which Deck port to trust
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            side_port = int(s.getsockname()[1])

        with patch.dict(os.environ, {"FLEET_PORT": str(side_port)}):
            # 1. A rogue process whose argv SPOOFS `fleetd.server` AND holds owner_token + X-Fleet-Deck-Relay: 1 MUST get 403!
            spoof_script = self._state_dir / "spoof_relay.py"
            spoof_script.write_text(
                "import http.client, sys\n"
                "c = http.client.HTTPConnection('127.0.0.1', int(sys.argv[1]), timeout=5)\n"
                "c.request('POST', '/api/agent-browser/tap/pending', b'{}', "
                "{'Host': f'127.0.0.1:{sys.argv[1]}', 'Content-Type': 'application/json', "
                "'Authorization': f'Bearer {sys.argv[2]}', 'X-Fleet-Deck-Relay': '1'})\n"
                "print(c.getresponse().status)\n",
                encoding="utf-8",
            )
            p_spoof = await asyncio.create_subprocess_exec(
                sys.executable, str(spoof_script), str(self.tap_port), self.owner_token, "fleetd.server",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            out_sp, err_sp = await asyncio.wait_for(p_spoof.communicate(), timeout=10.0)
            self.assertEqual(p_spoof.returncode, 0, err_sp.decode())
            self.assertEqual(
                out_sp.decode().strip(),
                "403",
                f"Argv-spoofing `fleetd.server` process MUST get 403 from TapServer, got {out_sp.decode()!r}",
            )

            # 2. A real separate `python3 -m fleetd.server <side_port>` holding LISTEN on `side_port` passes UNMOCKED check!
            env = dict(os.environ)
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
            env["FLEET_STATE_DIR"] = str(self._state_dir)
            env["FLEET_HOST"] = "127.0.0.1"
            env["FLEET_PORT"] = str(side_port)
            env["FLEET_ISOLATED"] = "1"
            env["FLEET_VAULT_NO_NOTIFY"] = "1"
            env["FLEET_TAP_PORT"] = str(self.tap_port)
            proc = subprocess.Popen(
                [sys.executable, "-m", "fleetd.server", str(side_port)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                deadline = time.time() + 10.0
                ready = False
                while time.time() < deadline:
                    if proc.poll() is not None:
                        out, err = proc.communicate(timeout=2.0)
                        self.fail(f"Side-port fleetd.server exited early:\nSTDOUT:\n{out}\nSTDERR:\n{err}")
                    try:
                        c, _, _ = await self._raw_http(side_port, "GET", "/health")
                        if c == 200:
                            ready = True
                            break
                    except OSError:
                        pass
                    await asyncio.sleep(0.1)
                self.assertTrue(ready, "Side-port fleetd.server did not become ready")

                local_hdrs = {
                    "Host": f"127.0.0.1:{side_port}",
                    "Origin": f"http://127.0.0.1:{side_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                c_pend, _, b_pend = await self._raw_http(
                    side_port, "POST", "/api/agent-browser/tap/pending", local_hdrs, b"{}"
                )
                self.assertEqual(c_pend, 200, b_pend.decode("utf-8", errors="replace"))
                j_pend = json.loads(b_pend.decode("utf-8"))
                self.assertTrue(j_pend["available"], f"Real fleetd.server listener must pass kernel PID check: {j_pend!r}")
                self.assertEqual(j_pend["count"], 1)
                self.assertEqual(j_pend["requests"][0]["id"], tap_id)

                # And without biometric proof, even this real local Deck rejects /open with 428!
                c_open_428, _, b_open_428 = await self._raw_http(
                    side_port,
                    "POST",
                    "/api/agent-browser/tap/open",
                    local_hdrs,
                    json.dumps({"id": tap_id}).encode("utf-8"),
                )
                self.assertEqual(c_open_428, 428, b_open_428.decode("utf-8", errors="replace"))
                self.assertNotIn(JPEG.encode(), b_open_428)
            finally:
                tests._bootstrap.stop_process_group(proc, timeout=4.0)
            tests._bootstrap.assert_no_state_worker_for_state_dir(self._state_dir)

    async def test_deck_state_and_sse_splice_one_tap_without_reparsing_full_state(self) -> None:
        """Point C: GET /api/state and SSE splice one_tap via cache with ZERO json.loads on the full Deck state."""
        tap_id = await self._create_tap_request("Perf splice check")
        # Build a live-sized payload (39 live sessions + 349 parked sessions)
        self._fake_state["sessions"] = [
            {
                "name": f"worker-{i:02d}",
                "cli": "claude",
                "state": "idle",
                "project_id": f"proj-{i % 8}",
                "project_label": f"Project {i % 8}",
                "activity_summary": "Ready for the next instruction.",
                "idle_seconds": 120 + i,
                "is_quiet": False,
                "updated_at": 1765700000.0,
            }
            for i in range(39)
        ]
        self._fake_state["parked"] = [
            {
                "name": f"parked-{i:03d}",
                "cli": "claude",
                "role": "worker",
                "project": f"proj-{i % 12}",
                "parked_at": "2026-12-10T12:00:00Z",
            }
            for i in range(349)
        ]
        # Bump _seq so any in-flight initial _state_refresher_loop tick started during asyncSetUp
        # discards its stale 0-session snapshot instead of overwriting the 39-session payload.
        self.fleet_srv._seq += 1
        await self.fleet_srv._get_state_bytes(force_refresh=True)

        real_loads = json.loads
        large_loads_count = 0

        def _counting_loads(s: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal large_loads_count
            if isinstance(s, (str, bytes, bytearray)) and len(s) > 4096:
                large_loads_count += 1
            return real_loads(s, *args, **kwargs)

        local_hdrs = {"Host": f"127.0.0.1:{self.fleet_port}"}
        with (
            patch.object(tap_http, "is_fleetd_server_process", return_value=(True, os.getpid(), "python3")),
            patch.object(server.json, "loads", side_effect=_counting_loads),
        ):
            # Warm + repeated GET /api/state calls must never re-parse the large Deck JSON
            for _ in range(5):
                code, _, raw = await self._raw_http(self.fleet_port, "GET", "/api/state", local_hdrs)
                self.assertEqual(code, 200)
                parsed = real_loads(raw.decode("utf-8"))
                self.assertEqual(len(parsed["sessions"]), 39)
                self.assertEqual(len(parsed["parked"]), 349)
                self.assertEqual(parsed["one_tap"]["count"], 1)
                self.assertEqual(parsed["one_tap"]["requests"][0]["id"], tap_id)
                self.assertFalse(parsed["one_tap"]["requests"][0]["unlocked"])

            # Open an SSE stream and receive initial data frame + let 2 loop ticks run
            reader, writer = await asyncio.open_connection("127.0.0.1", self.fleet_port, limit=4 * 1024 * 1024)
            try:
                req = (
                    f"GET /api/events HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.fleet_port}\r\n"
                    f"Connection: keep-alive\r\n\r\n"
                ).encode("latin-1")
                writer.write(req)
                await writer.drain()
                first_data: dict[str, Any] | None = None
                deadline = time.time() + 4.0
                while time.time() < deadline:
                    line = await asyncio.wait_for(reader.readline(), timeout=2.5)
                    if line.startswith(b"data: "):
                        first_data = real_loads(line[6:].decode("utf-8"))
                        break
                self.assertIsNotNone(first_data, "SSE did not emit initial data event")
                assert first_data is not None
                self.assertEqual(first_data["one_tap"]["count"], 1)
                self.assertEqual(first_data["one_tap"]["requests"][0]["id"], tap_id)
                # Hold open for >2s so at least 2 SSE loop ticks execute with unchanged state
                await asyncio.sleep(2.2)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        self.assertEqual(
            large_loads_count,
            0,
            f"Deck GET /api/state and SSE must not json.loads the full Deck payload (saw {large_loads_count} calls)",
        )


def _cbor_bstr(b: bytes) -> bytes:
    n = len(b)
    if n < 24:
        return bytes([0x40 | n]) + b
    if n < 256:
        return bytes([0x58, n]) + b
    return bytes([0x59]) + n.to_bytes(2, "big") + b


def _generate_p256_software_key(work_dir: Path, name: str) -> dict[str, Any]:
    """Generate a real ES256 (P-256) software keypair via /usr/bin/openssl (stdlib only)."""
    import hashlib
    import struct
    from fleetd import webauthn

    priv_p = work_dir / f"{name}.pem"
    pub_p = work_dir / f"{name}.pub.der"
    subprocess.run(
        ["/usr/bin/openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_p)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["/usr/bin/openssl", "ec", "-in", str(priv_p), "-pubout", "-outform", "DER", "-out", str(pub_p)],
        check=True,
        capture_output=True,
    )
    spki_der = pub_p.read_bytes()
    pt = spki_der[-65:]
    assert pt[0] == 0x04
    x_bytes, y_bytes = pt[1:33], pt[33:65]
    cred_id = hashlib.sha256(f"{name}-{time.time_ns()}".encode()).digest()[:16]
    # COSE_Key map {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
    cose_cbor = (
        b"\xa5"
        b"\x01\x02"
        b"\x03\x26"
        b"\x20\x01"
        b"\x21" + _cbor_bstr(x_bytes)
        + b"\x22" + _cbor_bstr(y_bytes)
    )

    def build_registration(rp_id: str, origin: str, challenge: str) -> dict[str, Any]:
        rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        auth_data = (
            rp_hash
            + bytes([0x45])  # UP | UV | AT
            + struct.pack("!I", 1)
            + (b"\x00" * 16)
            + struct.pack("!H", len(cred_id))
            + cred_id
            + cose_cbor
        )
        att_cbor = b"\xa1\x68authData" + _cbor_bstr(auth_data)
        cd = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": origin}).encode("utf-8")
        return {
            "id": webauthn.b64url_encode(cred_id),
            "response": {
                "clientDataJSON": webauthn.b64url_encode(cd),
                "attestationObject": webauthn.b64url_encode(att_cbor),
            },
        }

    counter = {"n": 2}

    def build_assertion(rp_id: str, origin: str, challenge: str) -> dict[str, Any]:
        rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        cnt = counter["n"]
        counter["n"] += 1
        cd = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}).encode("utf-8")
        auth_data = rp_hash + bytes([0x05]) + struct.pack("!I", cnt)  # UP | UV
        to_sign = auth_data + hashlib.sha256(cd).digest()
        msg_p = work_dir / f"{name}-{cnt}.msg"
        sig_p = work_dir / f"{name}-{cnt}.sig"
        msg_p.write_bytes(to_sign)
        subprocess.run(
            ["/usr/bin/openssl", "dgst", "-sha256", "-sign", str(priv_p), "-out", str(sig_p), str(msg_p)],
            check=True,
            capture_output=True,
        )
        return {
            "id": webauthn.b64url_encode(cred_id),
            "response": {
                "clientDataJSON": webauthn.b64url_encode(cd),
                "authenticatorData": webauthn.b64url_encode(auth_data),
                "signature": webauthn.b64url_encode(sig_p.read_bytes()),
            },
        }

    return {
        "cred_id": webauthn.b64url_encode(cred_id),
        "build_registration": build_registration,
        "build_assertion": build_assertion,
    }


class TestOneTapPasskeyBypassGuard(unittest.IsolatedAsyncioTestCase):
    """Blocker E: unmocked real ES256 WebAuthn tests proving loopback cannot register/revoke/enroll around One Tap."""

    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-blocker-e-")
        self._state_dir = Path(self._tmp.name)
        os.chmod(self._state_dir, 0o700)
        self._prev_env = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_ISOLATED",
                "FLEET_INPROCESS_STATE_REFRESH",
                "FLEET_TAP_PORT",
                "FLEET_VAULT_NO_NOTIFY",
            )
        }
        os.environ["FLEET_STATE_DIR"] = str(self._state_dir)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
        os.environ["FLEET_VAULT_NO_NOTIFY"] = "1"

        self.cdp_inputs: list[dict[str, Any]] = []

        def _fake_cdp(ws: str, commands: list[dict[str, Any]], *, timeout: float, batch: bool) -> list[dict[str, Any]]:
            out = []
            for c in commands:
                m = c["method"]
                if m == "Page.captureScreenshot":
                    out.append({"result": {"data": JPEG}})
                elif m == "Page.getFrameTree":
                    out.append({"result": TREE})
                elif m == "Page.getLayoutMetrics":
                    out.append({"result": LAYOUT})
                elif m == "Input.dispatchMouseEvent":
                    self.cdp_inputs.append(c["params"])
                    out.append({"result": {}})
                else:
                    raise AssertionError(f"Unexpected CDP method: {m}")
            return out

        self._patches = [
            patch.object(tap, "get_active_cdp_tabs", return_value=TABS),
            patch.object(tap, "_cdp_send_commands", side_effect=_fake_cdp),
            patch.object(tap, "send_message", return_value={"ok": True}),
            patch.object(tap.tempfile, "gettempdir", return_value=str(self._state_dir)),
            patch.object(
                server,
                "build_state_payload",
                return_value={"sessions": [], "parked": [], "briefs": [], "accounts": [], "proposals": [], "nodes": [], "system": {}, "updated_at": 1.0},
            ),
            patch.object(server, "_active_https_dns", return_value=DNS),
            patch.object(server, "_owner_tailscale_login", return_value="owner@example.test"),
            patch.object(tap_http, "_active_https_dns", return_value=DNS),
            patch.object(tap_http, "_owner_tailscale_login", return_value="owner@example.test"),
            patch.object(tap_http, "is_fleetd_server_process", return_value=(True, os.getpid(), "python3")),
        ]
        for p in self._patches:
            p.start()

        self.tap_srv = tap_http.TapServer()
        self.tap_tcp = await asyncio.start_server(self.tap_srv.handle_client, "127.0.0.1", 0)
        self.tap_port = int(self.tap_tcp.sockets[0].getsockname()[1])
        os.environ["FLEET_TAP_PORT"] = str(self.tap_port)

        self.fleet_srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.fleet_srv.start()
        assert self.fleet_srv.server is not None and self.fleet_srv.server.sockets
        self.fleet_port = int(self.fleet_srv.server.sockets[0].getsockname()[1])

        # Register ONE real owner passkey via trust-on-first-use on http://localhost:<port> (unmocked webauthn!)
        self.owner_key = _generate_p256_software_key(self._state_dir, "owner-real-key")
        self.rp_id = "localhost"
        self.origin = f"http://localhost:{self.fleet_port}"
        self.browser_hdrs = {
            "Host": f"localhost:{self.fleet_port}",
            "Origin": self.origin,
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        }
        c_opt, _, b_opt = await self._http("POST", "/api/webauthn/register/options", self.browser_hdrs, b"{}")
        self.assertEqual(c_opt, 200, b_opt.decode())
        chal = json.loads(b_opt.decode())["options"]["challenge"]
        cred = self.owner_key["build_registration"](self.rp_id, self.origin, chal)
        c_ver, _, b_ver = await self._http(
            "POST",
            "/api/webauthn/register/verify",
            self.browser_hdrs,
            json.dumps({"credential": cred, "label": "Owner Mac Touch ID"}).encode(),
        )
        self.assertEqual(c_ver, 200, b_ver.decode())

    async def asyncTearDown(self) -> None:
        await self.fleet_srv.close()
        self.tap_srv.taps.close()
        self.tap_tcp.close()
        await self.tap_tcp.wait_closed()
        for p in reversed(self._patches):
            p.stop()
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    async def _http(
        self, method: str, path: str, headers: dict[str, str] | None = None, body: bytes = b""
    ) -> tuple[int, dict[str, str], bytes]:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.fleet_port)
        try:
            hdrs = dict(headers or {})
            if not any(k.lower() == "host" for k in hdrs):
                hdrs["Host"] = f"localhost:{self.fleet_port}"
            if body and not any(k.lower() == "content-length" for k in hdrs):
                hdrs["Content-Length"] = str(len(body))
            hdrs.setdefault("Connection", "close")
            lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
            await writer.drain()
            status_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            code = int(status_line.decode("latin-1").split(" ", 2)[1])
            resp_hdrs: dict[str, str] = {}
            while True:
                ln = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not ln or ln in (b"\r\n", b"\n"):
                    break
                if b":" in ln:
                    k, v = ln.decode("latin-1").split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            resp_body = await asyncio.wait_for(reader.read(), timeout=5.0)
            return code, resp_hdrs, resp_body
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def test_blocker_e_loopback_software_p256_cannot_register_revoke_enroll_or_click_one_tap(self) -> None:
        """Unmocked loopback bypass chain (register -> assert -> tap/open -> tap/input) MUST stop at step 1 with 403/428 and 0 taps."""
        from fleetd import webauthn

        res = await self.tap_srv.taps.create({"who": "demo-worker", "why": "Blocker E check", "selector": "/captcha/"}, DNS)
        tap_id = str(res["id"])
        evil_key = _generate_p256_software_key(self._state_dir, "attacker-software-p256")

        # 1a. Loopback non-browser POST (no Origin, no token) to register/options -> 403!
        c_no_orig, _, b_no_orig = await self._http(
            "POST", "/api/webauthn/register/options", {"Content-Type": "application/json"}, b"{}"
        )
        self.assertEqual(c_no_orig, 403, f"Expected 403 without Origin on register/options, got {c_no_orig}: {b_no_orig!r}")

        # 1b. Loopback POST WITH forged Origin: http://localhost:<port> and NO passkey step-up -> MUST STOP WITH 428!
        c_428, _, b_428 = await self._http("POST", "/api/webauthn/register/options", self.browser_hdrs, b"{}")
        self.assertEqual(c_428, 428, f"Loopback register/options with >=1 passkey MUST return 428, got {c_428}: {b_428!r}")
        self.assertTrue(json.loads(b_428.decode()).get("passkey_required"))

        # 2. Skipping /options with a self-made challenge on /register/verify -> 400!
        self_made_cred = evil_key["build_registration"](self.rp_id, self.origin, "attacker-self-made-challenge-123456")
        c_self, _, b_self = await self._http(
            "POST",
            "/api/webauthn/register/verify",
            self.browser_hdrs,
            json.dumps({"credential": self_made_cred, "label": "Rogue Key"}).encode(),
        )
        self.assertEqual(c_self, 400, f"Self-made challenge on register/verify must get 400, got {c_self}: {b_self!r}")

        # 3. Trying to downgrade to 0 passkeys via /api/webauthn/revoke on loopback -> 403 (no Origin) / 428 (no proof)!
        c_rev_no, _, _ = await self._http(
            "POST", "/api/webauthn/revoke", {"Content-Type": "application/json"}, json.dumps({"id": self.owner_key["cred_id"]}).encode()
        )
        self.assertEqual(c_rev_no, 403)
        c_rev_428, _, _ = await self._http(
            "POST", "/api/webauthn/revoke", self.browser_hdrs, json.dumps({"id": self.owner_key["cred_id"]}).encode()
        )
        self.assertEqual(c_rev_428, 428)

        # 4. Loopback /api/devices/enroll and /api/devices/revoke ALSO require Origin + passkey step-up (403 / 428)!
        for dev_ep, dev_body in (
            ("/api/devices/enroll", {"stable_id": "rogue-dev-1", "label": "Rogue"}),
            ("/api/devices/revoke", {"stable_id": "legit-dev-1"}),
        ):
            c_dn, _, _ = await self._http(
                "POST", dev_ep, {"Content-Type": "application/json"}, json.dumps(dev_body).encode()
            )
            self.assertEqual(c_dn, 403, f"{dev_ep} without Origin must return 403, got {c_dn}")
            c_d428, _, _ = await self._http("POST", dev_ep, self.browser_hdrs, json.dumps(dev_body).encode())
            self.assertEqual(c_d428, 428, f"{dev_ep} on loopback without proof must return 428, got {c_d428}")

        # 5. Attacker's software P-256 key was NEVER registered, cannot assert a proof, and delivers 0 taps!
        self.assertEqual(len(webauthn.load_passkeys()), 1)
        c_ao, _, b_ao = await self._http(
            "POST", "/api/webauthn/assert/options", self.browser_hdrs, json.dumps({"action": f"tap-open:{tap_id}"}).encode()
        )
        self.assertEqual(c_ao, 200)
        ass_chal = json.loads(b_ao.decode())["options"]["challenge"]
        evil_ass = evil_key["build_assertion"](self.rp_id, self.origin, ass_chal)
        c_av, _, _ = await self._http(
            "POST", "/api/webauthn/assert/verify", self.browser_hdrs, json.dumps({"credential": evil_ass}).encode()
        )
        self.assertEqual(c_av, 400)
        c_tap, _, _ = await self._http(
            "POST", "/api/agent-browser/tap/input", self.browser_hdrs, json.dumps({"id": tap_id, "frame": "x", "x": 0.5, "y": 0.5}).encode()
        )
        self.assertEqual(c_tap, 428)
        self.assertEqual(self.cdp_inputs, [])

    async def test_blocker_e_real_owner_step_up_registers_second_key_rejects_replay_and_enrolls_device(self) -> None:
        """Real owner flow works: step-up with registered key -> register 2nd key (replay -> 400) -> enroll device."""
        from fleetd import webauthn

        async def _get_owner_proof(action: str) -> str:
            c_ao, _, b_ao = await self._http(
                "POST", "/api/webauthn/assert/options", self.browser_hdrs, json.dumps({"action": action}).encode()
            )
            self.assertEqual(c_ao, 200, b_ao.decode())
            chal = json.loads(b_ao.decode())["options"]["challenge"]
            ass = self.owner_key["build_assertion"](self.rp_id, self.origin, chal)
            c_av, _, b_av = await self._http(
                "POST", "/api/webauthn/assert/verify", self.browser_hdrs, json.dumps({"credential": ass}).encode()
            )
            self.assertEqual(c_av, 200, b_av.decode())
            return str(json.loads(b_av.decode())["proof"])

        # 1. Step-up with real owner key -> register second passkey succeeds!
        proof1 = await _get_owner_proof("register-passkey")
        c_ro, _, b_ro = await self._http(
            "POST",
            "/api/webauthn/register/options",
            {**self.browser_hdrs, "X-Fleet-Passkey-Proof": proof1},
            b"{}",
        )
        self.assertEqual(c_ro, 200, b_ro.decode())
        reg_chal = json.loads(b_ro.decode())["options"]["challenge"]

        second_key = _generate_p256_software_key(self._state_dir, "owner-second-key")
        reg_cred = second_key["build_registration"](self.rp_id, self.origin, reg_chal)
        reg_body = json.dumps({"credential": reg_cred, "label": "Owner iPhone Face ID"}).encode()
        c_rv, _, b_rv = await self._http("POST", "/api/webauthn/register/verify", self.browser_hdrs, reg_body)
        self.assertEqual(c_rv, 200, b_rv.decode())
        self.assertEqual(len(webauthn.load_passkeys()), 2)

        # 2. Replaying that exact same /register/verify challenge gets 400!
        c_replay, _, b_replay = await self._http("POST", "/api/webauthn/register/verify", self.browser_hdrs, reg_body)
        self.assertEqual(c_replay, 400, f"Replayed registration challenge must get 400, got {c_replay}: {b_replay!r}")

        # 3. Step-up with real owner key -> enroll device succeeds!
        proof2 = await _get_owner_proof("enroll-device")
        c_en, _, b_en = await self._http(
            "POST",
            "/api/devices/enroll",
            {**self.browser_hdrs, "X-Fleet-Passkey-Proof": proof2},
            json.dumps({"stable_id": "owner-iphone-2", "label": "Owner iPhone"}).encode(),
        )
        self.assertEqual(c_en, 200, b_en.decode())
        self.assertTrue(json.loads(b_en.decode())["ok"])

    async def test_wildcard_fleet_host_startup_logs_plain_guidance_without_traceback(self) -> None:
        """Starting fleetd.server with FLEET_HOST=0.0.0.0 exits non-zero with a plain config line (no traceback)."""
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        env["FLEET_STATE_DIR"] = str(self._state_dir)
        env["FLEET_HOST"] = "0.0.0.0"
        env["FLEET_ISOLATED"] = "1"
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "fleetd.server",
            "0",
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, err_b = await asyncio.wait_for(proc.communicate(), timeout=10.0)
        err_txt = err_b.decode("utf-8", errors="replace")
        self.assertEqual(proc.returncode, 2, f"Expected exit 2 on FLEET_HOST=0.0.0.0, got {proc.returncode}: {err_txt!r}")
        self.assertNotIn("Traceback", err_txt, f"Expected plain stderr line, not traceback:\n{err_txt}")
        self.assertIn("FLEET_HOST", err_txt)
        self.assertIn("bind_tailscale_peers", err_txt)

    async def test_passkey_rp_id_recorded_and_localhost_rp_mismatch_returns_428_with_use_url(self) -> None:
        """Follow-up 1: passkeys record rp_id; localhost step-up with only tailnet/legacy key returns 428 + passkey_rp_mismatch + use_url."""
        from fleetd import webauthn

        # 1. Existing owner key registered on http://localhost:<port> must have persisted rp_id == "localhost"
        pks_local = webauthn.load_passkeys()
        self.assertEqual(len(pks_local), 1)
        self.assertEqual(
            pks_local[0].get("rp_id"),
            "localhost",
            f"Newly registered passkey must persist rp_id='localhost', got {pks_local[0]!r}",
        )

        # 2. Replace store with ONLY a tailnet-RP key (registered on https://<DNS>)
        tailnet_key = _generate_p256_software_key(self._state_dir, "tailnet-iphone-key")
        webauthn.save_passkeys([])
        ts_origin = f"https://{DNS}"
        ts_hdrs = {
            "Host": DNS,
            "Tailscale-User-Login": "owner@example.test",
            "X-Forwarded-For": "100.77.88.99",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": DNS,
            "Origin": ts_origin,
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        }
        with patch.object(
            server, "verify_tailscale_serve_request", return_value={"ok": True, "device": {"stable_id": "iphone-1"}}
        ):
            c_ro, _, b_ro = await self._http("POST", "/api/webauthn/register/options", ts_hdrs, b"{}")
            self.assertEqual(c_ro, 200, b_ro.decode())
            chal_ts = json.loads(b_ro.decode())["options"]["challenge"]
            reg_ts = tailnet_key["build_registration"](DNS, ts_origin, chal_ts)
            c_rv, _, b_rv = await self._http(
                "POST",
                "/api/webauthn/register/verify",
                ts_hdrs,
                json.dumps({"credential": reg_ts, "label": "iPhone Face ID"}).encode(),
            )
            self.assertEqual(c_rv, 200, b_rv.decode())
            saved_ts = webauthn.load_passkeys()
            self.assertEqual(len(saved_ts), 1)
            self.assertEqual(saved_ts[0].get("rp_id"), DNS)

        tap_res = await self.tap_srv.taps.create({"who": "demo-worker", "why": "RP mismatch test", "selector": "/captcha/"}, DNS)
        tap_id = str(tap_res.get("id") or tap_res["url"].split("#")[-1])
        # 3. On http://localhost:<port>, step-up routes AND assert/options MUST answer 428 + passkey_rp_mismatch + use_url (never a dead end!)
        for label_case, strip_rp_id in (("explicit_tailnet_rp_id", False), ("legacy_unknown_rp_id", True)):
            if strip_rp_id:
                legacy = [dict(p) for p in webauthn.load_passkeys()]
                for p in legacy:
                    p.pop("rp_id", None)
                webauthn.save_passkeys(legacy)

            for ep, payload in (
                ("/api/agent-browser/tap/open", {"id": tap_id, "queue": True}),
                ("/api/agent-browser/tap/input", {"id": tap_id, "frame": "f1", "x": 0.5, "y": 0.5}),
                ("/api/webauthn/register/options", {}),
                ("/api/webauthn/assert/options", {"action": f"tap-open:{tap_id}"}),
                ("/api/webauthn/revoke", {"id": tailnet_key["cred_id"]}),
                ("/api/devices/enroll", {"stable_id": "new-dev", "label": "New Dev"}),
            ):
                c_mm, _, b_mm = await self._http(
                    "POST", ep, self.browser_hdrs, json.dumps(payload).encode("utf-8")
                )
                self.assertEqual(c_mm, 428, f"[{label_case}] {ep} expected 428, got {c_mm}: {b_mm!r}")
                j_mm = json.loads(b_mm.decode("utf-8"))
                self.assertTrue(j_mm.get("passkey_required"), f"[{label_case}] {ep} missing passkey_required: {j_mm}")
                self.assertTrue(
                    j_mm.get("passkey_rp_mismatch"),
                    f"[{label_case}] {ep} missing passkey_rp_mismatch: {j_mm}",
                )
                self.assertEqual(
                    j_mm.get("use_url"),
                    f"https://{DNS}",
                    f"[{label_case}] {ep} expected use_url=https://{DNS}, got {j_mm}",
                )

        # 4. Opening the HTTPS tailnet URL with that legacy (no rp_id) key works AND backfills rp_id on verified assertion!
        with patch.object(
            server, "verify_tailscale_serve_request", return_value={"ok": True, "device": {"stable_id": "iphone-1"}}
        ):
            c_ao, _, b_ao = await self._http(
                "POST", "/api/webauthn/assert/options", ts_hdrs, json.dumps({"action": f"tap-open:{tap_id}"}).encode()
            )
            self.assertEqual(c_ao, 200, b_ao.decode())
            opts = json.loads(b_ao.decode())["options"]
            self.assertEqual(opts["rpId"], DNS)
            ass_ts = tailnet_key["build_assertion"](DNS, ts_origin, opts["challenge"])
            c_av, _, b_av = await self._http(
                "POST", "/api/webauthn/assert/verify", ts_hdrs, json.dumps({"credential": ass_ts}).encode()
            )
            self.assertEqual(c_av, 200, b_av.decode())
            # Cryptographically proven during assertion -> rp_id is now backfilled!
            backfilled = webauthn.load_passkeys()
            self.assertEqual(backfilled[0].get("rp_id"), DNS)

        # 5. If a localhost key ALSO exists alongside the tailnet key, localhost assert/options succeeds (200) and offers ONLY the localhost key!
        local_only_key = _generate_p256_software_key(self._state_dir, "local-touch-id")
        # Add local key with explicit rp_id='localhost' alongside tailnet key
        items = webauthn.load_passkeys()
        items.append(
            {
                "id": local_only_key["cred_id"],
                "label": "Mac Touch ID",
                "rp_id": "localhost",
                "public_key_pem": "DUMMY",
                "sign_count": 0,
                "created_at": time.time(),
                "last_used_at": time.time(),
            }
        )
        webauthn.save_passkeys(items)
        c_loc, _, b_loc = await self._http(
            "POST", "/api/webauthn/assert/options", self.browser_hdrs, json.dumps({"action": "register-passkey"}).encode()
        )
        self.assertEqual(c_loc, 200, b_loc.decode())
        loc_creds = [c["id"] for c in json.loads(b_loc.decode())["options"]["allowCredentials"]]
        self.assertEqual(loc_creds, [local_only_key["cred_id"]])


if __name__ == "__main__":
    unittest.main()
