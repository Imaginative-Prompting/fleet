"""Failing-first tests for server-side recording of verified owner sends returned on /api/sessions/{name}/detail.

Verifies:
1. Owner sends from remote phone (Tailscale HTTPS), local Mac Deck, local human CLI, queued PTY sends,
   and owner brief resolves (including `source: "fleet-deck"`) are persisted (`owner_sends.json`, mode 0600)
   with `(session, text, at, sent_at, source, brief)` (and NO `ts` claim-latch key) and returned on
   `GET /api/sessions/{name}/detail`, surviving server restarts.
2. `?chat_only=1` keeps its minimal `{"session", "chat"}` contract for PO Inbox.
3. Agent sends (peer-to-peer, 403 header spoof, 403 loopback-peer agent spoof), failed sends, and
   non-delivered/non-queued sends are NEVER recorded. Non-peer callers cannot spoof `owner_send_*` overrides.
4. Peer-hosted sessions record ONLY on the Mac where the session lives (both direct sends and brief answers
   forwarded by a hub keep clean answer text + brief id + real source on the peer, zero writes on the hub,
   and return on hub `/detail`).
5. Per-session history is bounded to 50 entries; demo mode keeps owner sends strictly in memory using
   the scripted clock (zero disk writes).
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import json
import os
import stat
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from fleetd import briefs, config, demo_backend, demo_store, owner, server


def _http_req(
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if raw is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=raw, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, {"raw": text}


class TestOwnerSendRecord(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="owner-sends-")
        self.state_dir = Path(self._td.name) / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = str(self.state_dir)

    def tearDown(self) -> None:
        if self._prev_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_state
        self._td.cleanup()

    def test_01_owner_sends_recorded_after_agent_check_and_returned_on_detail(self) -> None:
        self.assertTrue(server.FLEET_FEATURE_CAPABILITIES.get("owner_sends"))
        tok = config.get_or_create_auth_token()
        b = briefs.post_brief(
            session="lead-a",
            title="Cut reload 5?",
            summary="All checks green.",
            options=["Ship it", "Hold"],
        )
        fake_sessions = {
            "lead-a": {"name": "lead-a", "cli": "claude", "state": "idle", "role": "director", "project": "fleet"},
            "other-seat": {"name": "other-seat", "cli": "claude", "state": "idle", "role": "worker", "project": "fleet"},
        }
        fake_chat = [
            {"role": "user", "text": "Another Claude session sent a message:\n\nShip from phone", "ts": "2026-12-18T21:20:00Z"},
            {"role": "assistant", "text": "On it.", "ts": "2026-12-18T21:20:05Z"},
        ]
        send_mode = {"mode": "ok"}

        def _fake_send(target: str, message: str, sender: str = "owner", interrupt: bool = False, **_kw: Any) -> dict[str, Any]:
            if send_mode["mode"] == "raise":
                raise RuntimeError("socket closed")
            if send_mode["mode"] == "queued":
                return {"ok": True, "delivered": False, "queued": True, "delivered_via": "pty-queue", "delivered_at": None}
            if send_mode["mode"] == "dropped":
                return {"ok": False, "delivered": False, "queued": False, "delivered_via": None, "delivered_at": None}
            return {"ok": True, "delivered": True, "queued": False, "delivered_via": "claude-uds", "delivered_at": "2026-12-18T21:20:00Z"}

        async def _run() -> None:
            with (
                mock.patch.object(server, "build_state_payload", return_value={"sessions": [], "briefs": [], "system": {}, "accounts": []}),
                mock.patch.object(server, "find_session", side_effect=lambda n: fake_sessions.get(n)),
                mock.patch.object(server, "send_message", side_effect=_fake_send),
                mock.patch.object(server, "read_chat_messages", return_value=fake_chat),
                mock.patch.object(server, "peek_session", return_value={"ok": True, "lines": []}),
                mock.patch.object(server, "_active_https_dns", return_value="hub.tail99999.ts.net"),
                mock.patch.object(
                    server,
                    "verify_tailscale_serve_request",
                    return_value={"ok": True, "device": {"stable_id": "phone-1", "label": "Phone"}},
                ),
                mock.patch.object(server, "_owner_tailscale_login", return_value="owner@example.com"),
                mock.patch.object(
                    server,
                    "classify_loopback_peer",
                    return_value={"outcome": "owner", "pid": 51001, "reason": "verified non-agent loopback peer"},
                ),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                base = f"http://127.0.0.1:{port}"
                phone_hdrs = {
                    "Host": "hub.tail99999.ts.net",
                    "Origin": "https://hub.tail99999.ts.net",
                    "Sec-Fetch-Site": "same-origin",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-For": "100.64.0.9",
                    "Tailscale-User-Login": "owner@example.com",
                }
                mac_hdrs = {"Origin": base, "Sec-Fetch-Site": "same-origin"}
                cli_hdrs = {"Authorization": f"Bearer {tok}"}

                try:
                    # 1. Owner send from phone (Tailscale HTTPS)
                    st1, _ = await asyncio.to_thread(_http_req, f"{base}/api/sessions/lead-a/send", "POST", {"message": "Ship from phone"}, phone_hdrs)
                    self.assertEqual(st1, 200)

                    # 2. Owner send from Mac local Deck (attempting to spoof owner_send_* fields must be ignored!)
                    st2, _ = await asyncio.to_thread(
                        _http_req,
                        f"{base}/api/sessions/lead-a/send",
                        "POST",
                        {
                            "message": "Check logs on Mac",
                            "owner_send_source": "remote-deck",
                            "owner_send_text": "SPOOFED",
                            "owner_send_brief": "br-fake",
                        },
                        mac_hdrs,
                    )
                    self.assertEqual(st2, 200)

                    # 3. Owner send from local human CLI
                    st3, _ = await asyncio.to_thread(_http_req, f"{base}/api/sessions/lead-a/send", "POST", {"message": "Status from CLI"}, cli_hdrs)
                    self.assertEqual(st3, 200)

                    # 4. Owner brief resolve from phone WITH source: "fleet-deck" (real Deck shape)
                    st4, _ = await asyncio.to_thread(
                        _http_req,
                        f"{base}/api/briefs/{b['id']}/resolve",
                        "POST",
                        {"chosen_option": "Ship it", "answer": "Go now", "source": "fleet-deck"},
                        phone_hdrs,
                    )
                    self.assertEqual(st4, 200)

                    # 5. Queued PTY owner send (delivered=False, queued=True) -> MUST be recorded
                    send_mode["mode"] = "queued"
                    st5q, _ = await asyncio.to_thread(_http_req, f"{base}/api/sessions/lead-a/send", "POST", {"message": "Queued from phone"}, phone_hdrs)
                    send_mode["mode"] = "ok"
                    self.assertEqual(st5q, 200)

                    # 6. Non-owner agent send -> MUST NOT be recorded
                    st6, _ = await asyncio.to_thread(
                        _http_req,
                        f"{base}/api/sessions/lead-a/send",
                        "POST",
                        {"message": "Peer update", "sender": "worker-a"},
                        {**cli_hdrs, "X-Fleet-Caller-Kind": "agent"},
                    )
                    self.assertEqual(st6, 200)

                    # 7. Refused agent owner-spoof via header -> 403, MUST NOT be recorded
                    st7, _ = await asyncio.to_thread(
                        _http_req,
                        f"{base}/api/sessions/lead-a/send",
                        "POST",
                        {"message": "Fake owner msg", "sender": "owner"},
                        {**cli_hdrs, "X-Fleet-Caller-Kind": "agent"},
                    )
                    self.assertEqual(st7, 403)

                    # 8. Refused loopback-peer agent spoof (no headers) -> 403, MUST NOT be recorded
                    with mock.patch.object(
                        server,
                        "classify_loopback_peer",
                        return_value={"outcome": "agent", "kind": "unmanaged_cli", "label": "unmanaged claude session, project x, pid 8800", "reason": "agent-proc"},
                    ):
                        st8, _ = await asyncio.to_thread(
                            _http_req,
                            f"{base}/api/sessions/lead-a/send",
                            "POST",
                            {"message": "Loopback agent spoof"},
                            cli_hdrs,
                        )
                    self.assertEqual(st8, 403)

                    # 9. Failed owner send -> 400, MUST NOT be recorded
                    send_mode["mode"] = "raise"
                    st9, _ = await asyncio.to_thread(_http_req, f"{base}/api/sessions/lead-a/send", "POST", {"message": "Never delivered"}, phone_hdrs)
                    send_mode["mode"] = "ok"
                    self.assertEqual(st9, 400)

                    # 10. Dropped non-delivered non-queued return -> MUST NOT be recorded
                    send_mode["mode"] = "dropped"
                    st10, _ = await asyncio.to_thread(_http_req, f"{base}/api/sessions/lead-a/send", "POST", {"message": "Dropped msg"}, phone_hdrs)
                    send_mode["mode"] = "ok"
                    self.assertEqual(st10, 200)

                    # 11. Mac Deck opens /api/sessions/lead-a/detail and gets all 5 verified sends
                    st_d, det = await asyncio.to_thread(_http_req, f"{base}/api/sessions/lead-a/detail", "GET", None, mac_hdrs)
                    self.assertEqual(st_d, 200)
                    osends = det.get("owner_sends")
                    self.assertIsInstance(osends, list, f"Missing owner_sends on /detail: {det.keys()}")
                    self.assertEqual(
                        [e["text"] for e in osends],
                        ["Ship from phone", "Check logs on Mac", "Status from CLI", "Ship it — Go now", "Queued from phone"],
                    )
                    self.assertEqual(
                        [e["source"] for e in osends],
                        ["remote-deck", "local-deck", "local-cli", "remote-deck", "remote-deck"],
                    )
                    self.assertEqual([e["brief"] for e in osends], ["", "", "", b["id"], ""])
                    for e in osends:
                        self.assertEqual(e["session"], "lead-a")
                        self.assertIsInstance(e["at"], int)
                        self.assertGreater(e["at"], 1_000_000_000_000)
                        self.assertTrue(str(e["sent_at"]).endswith("Z"))
                        # Must NOT set `ts`, which web/lib/transcript.js uses as its per-turn claim latch
                        self.assertNotIn("ts", e)
                    expected_ms = int(datetime(2026, 12, 18, 21, 20, 0, tzinfo=timezone.utc).timestamp() * 1000)
                    self.assertEqual(osends[0]["at"], expected_ms)

                    # 12. ?chat_only=1 stays minimal {"session", "chat"} (PO Inbox contract)
                    st_co, det_co = await asyncio.to_thread(_http_req, f"{base}/api/sessions/lead-a/detail?chat_only=1", "GET", None, mac_hdrs)
                    self.assertEqual(st_co, 200)
                    self.assertEqual(set(det_co.keys()), {"session", "chat"})

                    # 13. Unrelated session gets empty owner_sends
                    st_o, det_o = await asyncio.to_thread(_http_req, f"{base}/api/sessions/other-seat/detail", "GET", None, mac_hdrs)
                    self.assertEqual(st_o, 200)
                    self.assertEqual(det_o.get("owner_sends"), [])
                finally:
                    await srv.close()

                # 14. File permissions 0600 and survives fresh FleetHTTPServer restart
                store_file = self.state_dir / "owner_sends.json"
                self.assertTrue(store_file.is_file())
                self.assertEqual(stat.S_IMODE(store_file.stat().st_mode), 0o600)

                srv2 = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv2.start()
                port2 = srv2.server.sockets[0].getsockname()[1]
                try:
                    st_r, det_r = await asyncio.to_thread(_http_req, f"http://127.0.0.1:{port2}/api/sessions/lead-a/detail", "GET")
                    self.assertEqual(st_r, 200)
                    self.assertEqual(len(det_r.get("owner_sends") or []), 5)
                finally:
                    await srv2.close()

        asyncio.run(_run())

    def test_02_peer_forwarded_owner_sends_recorded_only_on_peer_host(self) -> None:
        """Sends and brief resolves forwarded to a peer are recorded on the peer's own disk, never on the hub."""
        peer_state = Path(self._td.name) / "peer-state"
        peer_state.mkdir(parents=True, exist_ok=True)
        os.chmod(peer_state, 0o700)
        hub_state = self.state_dir

        b_peer = briefs.post_brief(
            session="remote-seat",
            title="Pick render profile?",
            summary="Two profiles ready.",
            options=["Option A", "Option B"],
        )
        peer_sess = {"name": "remote-seat", "cli": "claude", "state": "idle", "role": "worker", "project": "render"}
        peer_token = "peer-secret-token-123"
        peer_sends_received: list[dict[str, Any]] = []

        class _StateDirBackend(server.LiveBackend):
            def __init__(self, sdir: Path, sessions_map: dict[str, dict[str, Any]]) -> None:
                super().__init__()
                self._sdir = sdir
                self._smap = sessions_map

            def find_session(self, name: str) -> dict[str, Any] | None:
                return self._smap.get(name)

            def read_chat_messages(self, sess: dict[str, Any], limit: int = 45) -> list[dict[str, Any]]:
                return []

            def peek_session(self, name: str, lines: int = 120) -> dict[str, Any]:
                return {"ok": True, "lines": []}

            def send_message(self, name: str, message: str, sender: str = "owner", interrupt: bool = False, **_kw: Any) -> dict[str, Any]:
                peer_sends_received.append({"name": name, "message": message, "sender": sender})
                return {"ok": True, "delivered": True, "queued": False, "to": name, "delivered_via": "claude-uds", "delivered_at": "2026-12-18T21:25:00Z"}

            def record_owner_send(self, session: str, text: str, *, source: str = "local-deck", brief: str = "", at_ms: int | None = None, sent_at: str | None = None) -> dict[str, Any]:
                with mock.patch.dict(os.environ, {"FLEET_STATE_DIR": str(self._sdir)}):
                    return owner.record_owner_send(session, text, source=source, brief=brief, at_ms=at_ms, sent_at=sent_at)

            def list_owner_sends(self, session: str, *, limit: int = 50) -> list[dict[str, Any]]:
                with mock.patch.dict(os.environ, {"FLEET_STATE_DIR": str(self._sdir)}):
                    return owner.list_owner_sends(session, limit=limit)

        async def _run() -> None:
            with (
                mock.patch.object(server, "build_state_payload", return_value={"sessions": [], "briefs": [], "system": {}, "accounts": []}),
                mock.patch.object(server, "_active_https_dns", return_value="hub.tail99999.ts.net"),
                mock.patch.object(
                    server,
                    "verify_tailscale_serve_request",
                    return_value={"ok": True, "device": {"stable_id": "phone-1", "label": "Phone"}},
                ),
                mock.patch.object(server, "_owner_tailscale_login", return_value="owner@example.com"),
                mock.patch.object(
                    server,
                    "verify_peer_request",
                    side_effect=lambda **kw: (
                        {"ok": True, "device": {"stable_id": "hub-1"}}
                        if kw.get("headers", {}).get("x-fleet-peer-token") == peer_token
                        else {"ok": False, "status": 401, "reason": "bad_token"}
                    ),
                ),
            ):
                peer_srv = server.FleetHTTPServer(
                    host="127.0.0.1",
                    port=0,
                    backend=_StateDirBackend(peer_state, {"remote-seat": peer_sess}),
                )
                peer_srv.peer_token = peer_token
                peer_srv._allow_loopback_peer_auth = True
                await peer_srv.start()
                peer_port = peer_srv.server.sockets[0].getsockname()[1]

                hub_srv = server.FleetHTTPServer(
                    host="127.0.0.1",
                    port=0,
                    backend=_StateDirBackend(hub_state, {}),
                )
                await hub_srv.start()
                hub_port = hub_srv.server.sockets[0].getsockname()[1]
                hub_base = f"http://127.0.0.1:{hub_port}"

                pcfg = {"id": "mac-mini", "label": "Mac Mini", "base_url": f"http://127.0.0.1:{peer_port}", "peer_token": peer_token}
                hub_srv._peer_snapshots = {"mac-mini": {"online": True, "sessions": [peer_sess]}}

                def _real_peer_http(cfg: dict[str, Any], method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 10.0) -> tuple[int, dict[str, Any]]:
                    return _http_req(
                        f"{cfg['base_url']}{path}",
                        method,
                        body,
                        {"X-Fleet-Peer-Token": cfg["peer_token"], "X-Fleet-From-Node": "studio"},
                    )

                phone_hdrs = {
                    "Host": "hub.tail99999.ts.net",
                    "Origin": "https://hub.tail99999.ts.net",
                    "Sec-Fetch-Site": "same-origin",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-For": "100.64.0.9",
                    "Tailscale-User-Login": "owner@example.com",
                }
                mac_hdrs = {"Origin": hub_base, "Sec-Fetch-Site": "same-origin"}

                try:
                    with (
                        mock.patch.object(server, "peer_http_json", side_effect=_real_peer_http),
                        mock.patch.object(
                            server,
                            "find_peer_for_session",
                            side_effect=lambda n, _snaps=None: (pcfg, peer_sess) if n == "remote-seat" else None,
                        ),
                    ):
                        # 1. Phone sends to peer-hosted session via hub
                        st1, _ = await asyncio.to_thread(_http_req, f"{hub_base}/api/sessions/remote-seat/send", "POST", {"message": "Start render"}, phone_hdrs)
                        self.assertEqual(st1, 200)

                        # 2. Phone resolves a brief targeting peer-hosted session via hub
                        st2, _ = await asyncio.to_thread(
                            _http_req,
                            f"{hub_base}/api/briefs/{b_peer['id']}/resolve",
                            "POST",
                            {"chosen_option": "Option A", "answer": "Warm Dusk", "source": "fleet-deck"},
                            phone_hdrs,
                        )
                        self.assertEqual(st2, 200)

                        # 3. Hub fetches /detail for peer session and gets both records cleanly from the peer
                        st_d, det = await asyncio.to_thread(_http_req, f"{hub_base}/api/sessions/remote-seat/detail", "GET", None, mac_hdrs)
                        self.assertEqual(st_d, 200)
                        osends = det.get("owner_sends") or []
                        self.assertEqual([e["text"] for e in osends], ["Start render", "Option A — Warm Dusk"])
                        self.assertEqual([e["source"] for e in osends], ["remote-deck", "remote-deck"])
                        self.assertEqual([e["brief"] for e in osends], ["", b_peer["id"]])
                        self.assertEqual(len(peer_sends_received), 2)
                finally:
                    await hub_srv.close()
                    await peer_srv.close()

        asyncio.run(_run())
        # Peer's disk holds the record (mode 0600); hub's disk has ZERO record for the peer session!
        peer_file = peer_state / "owner_sends.json"
        self.assertTrue(peer_file.is_file())
        self.assertEqual(stat.S_IMODE(peer_file.stat().st_mode), 0o600)
        self.assertFalse((hub_state / "owner_sends.json").exists(), "Hub must NOT store peer session owner_sends locally")

    def test_03_per_session_bound_50_and_demo_mode_scripted_clock(self) -> None:
        # 1. Bounded per session (50)
        self.assertEqual(owner.OWNER_SENDS_MAX_PER_SESSION, 50)
        for i in range(65):
            owner.record_owner_send("bound-seat", f"msg-{i}", source="local-deck")
        rows = owner.list_owner_sends("bound-seat")
        self.assertEqual(len(rows), 50)
        self.assertEqual(rows[0]["text"], "msg-15")
        self.assertEqual(rows[-1]["text"], "msg-64")

        # 2. Demo mode keeps owner sends strictly in memory using scripted clock (zero disk writes)
        empty_state = Path(self._td.name) / "demo-empty-state"
        empty_state.mkdir(parents=True, exist_ok=True)
        with mock.patch.dict(os.environ, {"FLEET_STATE_DIR": str(empty_state)}):
            store = demo_store.DemoStore.from_file(Path(__file__).resolve().parent.parent / "fixtures" / "real-shaped.json")
            self.assertTrue(store.build_state_payload()["capabilities"].get("owner_sends"))
            backend = demo_backend.DemoBackend(store, auto_reply=False)
            sess_name = store.list_sessions()[0]["name"]

            async def _run_demo() -> None:
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0, backend=backend, demo_mode=True)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                base = f"http://127.0.0.1:{port}"
                try:
                    st, send_res = await asyncio.to_thread(
                        _http_req,
                        f"{base}/api/sessions/{urllib.parse.quote(sess_name, safe='')}/send",
                        "POST",
                        {"message": "Demo hello"},
                        {"Origin": base, "Sec-Fetch-Site": "same-origin"},
                    )
                    self.assertEqual(st, 200)
                    st_d, det = await asyncio.to_thread(
                        _http_req,
                        f"{base}/api/sessions/{urllib.parse.quote(sess_name, safe='')}/detail",
                        "GET",
                    )
                    self.assertEqual(st_d, 200)
                    self.assertEqual(len(det.get("owner_sends") or []), 1)
                    entry = det["owner_sends"][0]
                    self.assertEqual(entry["text"], "Demo hello")
                    self.assertNotIn("ts", entry)
                    chat_ts = str(det["chat"][-1]["ts"])
                    chat_ms = owner._parse_iso_ms(chat_ts)
                    self.assertIsNotNone(chat_ms)
                    self.assertLessEqual(abs(entry["at"] - int(chat_ms or 0)), 1000)
                    self.assertEqual(entry["sent_at"], send_res["delivered_at"])
                finally:
                    await srv.close()

            asyncio.run(_run_demo())
            self.assertFalse((empty_state / "owner_sends.json").exists(), "Demo mode must NEVER write owner_sends.json to disk")


if __name__ == "__main__":
    unittest.main()
