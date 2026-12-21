"""Tests for Sessions Provider Inbox API additions: delivery metadata, light chat detail, cross-node resolve, and passkey step-up."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import json
import os
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from typing import Any
from unittest.mock import patch

from fleetd import briefs, mcp_server, server, webauthn


class TestPoInboxApiAdditions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._saved = {k: os.environ.get(k) for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_NO_DAEMON")}
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"

    def tearDown(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def test_32_delivery_metadata_on_resolve_and_send(self) -> None:
        fake_sess = {
            "name": "windmill-director",
            "cli": "agy",
            "account": "agy",
            "role": "director",
            "state": "working",
            "cwd": "/Users/demo/Documents/GitHub/demo-workspace/02-beacon",
        }

        def _fake_send(name: str, msg: str, sender: str = "owner", interrupt: bool = False, **_kw: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "delivered": True,
                "queued": True,
                "to": name,
                "cli": "agy",
                "delivered_via": "pty-queue",
            }

        async def _run() -> None:
            with (
                patch.object(server, "find_session", return_value=fake_sess),
                patch.object(server, "list_sessions", return_value=[fake_sess]),
                patch.object(server, "list_parked_sessions", return_value=[]),
                patch.object(server, "send_message", side_effect=_fake_send),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _req(method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        data=data,
                        headers={"Content-Type": "application/json"} if data is not None else {},
                        method=method,
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                try:
                    # 1. /send returns queued, delivered_via, delivered_at (ISO UTC)
                    st_s, res_s = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/sessions/windmill-director/send",
                        {"message": "Hold frame 120", "sender": "owner"},
                    )
                    self.assertEqual(st_s, 200)
                    self.assertTrue(res_s["delivered"])
                    self.assertIs(res_s["queued"], True)
                    self.assertEqual(res_s["delivered_via"], "pty-queue")
                    self.assertIsInstance(res_s.get("delivered_at"), str)
                    self.assertTrue(res_s["delivered_at"].endswith("Z"))

                    # 2. /briefs/{id}/resolve returns queued, delivered_via, delivered_at from send_message
                    _, posted = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {
                            "session": "windmill-director",
                            "project": "windmill",
                            "title": "Pick lighting",
                            "summary": "A or B",
                            "options": ["A", "B"],
                        },
                    )
                    bid = posted["brief"]["id"]
                    st_r, res_r = await asyncio.to_thread(
                        _req,
                        "POST",
                        f"/api/briefs/{bid}/resolve",
                        {"chosen_option": "A", "source": "deck-ui", "deliver": True},
                    )
                    self.assertEqual(st_r, 200)
                    self.assertTrue(res_r["delivered"])
                    self.assertIs(res_r["queued"], True)
                    self.assertEqual(res_r["delivered_via"], "pty-queue")
                    self.assertIsInstance(res_r.get("delivered_at"), str)
                    self.assertTrue(res_r["delivered_at"].endswith("Z"))

                    # 3. Dismiss (deliver=False) returns delivered=False, queued=False, delivered_via=None, delivered_at=None
                    _, posted2 = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {
                            "session": "windmill-director",
                            "project": "windmill",
                            "title": "Heads up",
                            "summary": "Done",
                            "kind": "info",
                            "replace_previous": False,
                        },
                    )
                    st_d, res_d = await asyncio.to_thread(
                        _req,
                        "POST",
                        f"/api/briefs/{posted2['brief']['id']}/resolve",
                        {"source": "deck-ui", "deliver": False},
                    )
                    self.assertEqual(st_d, 200)
                    self.assertIs(res_d["delivered"], False)
                    self.assertIs(res_d["queued"], False)
                    self.assertIsNone(res_d["delivered_via"])
                    self.assertIsNone(res_d["delivered_at"])
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_33_light_chat_only_detail_skips_pty_peek_and_strips_private_paths(self) -> None:
        fake_sess = {
            "name": "windmill-director",
            "cli": "claude",
            "account": "claude-2",
            "role": "director",
            "project": "02-beacon",
            "paused": False,
            "state": "idle",
            "cwd": "/Users/demo/Documents/GitHub/demo-workspace/02-beacon",
            "sock_path": "/Users/demo/.ip-fleet/socks/windmill-director.sock",
            "config_dir": "/Users/demo/.claude-profiles/claude-2",
            "session_dir": "/Users/demo/.claude-profiles/claude-2/sessions",
            "transcript_path": "/Users/demo/.claude-profiles/claude-2/projects/x/y.jsonl",
            "handoff_path": "/Users/demo/Documents/GitHub/demo-workspace/02-beacon/HANDOFF.md",
            "host_pid": 99999,
            "child_pid": 99998,
        }
        fake_chat = [
            {"role": "user", "text": "Old message", "tools": [], "tool_calls": [], "thinking": "", "ts": "2026-12-14T15:00:00Z"},
            {"role": "assistant", "text": "Old reply", "tools": ["Read"], "tool_calls": [{"label": "Read", "detail": "/Users/demo/secret.txt"}], "thinking": "", "ts": "2026-12-14T15:01:00Z"},
            {"role": "user", "text": "New message", "tools": [], "tool_calls": [], "thinking": "", "ts": "2026-12-14T16:10:00Z"},
            {"role": "assistant", "text": "New reply 1", "tools": ["Edit"], "tool_calls": [], "thinking": "", "ts": "2026-12-14T16:11:00Z"},
            {"role": "assistant", "text": "New reply 2", "tools": [], "tool_calls": [], "thinking": "", "ts": "2026-12-14T16:12:00Z"},
        ]

        def _forbid_peek(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("peek_session must NOT be called when chat_only=1")

        async def _run() -> None:
            with (
                patch.object(server, "find_session", return_value=fake_sess),
                patch.object(server, "read_chat_messages", return_value=fake_chat),
                patch.object(server, "peek_session", side_effect=_forbid_peek),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _get(path: str) -> tuple[int, dict[str, Any]]:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                try:
                    st, body = await asyncio.to_thread(
                        _get,
                        "/api/sessions/windmill-director/detail?chat_only=1&since=2026-12-14T16:00:00Z&limit=2",
                    )
                    self.assertEqual(st, 200)
                    self.assertEqual(set(body.keys()), {"session", "chat"})
                    self.assertEqual(
                        body["session"],
                        {
                            "name": "windmill-director",
                            "state": "idle",
                            "cli": "claude",
                            "role": "director",
                            "project": "02-beacon",
                            "paused": False,
                        },
                    )
                    self.assertNotIn("terminal_lines", body)
                    self.assertNotIn("account", body["session"])
                    self.assertNotIn("host_pid", body["session"])
                    self.assertNotIn("child_pid", body["session"])
                    raw_dump = json.dumps(body)
                    self.assertNotIn("/Users/demo", raw_dump)
                    self.assertNotIn("sock_path", raw_dump)
                    self.assertNotIn("config_dir", raw_dump)
                    self.assertNotIn("claude-2", raw_dump)
                    # Filtered strictly > since and capped to last 2
                    self.assertEqual([m["text"] for m in body["chat"]], ["New reply 1", "New reply 2"])
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_34_cross_node_peer_fallback_on_brief_resolve(self) -> None:
        peer_calls: list[tuple[dict[str, Any], str, str, dict[str, Any] | None]] = []

        def _fake_peer_http(pcfg: dict[str, Any], method: str, path: str, body: dict[str, Any] | None = None, **_kw: Any) -> tuple[int, dict[str, Any]]:
            peer_calls.append((pcfg, method, path, body))
            return 200, {
                "ok": True,
                "delivered": True,
                "queued": False,
                "delivered_via": "claude-uds",
                "delivered_at": "2026-12-14T16:50:00Z",
            }

        async def _run() -> None:
            with (
                patch.object(server, "find_session", return_value=None),
                patch.object(server, "list_sessions", return_value=[]),
                patch.object(server, "list_parked_sessions", return_value=[]),
                patch.object(
                    server,
                    "find_peer_for_session",
                    return_value=({"id": "macbook", "label": "Travel Book", "base_url": "http://127.0.0.1:9999"}, {"name": "remote-worker"}),
                ),
                patch.object(server, "peer_http_json", side_effect=_fake_peer_http),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _req(method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        data=data,
                        headers={"Content-Type": "application/json"} if data is not None else {},
                        method=method,
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                try:
                    _, posted = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {
                            "session": "remote-worker",
                            "project": "windmill",
                            "title": "Approve cross-node step",
                            "summary": "Ready on Travel Book",
                            "options": ["Proceed"],
                        },
                    )
                    bid = posted["brief"]["id"]
                    st_r, res_r = await asyncio.to_thread(
                        _req,
                        "POST",
                        f"/api/briefs/{bid}/resolve",
                        {"chosen_option": "Proceed", "source": "deck-ui"},
                    )
                    self.assertEqual(st_r, 200)
                    self.assertTrue(res_r["delivered"])
                    self.assertIs(res_r["queued"], False)
                    self.assertEqual(res_r["delivered_via"], "claude-uds")
                    self.assertEqual(res_r["delivered_at"], "2026-12-14T16:50:00Z")
                    self.assertEqual(res_r["node"], "macbook")
                    self.assertEqual(len(peer_calls), 1)
                    self.assertEqual(peer_calls[0][2], "/api/sessions/remote-worker/send")
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_35_passkey_required_brief_enforces_stepup_on_remote_resolve(self) -> None:
        sent_messages: list[str] = []
        fake_sess = {"name": "vault-director", "cli": "claude", "state": "idle", "cwd": "/tmp"}

        def _fake_send(name: str, msg: str, sender: str = "owner", interrupt: bool = False, **_kw: Any) -> dict[str, Any]:
            sent_messages.append(msg)
            return {"ok": True, "delivered": True, "queued": False, "delivered_via": "claude-uds"}

        async def _run() -> None:
            with (
                patch.object(server, "find_session", return_value=fake_sess),
                patch.object(server, "list_sessions", return_value=[fake_sess]),
                patch.object(server, "list_parked_sessions", return_value=[]),
                patch.object(server, "send_message", side_effect=_fake_send),
                patch.object(server, "has_registered_passkeys", return_value=True),
                patch.object(server, "consume_step_up_proof", side_effect=lambda p: p == "valid-proof-123"),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _req(
                    method: str,
                    path: str,
                    body: dict[str, Any] | None = None,
                    extra_headers: dict[str, str] | None = None,
                ) -> tuple[int, dict[str, Any]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    hdrs = {"Content-Type": "application/json"} if data is not None else {}
                    if extra_headers:
                        hdrs.update(extra_headers)
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs, method=method)
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read().decode("utf-8"))

                try:
                    # Post a normal brief and a high-impact passkey_required brief
                    _, p_norm = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {"session": "vault-director", "title": "Normal Q", "summary": "Pick A", "replace_previous": False},
                    )
                    _, p_hi = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {
                            "session": "vault-director",
                            "title": "Deploy to production",
                            "summary": "Confirm live release",
                            "passkey_required": True,
                            "replace_previous": False,
                        },
                    )
                    self.assertIs(p_norm["brief"]["passkey_required"], False)
                    self.assertIs(p_hi["brief"]["passkey_required"], True)
                    hi_id = p_hi["brief"]["id"]

                    # Verify /api/sessions-provider surfaces passkey_required cleanly
                    _, sp = await asyncio.to_thread(_req, "GET", "/api/sessions-provider")
                    by_id = {b["id"]: b for b in sp["briefs"]}
                    self.assertIs(by_id[p_norm["brief"]["id"]]["passkey_required"], False)
                    self.assertIs(by_id[hi_id]["passkey_required"], True)

                    # Remote proxied resolve WITHOUT proof -> 428 Precondition Required, brief stays open, nothing sent
                    st_428, b_428 = await asyncio.to_thread(
                        _req,
                        "POST",
                        f"/api/briefs/{hi_id}/resolve",
                        {"answer": "Ship it", "source": "deck-ui"},
                        {"X-Fleet-Remote-Client": "1"},
                    )
                    self.assertEqual(st_428, 428)
                    self.assertIs(b_428["passkey_required"], True)
                    self.assertEqual(briefs.get_brief(hi_id)["status"], "open")
                    self.assertEqual(sent_messages, [])

                    # Remote proxied resolve WITH valid proof -> 200 OK, resolved and delivered
                    st_ok, b_ok = await asyncio.to_thread(
                        _req,
                        "POST",
                        f"/api/briefs/{hi_id}/resolve",
                        {"answer": "Ship it", "source": "deck-ui"},
                        {"X-Fleet-Remote-Client": "1", "X-Fleet-Passkey-Proof": "valid-proof-123"},
                    )
                    self.assertEqual(st_ok, 200)
                    self.assertEqual(b_ok["brief"]["status"], "resolved")
                    self.assertTrue(b_ok["delivered"])
                    self.assertEqual(len(sent_messages), 1)
                finally:
                    await srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
