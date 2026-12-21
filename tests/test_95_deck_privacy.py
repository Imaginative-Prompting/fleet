"""Tests for Deck privacy sanitization on /api/state, /api/events, and on-demand /api/security & /api/workspaces (Item 4)."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import json
import os
import re
import tempfile
import time
import unittest
import urllib.request
from typing import Any
from unittest.mock import patch

from fleetd import config, messaging, server


class TestDeckPrivacy(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._saved = {k: os.environ.get(k) for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_NO_DAEMON", "FLEET_PORT")}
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

    def _rich_private_state(self) -> dict[str, Any]:
        now = time.time()
        return {
            "sessions": [
                {
                    "name": "windmill-director",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "director",
                    "cwd": "/Users/demo/Documents/GitHub/demo-workspace/02-beacon",
                    "project": "02-beacon",
                    "state": "working",
                    "paused": False,
                    "managed": True,
                    "can_interrupt": True,
                    "sock_ok": True,
                    "sock_path": "/Users/demo/.ip-fleet/socks/windmill-director.sock",
                    "config_dir": "/Users/demo/.claude",
                    "session_dir": "/Users/demo/.claude/sessions",
                    "messaging_socket_path": "/tmp/cc-socks/12345.sock",
                    "transcript_path": "/Users/demo/.claude/projects/x/abc.jsonl",
                    "handoff_path": "/Users/demo/Documents/GitHub/demo-workspace/02-beacon/HANDOFF.md",
                    "session_id": "11111111-2222-3333-4444-555555555555",
                    "bridge_session_id": "session_01SECRETBRIDGE",
                    "host_pid": 44444,
                    "child_pid": 44445,
                    "tty": "/dev/ttys012",
                    "bg_procs": [
                        {"pid": 55555, "etime": "01:20", "ports": [7380], "cmd": "node /Users/demo/Documents/GitHub/app/serve.mjs --port 7380"}
                    ],
                    "last_snippet": "Rendering camera pass 4.",
                    "activity_summary": "Rendering camera pass 4.",
                    "last_active_at": now,
                }
            ],
            "parked": [
                {
                    "name": "old-worker",
                    "cli": "codex",
                    "account": "codex",
                    "role": "worker",
                    "cwd": "/Users/demo/Documents/GitHub/fleet-deck",
                    "project": "fleet-deck",
                    "session_id": "99999999-8888-7777-6666-555555555555",
                    "handoff_path": "/Users/demo/Documents/GitHub/fleet-deck/docs/HANDOFF.md",
                    "state": "parked",
                    "parked_at": now - 3600,
                }
            ],
            "project_meta": {
                "02-beacon": {
                    "slug": "02-beacon",
                    "project": "02-beacon",
                    "gear": "cruise",
                    "state_path": "/Users/demo/Documents/GitHub/demo-workspace/02-beacon/STATE.md",
                }
            },
            "proposals": [
                {
                    "id": "prop-1",
                    "status": "pending",
                    "reason": "Need worker at /Users/demo/Documents/GitHub/fleet-deck for owner.private@example.com",
                    "items": [
                        {
                            "name": "w-1",
                            "cli": "claude",
                            "cwd": "/Users/demo/Documents/GitHub/fleet-deck",
                            "prompt": "Check https://studio.tail99999.ts.net and /Users/demo/.ip-fleet",
                        }
                    ],
                }
            ],
            "briefs": [
                {
                    "id": "brief-priv-1",
                    "session": "windmill-director",
                    "project": "02-beacon",
                    "kind": "info",
                    "status": "open",
                    "title": "Login needed for owner.private@example.com",
                    "summary": "See /Users/demo/Documents/GitHub/02-beacon on https://studio.tail99999.ts.net:8443",
                }
            ],
            "stale_briefs": [],
            "vault": {
                "available": True,
                "status": {
                    "version": "1.0",
                    "backupLocation": "/Users/demo/Library/VaultBackup",
                    "you": "owner.private@example.com",
                },
                "due": [
                    {
                        "id": "key-1",
                        "name": "openai",
                        "exposures": [{"location": "/Users/demo/Documents/GitHub/app/.env"}],
                        "origins": [{"location": "/Users/demo/.env"}],
                    }
                ],
                "policy": {
                    "services": [
                        {"name": "svc", "argv": ["/Users/demo/.local/bin/tool", "--run"]}
                    ]
                },
                "approvals": [],
                "alerts": [],
            },
            "agent_browser": {
                "running": True,
                "pid": 77777,
                "cdp_url": "http://127.0.0.1:9222",
                "tabs": [
                    {
                        "id": "t1",
                        "site": "studio.tail99999.ts.net",
                        "title": "Inbox - owner.private@example.com",
                        "url": "https://studio.tail99999.ts.net:8443/",
                    }
                ],
                "recent_log": [
                    {
                        "site": "studio.tail99999.ts.net",
                        "url": "https://studio.tail99999.ts.net/api",
                        "detail": "Opened for owner.private@example.com",
                    }
                ],
            },
            "accounts": [
                {
                    "id": "claude-1",
                    "label": "Claude 1 (primary)",
                    "cli": "claude",
                    "enabled": True,
                    "logged_in": True,
                    "email": "owner.private@example.com",
                    "email_hint": "owner.private@example.com",
                    "config_dir": "/Users/demo/.claude",
                    "five_hour_pct": 42.0,
                    "five_hour_reset_text": "2h 15m",
                    "seven_day_pct": 18.0,
                    "seven_day_reset_text": "4d 6h",
                    "note": "Signed in as owner.private@example.com",
                    "is_browser_account": True,
                }
            ],
            "browser_account": "claude-1",
            "security": {
                "passkeys": [
                    {
                        "id": "cred-secret-id-abc123",
                        "label": "iPhone Face ID",
                        "created_at": now - 86400,
                        "last_used_at": now - 60,
                        "sign_count": 12,
                    }
                ],
                "passkey_enforced": True,
                "trusted_devices": {
                    "enrolled": [
                        {
                            "stable_id": "nSecretStableId999",
                            "node_key": "nodekey:abcdef1234567890",
                            "label": "Owner iPhone",
                            "os": "iOS",
                            "ip": "100.77.88.99",
                            "enrolled_at": now - 86400,
                        }
                    ],
                    "pending": [
                        {
                            "stable_id": "nPendingDevice888",
                            "node_key": "nodekey:fedcba0987654321",
                            "label": "Unknown Mac",
                            "os": "macOS",
                            "ip": "100.64.12.34",
                            "last_seen_at": now - 120,
                        }
                    ],
                },
            },
            "system": {
                "disk_free_gb": 1200.0,
                "disk_total_gb": 4000.0,
                "caffeinate_running": True,
                "tailscale_ip": "100.99.88.77",
                "tailscale_dns": "studio.tail99999.ts.net",
                "tailscale_owner_login": "owner.private@example.com",
                "tailscale_https_capable": True,
                "tailscale_https_active": True,
                "gpu_status": "busy",
                "gpu": {
                    "available": True,
                    "holder": {"who": "amv-flo", "cmd": "python3 /Users/demo/Documents/GitHub/app/render.py"},
                },
            },
            "workspaces": [
                "/Users/demo/Documents/GitHub/demo-workspace",
                "/Users/demo/Documents/GitHub/fleet-deck",
            ],
            "host_links": {
                "fleet_deck": "https://studio.tail99999.ts.net",
                "companion_app": "https://studio.tail99999.ts.net:8443",
                "https_active": True,
                "tailscale_dns": "studio.tail99999.ts.net",
                "local_proxies": [],
            },
            "updated_at": now,
        }

    def test_deck_state_and_sse_strip_private_emails_paths_and_ids(self) -> None:
        raw_state = self._rich_private_state()

        async def _run() -> None:
            with (
                patch.object(server, "build_state_payload", return_value=raw_state),
                patch.object(server, "list_workspaces", return_value=raw_state["workspaces"]),
                patch.object(server, "list_passkeys_public", return_value=raw_state["security"]["passkeys"]),
                patch.object(server, "has_registered_passkeys", return_value=True),
                patch.object(server, "load_trusted_devices", return_value=raw_state["security"]["trusted_devices"]),
                patch.object(server, "collect_vault_state", return_value=raw_state["vault"]),
                patch.object(server, "agent_browser_status", return_value=raw_state["agent_browser"]),
                patch.object(server, "find_session", return_value=raw_state["sessions"][0]),
                patch.object(server, "read_chat_messages", return_value=[]),
                patch.object(server, "peek_session", return_value={"lines": []}),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                # Inject a peer snapshot with a tailscale IP/base_url to verify nodes[] sanitization too
                srv._peer_snapshots = {
                    "macbook": {
                        "id": "macbook",
                        "label": "Travel Book",
                        "base_url": "http://100.66.77.88:7399",
                        "tailscale_ip": "100.66.77.88",
                        "tailscale_dns": "macbook.tail99999.ts.net",
                        "online": True,
                        "latency_ms": 12.0,
                        "sessions": [],
                        "system": {"disk_free_gb": 400.0, "tailscale_ip": "100.66.77.88", "tailscale_owner_login": "owner.private@example.com"},
                    }
                }
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _get(path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers or {}, method="GET")
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                try:
                    # 1. Default GET /api/state (Deck page) MUST NOT leak emails, host paths, device IDs, or 100.x/ts.net
                    st, deck = await asyncio.to_thread(_get, "/api/state")
                    self.assertEqual(st, 200)
                    blob = json.dumps(deck)
                    self.assertNotIn("owner.private@example.com", blob)
                    self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", blob), f"Email leaked in /api/state: {blob}")
                    self.assertNotIn("/Users/demo", blob)
                    self.assertNotIn("100.77.88.99", blob)
                    self.assertNotIn("100.64.12.34", blob)
                    self.assertNotIn("100.99.88.77", blob)
                    self.assertNotIn("100.66.77.88", blob)
                    self.assertNotIn("tail99999.ts.net", blob)
                    self.assertNotIn("nSecretStableId999", blob)
                    self.assertNotIn("nPendingDevice888", blob)
                    self.assertNotIn("nodekey:", blob)
                    self.assertNotIn("cred-secret-id-abc123", blob)
                    self.assertNotIn("11111111-2222-3333-4444-555555555555", blob)
                    self.assertNotIn("session_01SECRETBRIDGE", blob)

                    # Verify clean display replacements are present
                    acc0 = deck["accounts"][0]
                    self.assertNotIn("email", acc0)
                    self.assertNotIn("email_hint", acc0)
                    self.assertEqual(acc0["id"], "claude-1")
                    self.assertTrue(acc0["logged_in"])

                    s0 = deck["sessions"][0]
                    self.assertEqual(s0["name"], "windmill-director")
                    self.assertEqual(s0["project"], "02-beacon")
                    self.assertTrue(s0["has_session_id"])
                    self.assertTrue(s0["has_handoff"])
                    self.assertEqual(s0["handoff_name"], "HANDOFF.md")
                    self.assertNotIn("cwd", s0)
                    self.assertNotIn("sock_path", s0)
                    self.assertNotIn("config_dir", s0)

                    p0 = deck["parked"][0]
                    self.assertTrue(p0["has_session_id"])
                    self.assertEqual(p0["handoff_name"], "HANDOFF.md")
                    self.assertNotIn("cwd", p0)
                    self.assertNotIn("session_id", p0)

                    self.assertTrue(deck["system"]["tailscale_connected"])
                    self.assertNotIn("tailscale_ip", deck["system"])
                    self.assertNotIn("tailscale_dns", deck["system"])
                    self.assertNotIn("tailscale_owner_login", deck["system"])
                    self.assertEqual(deck["security"]["passkey_count"], 1)
                    self.assertEqual(deck["security"]["enrolled_device_count"], 1)
                    self.assertEqual(deck["security"]["pending_device_count"], 1)
                    self.assertEqual(deck["workspace_names"], ["demo-workspace", "fleet-deck"])
                    self.assertNotIn("state_path", deck["project_meta"]["02-beacon"])
                    self.assertNotIn("cwd", deck["proposals"][0]["items"][0])
                    self.assertEqual(deck["proposals"][0]["items"][0]["project"], "fleet-deck")
                    self.assertNotIn("backupLocation", deck["vault"]["status"])
                    self.assertNotIn("you", deck["vault"]["status"])
                    self.assertNotIn("exposures", deck["vault"]["due"][0])
                    self.assertEqual(deck["vault"]["due"][0]["exposure_count"], 1)
                    self.assertNotIn("cdp_url", deck["agent_browser"])
                    self.assertNotIn("pid", deck["agent_browser"])

                    # 2. SSE /api/events sends the same privacy-sanitized Deck payload
                    rdr, wr = await asyncio.open_connection("127.0.0.1", port)
                    wr.write(b"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    await wr.drain()
                    try:
                        while True:
                            ln = await asyncio.wait_for(rdr.readline(), timeout=3.0)
                            txt = ln.decode("utf-8", errors="replace").strip()
                            if txt.startswith("data: "):
                                sse_blob = txt[6:]
                                self.assertNotIn("owner.private@example.com", sse_blob)
                                self.assertNotIn("/Users/demo", sse_blob)
                                self.assertNotIn("nSecretStableId999", sse_blob)
                                self.assertNotIn("tail99999.ts.net", sse_blob)
                                break
                    finally:
                        wr.close()
                        await wr.wait_closed()

                    # 3. On-demand /api/security returns device/passkey IDs ONLY for Settings -> Security (strips node_key & ip)
                    st_sec, sec_body = await asyncio.to_thread(_get, "/api/security")
                    self.assertEqual(st_sec, 200)
                    self.assertEqual(sec_body["passkeys"][0]["id"], "cred-secret-id-abc123")
                    self.assertEqual(sec_body["trusted_devices"]["enrolled"][0]["stable_id"], "nSecretStableId999")
                    self.assertNotIn("nodekey:", json.dumps(sec_body))
                    self.assertNotIn("100.77.88.99", json.dumps(sec_body))
                    self.assertNotIn("100.64.12.34", json.dumps(sec_body))

                    # 3b. Dedicated /api/vault, /api/agent-browser/log, and /api/sessions/{name}/detail also sanitize host paths/emails/tailnet
                    st_v, v_body = await asyncio.to_thread(_get, "/api/vault")
                    self.assertEqual(st_v, 200)
                    self.assertNotIn("/Users/demo", json.dumps(v_body))
                    self.assertNotIn("owner.private@example.com", json.dumps(v_body))

                    st_ab, ab_body = await asyncio.to_thread(_get, "/api/agent-browser/log")
                    self.assertEqual(st_ab, 200)
                    self.assertNotIn("owner.private@example.com", json.dumps(ab_body))
                    self.assertNotIn("tail99999.ts.net", json.dumps(ab_body))

                    st_det, det_body = await asyncio.to_thread(_get, "/api/sessions/windmill-director/detail")
                    self.assertEqual(st_det, 200)
                    self.assertNotIn("/Users/demo", json.dumps(det_body["session"]))
                    self.assertNotIn("session_01SECRETBRIDGE", json.dumps(det_body["session"]))
                    self.assertNotIn("11111111-2222-3333-4444-555555555555", json.dumps(det_body["session"]))

                    # 4. On-demand /api/workspaces returns full paths ONLY when Spawn modal asks
                    st_ws, ws_body = await asyncio.to_thread(_get, "/api/workspaces")
                    self.assertEqual(st_ws, 200)
                    self.assertEqual(ws_body["workspaces"], raw_state["workspaces"])

                    # 5. Internal loopback CLI/MCP ?scope=internal requires BOTH loopback AND valid owner token
                    tok = config.get_or_create_auth_token()
                    st_int, int_body = await asyncio.to_thread(
                        _get,
                        "/api/state?scope=internal",
                        {"Authorization": f"Bearer {tok}"},
                    )
                    self.assertEqual(st_int, 200)
                    self.assertEqual(
                        int_body["sessions"][0]["cwd"],
                        "/Users/demo/Documents/GitHub/demo-workspace/02-beacon",
                    )
                    self.assertEqual(int_body["sessions"][0]["session_id"], "11111111-2222-3333-4444-555555555555")

                    # Remote/proxied ?scope=internal MUST fail-closed to sanitized Deck payload!
                    st_rem, rem_body = await asyncio.to_thread(
                        _get,
                        "/api/state?scope=internal",
                        {"Authorization": f"Bearer {tok}", "X-Fleet-Remote-Client": "1"},
                    )
                    self.assertEqual(st_rem, 200)
                    self.assertNotIn("cwd", rem_body["sessions"][0])
                    self.assertNotIn("owner.private@example.com", json.dumps(rem_body))
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_cli_and_mcp_work_via_internal_scope_under_deck_privacy(self) -> None:
        """Prove local CLI (`bin/fleet list`, `bin/fleet usage`) and MCP (`fleet_list`, `fleet_usage`) work against Deck-sanitized fleetd."""
        import subprocess
        import sys
        from pathlib import Path
        from fleetd import mcp_server, usage

        raw_state = self._rich_private_state()
        repo_root = Path(__file__).resolve().parents[1]

        async def _run() -> None:
            with patch.object(server, "build_state_payload", return_value=raw_state):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                saved_port = os.environ.get("FLEET_PORT")
                saved_nd = os.environ.get("FLEET_NO_DAEMON")
                try:
                    os.environ["FLEET_PORT"] = str(port)
                    os.environ.pop("FLEET_NO_DAEMON", None)

                    # 1. MCP fleet_list & fleet_usage talk to daemon over /api/state?scope=internal
                    fl = await asyncio.to_thread(mcp_server.handle_tool_call, "fleet_list", {})
                    self.assertEqual(len(fl["sessions"]), 1)
                    self.assertEqual(
                        fl["sessions"][0]["cwd"],
                        "/Users/demo/Documents/GitHub/demo-workspace/02-beacon",
                    )
                    self.assertEqual(fl["sessions"][0]["session_id"], "11111111-2222-3333-4444-555555555555")

                    fu = await asyncio.to_thread(mcp_server.handle_tool_call, "fleet_usage", {})
                    self.assertEqual(fu["accounts"][0]["id"], "claude-1")
                    self.assertEqual(fu["system"]["disk_free_gb"], 1200.0)

                    # Direct usage_from_daemon & list_sessions_via_daemon_or_local
                    ls = await asyncio.to_thread(messaging.list_sessions_via_daemon_or_local)
                    self.assertEqual(ls[0]["cwd"], "/Users/demo/Documents/GitHub/demo-workspace/02-beacon")
                    ud = await asyncio.to_thread(usage.usage_from_daemon, 2.0)
                    self.assertIsNotNone(ud)
                    assert ud is not None
                    self.assertEqual(ud["system"]["tailscale_ip"], "100.99.88.77")

                    # 2. Local CLI `bin/fleet list` and `bin/fleet usage` succeed with exit code 0 against daemon
                    env = dict(os.environ)
                    env["PYTHONPATH"] = str(repo_root)
                    env["FLEET_STATE_DIR"] = self._tmp.name
                    env["FLEET_PORT"] = str(port)
                    env.pop("FLEET_NO_DAEMON", None)

                    r_list = await asyncio.to_thread(
                        subprocess.run,
                        [sys.executable, str(repo_root / "bin" / "fleet"), "list"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10.0,
                    )
                    self.assertEqual(r_list.returncode, 0, r_list.stderr)
                    self.assertIn("windmill-director", r_list.stdout)
                    self.assertIn("02-beacon", r_list.stdout)

                    r_usage = await asyncio.to_thread(
                        subprocess.run,
                        [sys.executable, str(repo_root / "bin" / "fleet"), "usage"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10.0,
                    )
                    self.assertEqual(r_usage.returncode, 0, r_usage.stderr)
                    self.assertIn("claude-1", r_usage.stdout)
                    self.assertIn("1200.0 GB", r_usage.stdout)
                finally:
                    if saved_port is None:
                        os.environ.pop("FLEET_PORT", None)
                    else:
                        os.environ["FLEET_PORT"] = saved_port
                    if saved_nd is None:
                        os.environ.pop("FLEET_NO_DAEMON", None)
                    else:
                        os.environ["FLEET_NO_DAEMON"] = saved_nd
                    await srv.close()

        asyncio.run(_run())

    def test_pre_reload_loopback_bearer_without_scope_internal_keeps_mcp_alive(self) -> None:
        """Pre-reload running mcp_server.py processes call loopback /api/state with Bearer <tok> and NO ?scope=internal."""
        raw_state = self._rich_private_state()

        async def _run() -> None:
            with patch.object(server, "build_state_payload", return_value=raw_state):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()

                def _get(path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers or {}, method="GET")
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                try:
                    # 1. Pre-reload MCP: loopback + Authorization: Bearer <owner_token> (NO ?scope=internal) -> internal payload!
                    st_mcp, mcp_body = await asyncio.to_thread(
                        _get, "/api/state", {"Authorization": f"Bearer {tok}"}
                    )
                    self.assertEqual(st_mcp, 200)
                    self.assertEqual(
                        mcp_body["sessions"][0]["cwd"],
                        "/Users/demo/Documents/GitHub/demo-workspace/02-beacon",
                    )
                    self.assertEqual(mcp_body["sessions"][0]["session_id"], "11111111-2222-3333-4444-555555555555")
                    self.assertEqual(mcp_body["system"]["tailscale_ip"], "100.99.88.77")

                    # 2. Local browser Deck (loopback without Bearer, or cookie only) -> strictly sanitized!
                    st_br, br_body = await asyncio.to_thread(_get, "/api/state")
                    self.assertEqual(st_br, 200)
                    self.assertNotIn("cwd", br_body["sessions"][0])
                    self.assertNotIn("email", br_body["accounts"][0])
                    self.assertNotIn("tailscale_ip", br_body["system"])

                    st_ck, ck_body = await asyncio.to_thread(
                        _get, "/api/state", {"Cookie": f"fleet_auth={tok}"}
                    )
                    self.assertEqual(st_ck, 200)
                    self.assertNotIn("cwd", ck_body["sessions"][0])
                    self.assertNotIn("email", ck_body["accounts"][0])

                    # 3. Remote client WITH Bearer (with or without ?scope=internal) -> strictly sanitized!
                    st_rem, rem_body = await asyncio.to_thread(
                        _get,
                        "/api/state",
                        {"Authorization": f"Bearer {tok}", "X-Forwarded-For": "100.77.88.99"},
                    )
                    self.assertEqual(st_rem, 200)
                    self.assertNotIn("cwd", rem_body["sessions"][0])
                    self.assertNotIn("owner.private@example.com", json.dumps(rem_body))
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_nodes_and_sessions_provider_and_doctor_sanitize_private_data(self) -> None:
        """GET /api/nodes strips tailnet IPs/base_url; /api/sessions-provider scrubs brief text; /api/doctor scrubs Deck callers."""
        raw_state = self._rich_private_state()
        raw_state["nodes"] = [
            {
                "id": "macbook",
                "label": "MacBook",
                "role": "peer",
                "online": True,
                "base_url": "http://100.88.77.66:7399",
                "tailscale_ip": "100.88.77.66",
                "tailscale_dns": "macbook.tail99999.ts.net",
                "system": {
                    "disk_free_gb": 500.0,
                    "tailscale_ip": "100.88.77.66",
                    "tailscale_dns": "macbook.tail99999.ts.net",
                    "tailscale_owner_login": "owner.private@example.com",
                },
            }
        ]
        raw_doctor = {
            "all_ok": True,
            "checks": [
                {
                    "name": "config",
                    "ok": True,
                    "detail": "Loaded /Users/demo/.ip-fleet for owner.private@example.com via https://mac.tail99999.ts.net",
                }
            ],
        }

        async def _run() -> None:
            with (
                patch.object(server, "build_state_payload", return_value=raw_state),
                patch("fleetd.trip.run_doctor", return_value=raw_doctor),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()

                def _get(path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers or {}, method="GET")
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                try:
                    # 1. GET /api/nodes must never leak base_url, tailscale_ip, tailscale_dns, or owner email
                    st_n, n_body = await asyncio.to_thread(_get, "/api/nodes")
                    self.assertEqual(st_n, 200)
                    n_blob = json.dumps(n_body)
                    self.assertNotIn("100.88.77.66", n_blob)
                    self.assertNotIn("tail99999.ts.net", n_blob)
                    self.assertNotIn("owner.private@example.com", n_blob)
                    self.assertNotIn("base_url", n_body["nodes"][0])
                    self.assertTrue(n_body["nodes"][0]["system"]["tailscale_connected"])

                    # 2. GET /api/sessions-provider scrubs brief title/summary/resolution_note of /Users/... & emails
                    st_sp, sp_body = await asyncio.to_thread(_get, "/api/sessions-provider")
                    self.assertEqual(st_sp, 200)
                    b_blob = json.dumps(sp_body.get("briefs") or []) + json.dumps(sp_body.get("stale_briefs") or [])
                    self.assertNotIn("/Users/demo", b_blob)
                    self.assertNotIn("owner.private@example.com", b_blob)

                    # 3. GET /api/doctor scrubs Deck callers, while local CLI Bearer gets full detail
                    st_d_deck, d_deck = await asyncio.to_thread(_get, "/api/doctor")
                    self.assertEqual(st_d_deck, 200)
                    self.assertNotIn("/Users/demo", json.dumps(d_deck))
                    self.assertNotIn("owner.private@example.com", json.dumps(d_deck))
                    self.assertNotIn("tail99999.ts.net", json.dumps(d_deck))

                    st_d_cli, d_cli = await asyncio.to_thread(
                        _get, "/api/doctor", {"Authorization": f"Bearer {tok}"}
                    )
                    self.assertEqual(st_d_cli, 200)
                    self.assertIn("/Users/demo/.ip-fleet", d_cli["checks"][0]["detail"])
                finally:
                    await srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
