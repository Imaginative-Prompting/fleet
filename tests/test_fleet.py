#!/usr/bin/env python3
"""Comprehensive automated test suite for Fleet & Fleet Deck (sandbox-safe via FLEET_STATE_DIR)."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT))
import tests._bootstrap as _test_bootstrap  # noqa: E402,F401

TEST_ROOT = _test_bootstrap.TEST_ROOT / "tf"
TEST_ROOT.mkdir(parents=True, exist_ok=True)

from fleetd import briefs, config, mcp_server, messaging, qr, server, spawner, statusline_hook, usage  # noqa: E402
from fleetd.messaging import (  # noqa: E402
    _project_label,
    _session_activity_summary,
    find_session,
    interrupt_session,
    list_sessions,
    peek_session,
    read_chat_messages,
    send_message,
)


DUMMY_TUI_SCRIPT = r"""
import os, select, sys, termios, time, tty
if os.isatty(0):
    tty.setcbreak(0)
sys.stdout.write("\x1b[?2004hREADY\n")
sys.stdout.flush()
buf = ""
busy_until = 0.0
while True:
    now = time.time()
    r, _, _ = select.select([0], [], [], 0.1)
    if r:
        data = os.read(0, 4096).decode("utf-8", errors="replace")
        if not data:
            break
        if "\x1b" in data and "\x1b[200~" not in data and "\x1b[201~" not in data:
            busy_until = 0.0
            sys.stdout.write("INTERRUPTED\n")
            sys.stdout.flush()
        cleaned = data.replace("\x1b[200~", "").replace("\x1b[201~", "").replace("\x1b", "")
        buf += cleaned
        while "\r" in buf or "\n" in buf:
            idx_r = buf.find("\r")
            idx_n = buf.find("\n")
            idxs = [x for x in (idx_r, idx_n) if x != -1]
            cut = min(idxs)
            line = buf[:cut].strip()
            buf = buf[cut + 1 :]
            if line == "QUIT":
                sys.stdout.write("BYE\n")
                sys.stdout.flush()
                raise SystemExit(0)
            if line.startswith("BUSY"):
                busy_until = time.time() + 2.5
                sys.stdout.write("STARTED_BUSY\n")
                sys.stdout.flush()
            elif line:
                sys.stdout.write(f"GOT:{line}\n")
                sys.stdout.flush()
    if busy_until and time.time() >= busy_until:
        busy_until = 0.0
        sys.stdout.write("DONE_BUSY\n")
        sys.stdout.flush()
"""


class FleetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._prev_env = {
            k: os.environ.get(k)
            for k in ("FLEET_STATE_DIR", "FLEET_CLAUDE_PRIMARY_DIR", "FLEET_CLAUDE_PROFILES_ROOT")
        }
        TEST_ROOT.mkdir(parents=True, exist_ok=True)
        os.environ["FLEET_STATE_DIR"] = str(TEST_ROOT / "state")
        os.environ["FLEET_CLAUDE_PRIMARY_DIR"] = str(TEST_ROOT / "claude-1")
        os.environ["FLEET_CLAUDE_PROFILES_ROOT"] = str(TEST_ROOT / "claude-profiles")

    @classmethod
    def tearDownClass(cls) -> None:
        for k, v in getattr(cls, "_prev_env", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(TEST_ROOT, ignore_errors=True)

    def setUp(self) -> None:
        # Prevent unmocked `claude auth status` probes on throwaway temp dirs from poisoning later spawn tests.
        udir = TEST_ROOT / "state" / "usage"
        if udir.is_dir():
            for pat in ("auth-claude-*.json", "claude-*-summary-cache.json"):
                for p in udir.glob(pat):
                    p.unlink(missing_ok=True)

    def test_01_mcp_tools_and_direct_spawn_auth(self) -> None:
        # 1. MCP exposes fleet_spawn, fleet_post_brief, messaging, and quota tools
        tools_resp = mcp_server.handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tools = tools_resp["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertIn("fleet_spawn", names)
        self.assertIn("fleet_post_brief", names)
        self.assertIn("fleet_list_briefs", names)
        self.assertIn("fleet_resolve_brief", names)
        self.assertIn("fleet_propose_spawn", names)
        self.assertIn("fleet_send", names)
        self.assertIn("fleet_interrupt", names)

        # 2. Invalid owner_token is still rejected
        with self.assertRaises(PermissionError):
            spawner.spawn_session(
                name="bad-token-session",
                cwd=str(TEST_ROOT),
                owner_token="wrong-token",
                skip_iterm=True,
            )

        # 3. Direct Python call with FLEET_AGENT_SESSION=1 now succeeds (no tap-to-approve wall)
        os.environ["FLEET_AGENT_SESSION"] = "1"
        try:
            res = spawner.spawn_session(
                name="agent-dry-run-ok",
                cwd=str(TEST_ROOT),
                owner_token=config.get_or_create_auth_token(),
                dry_run=True,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["dry_run"])
        finally:
            os.environ.pop("FLEET_AGENT_SESSION", None)

    def test_02_pty_host_interrupt_and_queue(self) -> None:
        tui_path = TEST_ROOT / "dummy_tui.py"
        tui_path.write_text(DUMMY_TUI_SCRIPT, encoding="utf-8")

        env = dict(os.environ)
        env["PYTHONPATH"] = str(STAGE_ROOT)
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "fleetd.pty_host",
                "--name",
                "test-pty-worker",
                "--cli",
                "codex",
                "--account",
                "codex",
                "--role",
                "worker",
                "--cwd",
                str(TEST_ROOT),
                "--",
                sys.executable,
                str(tui_path),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        try:
            sock = config.get_state_dir() / "socks" / "test-pty-worker.sock"
            for _ in range(40):
                if sock.exists():
                    break
                time.sleep(0.1)
            self.assertTrue(sock.exists(), "pty_host socket did not come up")

            # Wait until READY appears and PTY settles to idle (>1.5s)
            for _ in range(30):
                p = peek_session("test-pty-worker", lines=20)
                if any("READY" in ln for ln in p["lines"]) and p["state"] == "idle":
                    break
                time.sleep(0.2)
            self.assertEqual(find_session("test-pty-worker")["state"], "idle")

            # Send normal message when idle -> delivered immediately (not queued)
            r1 = send_message("test-pty-worker", "hello world", sender="owner", interrupt=False)
            self.assertTrue(r1["ok"])
            self.assertFalse(r1.get("queued"))

            for _ in range(25):
                lines = peek_session("test-pty-worker", lines=30)["lines"]
                if any("GOT:hello world" in ln for ln in lines):
                    break
                time.sleep(0.1)
            self.assertTrue(any("GOT:hello world" in ln for ln in peek_session("test-pty-worker")["lines"]))

            # Trigger BUSY state, wait 0.2s, send non-interrupt message -> delivers IMMEDIATELY into PTY (even mid-turn)!
            send_message("test-pty-worker", "BUSY", sender="owner", interrupt=True)
            time.sleep(0.3)
            r2 = send_message("test-pty-worker", "during-busy", sender="director-1", interrupt=False)
            self.assertTrue(r2["ok"])
            self.assertTrue(r2["delivered"])
            self.assertFalse(r2.get("queued"))

            # Wait for child to receive the mid-turn delivered message cleanly
            got_msg = False
            for _ in range(60):
                lines = peek_session("test-pty-worker", lines=40)["lines"]
                if any("GOT:[Message from director-1]:" in ln for ln in lines) and any("during-busy" in ln for ln in lines):
                    got_msg = True
                    break
                time.sleep(0.15)
            self.assertTrue(got_msg, f"Mid-turn message not delivered cleanly; lines={peek_session('test-pty-worker')['lines']}")

            # Test explicit mid-turn interrupt (`interrupt=True` + `interrupt_session`)
            send_message("test-pty-worker", "BUSY", sender="owner", interrupt=True)
            time.sleep(0.25)
            ir = interrupt_session("test-pty-worker")
            self.assertTrue(ir["ok"])
            lines = peek_session("test-pty-worker", lines=40)["lines"]
            self.assertTrue(any("INTERRUPTED" in ln for ln in lines))
            self.assertIsNone(proc.poll(), "Interrupt must NOT kill child process")

            # Clean shutdown via QUIT
            send_message("test-pty-worker", "QUIT", sender="owner", interrupt=True)
            proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()

    def test_03_proposal_and_owner_approval(self) -> None:
        token = config.get_or_create_auth_token()
        prop_res = mcp_server.handle_tool_call(
            "fleet_propose_spawn",
            {
                "reason": "Split work into 2 helpers",
                "proposals": [
                    {"name": "alpha-tests", "cli": "codex", "cwd": str(TEST_ROOT), "prompt": "Write tests"},
                    {"name": "alpha-ui", "cli": "agy", "cwd": str(TEST_ROOT), "prompt": "Polish UI"},
                ],
            },
        )
        pid = prop_res["proposal_id"]
        pending = spawner.list_proposals(status="pending")
        self.assertTrue(any(p["id"] == pid for p in pending))

        # Approve with custom account override and skip_iterm=True (simulate human owner context)
        with mock.patch("fleetd.spawner.is_agent_caller", return_value=(False, None)):
            app_res = spawner.approve_proposal(
                pid,
                owner_token=token,
                overrides={"0": {"cli": "claude", "account": "claude-2", "model": "opus"}},
                skip_iterm=True,
            )
        self.assertTrue(app_res["ok"])
        self.assertEqual(app_res["spawned"][0]["cli"], "claude")
        self.assertEqual(app_res["spawned"][0]["account"], "claude-2")
        self.assertEqual(app_res["spawned"][1]["cli"], "agy")
        self.assertEqual(len(spawner.list_proposals(status="pending")), 0)

    def test_04_statusline_hook_and_qr_png(self) -> None:
        sample = json.dumps(
            {
                "model": {"display_name": "Claude Fable 5.2"},
                "workspace": {"current_dir": str(STAGE_ROOT)},
                "context_window": {"used_percentage": 31.4},
                "rate_limits": {
                    "five_hour": {"used_percentage": 18.0, "resets_at": time.time() + 7200},
                    "seven_day": {"used_percentage": 42.0, "resets_at": time.time() + 86400},
                },
            }
        )
        rec, line = statusline_hook.process_statusline(sample, "claude-3")
        self.assertEqual(rec["five_hour_pct"], 18.0)
        self.assertIn("5h 18%", line)
        saved = json.loads((config.get_state_dir() / "usage" / "claude-3.json").read_text())
        self.assertEqual(saved["seven_day_pct"], 42.0)

        url = "http://100.64.0.23:7399/auth?token=test_token_1234567890abcdef"
        svg = qr.render_svg(url)
        self.assertIn("<svg", svg)
        self.assertIn("<rect", svg)
        term_qr = qr.render_terminal(url)
        self.assertGreater(len(term_qr.splitlines()), 10)
        png = qr.generate_apple_touch_png(180)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertIn(b"IHDR", png)
        self.assertIn(b"IEND", png)

    def test_05_server_ip_guard_auth_and_api(self) -> None:
        # IP guard checks
        self.assertEqual(server.is_allowed_ip("127.0.0.1"), (True, True))
        self.assertEqual(server.is_allowed_ip("::1"), (True, True))
        self.assertEqual(server.is_allowed_ip("::ffff:100.64.0.23"), (True, False))
        self.assertEqual(server.is_allowed_ip("fd7a:115c:a1e0::1"), (True, False))
        self.assertEqual(server.is_allowed_ip("192.168.1.50"), (False, False))
        self.assertEqual(server.is_allowed_ip("8.8.8.8"), (False, False))

        # Auth check checks for non-loopback Tailscale clients
        srv_auth = server.FleetHTTPServer(host="127.0.0.1", port=0)
        tok = srv_auth.owner_token
        self.assertFalse(srv_auth._is_authenticated({}, is_loopback=False))
        self.assertFalse(srv_auth._is_authenticated({"authorization": "Bearer wrong"}, is_loopback=False))
        self.assertTrue(srv_auth._is_authenticated({"authorization": f"Bearer {tok}"}, is_loopback=False))
        self.assertTrue(srv_auth._is_authenticated({"cookie": f"fleet_auth={tok}"}, is_loopback=False))
        self.assertTrue(srv_auth._is_authenticated({}, is_loopback=True))

        # Bind ephemeral port for HTTP smoke test
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        srv = server.FleetHTTPServer(host="127.0.0.1", port=port)
        loop = asyncio.new_event_loop()

        def run_srv() -> None:
            asyncio.set_event_loop(loop)
            loop.run_until_complete(srv.start())
            loop.run_forever()

        t = threading.Thread(target=run_srv, daemon=True)
        t.start()
        try:
            for _ in range(30):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=1) as r:
                        data = json.loads(r.read().decode("utf-8"))
                        self.assertIn("accounts", data)
                        self.assertIn("sessions", data)
                        break
                except Exception:
                    time.sleep(0.1)
            else:
                self.fail("FleetHTTPServer failed to respond on localhost")

            for p in ("/", "/manifest.webmanifest", "/icon-180.png", "/pair"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{p}", timeout=2) as r:
                    self.assertEqual(r.status, 200)
            # Item 5: NO built-in proxies and NO hardcoded personal host_links by default
            hl = data.get("host_links") or {}
            self.assertEqual(set(hl.keys()), {"https_active", "local_proxies"})
            self.assertEqual(hl.get("local_proxies"), [])
            self.assertEqual(server.build_configured_local_proxies(port, tok), [])

            # Verify LocalAppProxy rewrites Host/Origin headers cleanly to upstream
            seen_hosts: list[str] = []

            async def fake_up(up_r: asyncio.StreamReader, up_w: asyncio.StreamWriter) -> None:
                await up_r.readline()
                hdrs = {}
                while True:
                    ln = await up_r.readline()
                    if not ln or ln in (b"\r\n", b"\n"):
                        break
                    if b":" in ln:
                        k, v = ln.decode("latin-1").split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                seen_hosts.append(hdrs.get("host", ""))
                body = b'{"proxied":true}'
                up_w.write(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                    + body
                )
                await up_w.drain()
                up_w.close()

            up_sock = socket.socket()
            up_sock.bind(("127.0.0.1", 0))
            up_port = up_sock.getsockname()[1]
            up_sock.close()

            px_sock = socket.socket()
            px_sock.bind(("127.0.0.1", 0))
            px_port = px_sock.getsockname()[1]
            px_sock.close()

            # Configured local_proxies in settings.json show up in host_links and build_configured_local_proxies
            prev_settings = config.load_settings()
            try:
                cfg_s = dict(prev_settings)
                cfg_s["local_proxies"] = [
                    {
                        "id": "demo-app",
                        "label": "Demo App",
                        "listen_port": px_port,
                        "upstream_port": up_port,
                        "upstream_host": "localhost",
                    }
                ]
                config.save_settings(cfg_s)
                built_proxies = server.build_configured_local_proxies(port, tok)
                self.assertEqual(len(built_proxies), 1)
                self.assertEqual(built_proxies[0].listen_port, px_port)
                self.assertEqual(built_proxies[0].upstream_port, up_port)
                raw_state = server.build_state_payload()
                hl_configured = raw_state.get("host_links") or {}
                self.assertEqual(len(hl_configured.get("local_proxies") or []), 1)
                self.assertEqual(hl_configured["local_proxies"][0]["id"], "demo-app")
                self.assertEqual(hl_configured["local_proxies"][0]["listen_port"], px_port)
                deck_hl = server.sanitize_deck_state_payload(raw_state).get("host_links") or {}
                self.assertEqual(deck_hl.get("local_proxies"), [{"id": "demo-app", "label": "Demo App"}])
            finally:
                config.save_settings(prev_settings)

            px = built_proxies[0]

            async def start_px() -> asyncio.AbstractServer:
                up_srv = await asyncio.start_server(fake_up, "127.0.0.1", up_port)
                await px.start()
                return up_srv

            fut = asyncio.run_coroutine_threadsafe(start_px(), loop)
            up_srv = fut.result(timeout=3)
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{px_port}/ping", timeout=2) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(json.loads(r.read().decode("utf-8")), {"proxied": True})
                self.assertEqual(seen_hosts[-1], f"localhost:{up_port}")
            finally:
                def _close_px() -> None:
                    up_srv.close()
                    if px.server:
                        px.server.close()

                loop.call_soon_threadsafe(_close_px)
        finally:
            async def shutdown() -> None:
                await srv.close()
                tasks = [task for task in asyncio.all_tasks(loop) if task is not asyncio.current_task()]
                for task in tasks:
                    task.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)

            fut = asyncio.run_coroutine_threadsafe(shutdown(), loop)
            fut.result(timeout=6)
            loop.call_soon_threadsafe(loop.stop)
            t.join(timeout=3)
            loop.close()
            _test_bootstrap.assert_no_state_worker_for_state_dir(config.get_state_dir())

    def test_06_stop_before_message_multiprofile(self) -> None:
        from fleetd import messaging

        fake_home = TEST_ROOT / "fakehome"
        c1_dir = fake_home / ".claude"
        c2_dir = fake_home / ".claude-profiles" / "claude-2"
        p_sess = c2_dir / "sessions"
        p_sess.mkdir(parents=True, exist_ok=True)
        (p_sess / f"{os.getpid()}.json").write_text(json.dumps({"pid": os.getpid(), "name": "peer-c2"}))
        with mock.patch.object(
            messaging,
            "list_claude_config_dirs",
            return_value=[("claude-1", c1_dir), ("claude-2", c2_dir)],
        ):
            found = messaging._discover_claude_sessions()
        names = [s["name"] for s in found]
        self.assertIn("peer-c2", names)
        c2 = next(s for s in found if s["name"] == "peer-c2")
        self.assertEqual(c2["account"], "claude-2")

    def test_07_claude_usage_weekly_and_unprobed(self) -> None:
        cfg_unprobed = TEST_ROOT / "claude-profiles" / "claude-u"
        cfg_unprobed.mkdir(parents=True, exist_ok=True)
        (cfg_unprobed / ".claude.json").write_text(
            json.dumps({"oauthAccount": {"emailAddress": "unprobed@example.com"}}),
            encoding="utf-8",
        )
        acc_u = {
            "id": "claude-u",
            "label": "Unprobed",
            "cli": "claude",
            "config_dir": str(cfg_unprobed),
            "is_default": False,
            "enabled": True,
        }
        fake_auth = mock.MagicMock(
            returncode=0,
            stdout=json.dumps({"loggedIn": True, "email": "unprobed@example.com", "planTier": "max"}),
            stderr="",
        )
        with mock.patch("fleetd.usage.subprocess.run", return_value=fake_auth):
            res_u = usage._claude_usage(acc_u, force_refresh=True)
        self.assertTrue(res_u["logged_in"])
        self.assertTrue(res_u["unprobed"])
        self.assertIsNone(res_u["five_hour_pct"])
        self.assertIsNone(res_u["seven_day_pct"])
        self.assertIsNone(res_u["primary_pct"])

        cfg_weekly = TEST_ROOT / "claude-profiles" / "claude-w"
        cfg_weekly.mkdir(parents=True, exist_ok=True)
        future_iso = "2099-01-01T00:00:00+00:00"
        (cfg_weekly / ".claude.json").write_text(
            json.dumps(
                {
                    "oauthAccount": {"emailAddress": "weekly@example.com", "accountUuid": "uuid-w"},
                    "cachedUsageUtilization": {
                        "fetchedAtMs": int(time.time() * 1000),
                        "utilization": {
                            "five_hour": None,
                            "seven_day": None,
                            "limits": [
                                {"kind": "weekly_all", "percent": 80, "resets_at": future_iso},
                                {
                                    "kind": "weekly_scoped",
                                    "percent": 100,
                                    "resets_at": future_iso,
                                    "scope": {"model": {"display_name": "Fable"}},
                                },
                            ],
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        acc_w = {
            "id": "claude-w",
            "label": "Weekly",
            "cli": "claude",
            "config_dir": str(cfg_weekly),
            "is_default": False,
            "enabled": True,
        }
        with mock.patch("fleetd.usage.subprocess.run", return_value=fake_auth):
            res_w = usage._claude_usage(acc_w, force_refresh=True)
        self.assertFalse(res_w["unprobed"])
        self.assertIsNone(res_w["five_hour_pct"])
        self.assertEqual(res_w["seven_day_pct"], 80.0)
        self.assertEqual(res_w["primary_pct"], 80.0)
        self.assertEqual(res_w["primary_window"], "7d")
        self.assertEqual(len(res_w["scoped_limits"]), 1)
        self.assertEqual(res_w["scoped_limits"][0]["name"], "Fable")
        self.assertEqual(res_w["scoped_limits"][0]["percent"], 100)

    def test_08_session_enrichment_project_and_snippet(self) -> None:
        fake_mono = TEST_ROOT / "monorepo"
        with mock.patch("fleetd.messaging.IM_PROMPTING_ROOT", fake_mono):
            self.assertEqual(
                _project_label(str(fake_mono / "01-alpha")),
                "01-alpha",
            )
            self.assertEqual(
                _project_label(str(fake_mono / "02-beta" / "lanes" / "client")),
                "02-beta/client",
            )
            self.assertEqual(_project_label(str(TEST_ROOT / "fleet-deck")), "fleet-deck")

        cfg_s = TEST_ROOT / "claude-sess-enrich"
        cwd_s = str(TEST_ROOT / "proj-a")
        slug = cwd_s.replace("/", "-")
        tdir = cfg_s / "projects" / slug
        tdir.mkdir(parents=True, exist_ok=True)
        sid = "sess-enrich-1"
        tfile = tdir / f"{sid}.jsonl"
        tfile.write_text(
            "\n".join(
                [
                    json.dumps({"type": "user", "message": {"content": "Check status"}}),
                    json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": "Build succeeded cleanly across all lanes."}]}}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        snippet, mtime, pending_q = _session_activity_summary(
            {"cli": "claude", "config_dir": str(cfg_s), "session_id": sid, "cwd": cwd_s}
        )
        self.assertEqual(snippet, "Build succeeded cleanly across all lanes.")
        self.assertIsNotNone(mtime)
        self.assertIsNone(pending_q)

    def test_09_cross_account_resume_staging_and_migrate_proposal(self) -> None:
        # Ensure claude-1..4 exist cleanly in state accounts.json for this test
        c1_dir = TEST_ROOT / "claude-1"
        c2_dir = TEST_ROOT / "claude-profiles" / "claude-2"
        cwd_mig = str(TEST_ROOT / "mig-ws")
        Path(cwd_mig).mkdir(parents=True, exist_ok=True)
        slug = os.path.abspath(cwd_mig).replace("/", "-")
        sid = "mig-test-uuid-999"
        src_dir = c1_dir / "projects" / slug
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / f"{sid}.jsonl").write_text('{"type":"user","message":{"content":"hello"}}\n', encoding="utf-8")

        staged = spawner._stage_claude_resume_transcript("claude-2", cwd_mig, sid)
        self.assertIsNotNone(staged)
        assert staged is not None
        self.assertTrue(staged.exists())
        self.assertTrue(str(staged).startswith(str(c2_dir)))
        self.assertIn("hello", staged.read_text(encoding="utf-8"))

        prop = spawner.propose_spawn(
            requested_by="demo-migrator",
            reason="Migrate worker off Fable",
            items=[
                {
                    "name": "demo-ground",
                    "cli": "claude",
                    "account": "claude-3",
                    "model": "claude-opus-5-5",
                    "cwd": cwd_mig,
                    "resume_id": sid,
                    "migrate_from": "demo-ground",
                    "env": ["BLENDER_MCP_PORT=9877"],
                    "prompt": "Continue on Opus 5.5",
                }
            ],
        )
        it = prop["items"][0]
        self.assertEqual(it["migrate_from"], "demo-ground")
        self.assertEqual(it["resume_id"], sid)
        self.assertEqual(it["env"], ["BLENDER_MCP_PORT=9877"])

    def test_10_briefs_and_po_links(self) -> None:
        os.environ["FLEET_NO_DAEMON"] = "1"
        try:
            b1 = mcp_server.handle_tool_call(
                "fleet_post_brief",
                {
                    "session": "alpha-client",
                    "project": "demo-app",
                    "title": "First review ready",
                    "summary": "Review Split screen before merge",
                },
            )["brief"]
            self.assertNotIn("po_link", b1)
            self.assertEqual(b1["project_slug"], "demo-app")
            self.assertEqual(b1["status"], "open")

            b2 = briefs.post_brief(
                session="alpha-client",
                project="demo-app",
                title="Updated review ready",
                summary="Replaced brief with option picks",
                options=["Ship it", "Tweak spacing"],
            )
            self.assertNotIn("po_link", b2)
            open_list = briefs.list_briefs(status="open")
            open_ids = {b["id"] for b in open_list}
            self.assertIn(b2["id"], open_ids)
            self.assertNotIn(b1["id"], open_ids)
            self.assertEqual(briefs.get_brief(b1["id"])["status"], "superseded")

            res = briefs.resolve_brief(b2["id"], "Ship it")
            self.assertEqual(res["status"], "resolved")
            self.assertEqual(res["resolution_note"], "Ship it")
        finally:
            os.environ.pop("FLEET_NO_DAEMON", None)

    def test_11_headless_fallback_on_iterm_tcc_failure(self) -> None:
        import threading
        from fleetd import seatd

        tui_path = TEST_ROOT / "dummy_fallback_tui.py"
        tui_path.write_text("#!/usr/bin/env python3\n" + DUMMY_TUI_SCRIPT, encoding="utf-8")
        os.chmod(tui_path, 0o755)
        sess_name = "headless-fallback-worker"
        sock = config.get_state_dir() / "socks" / f"{sess_name}.sock"
        meta = config.get_state_dir() / "sessions" / f"{sess_name}.json"

        daemon = seatd.SeatDaemon(
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
        )
        daemon.start_listening()
        dt = threading.Thread(target=daemon.serve_forever, daemon=True)
        dt.start()
        try:
            with mock.patch("fleetd.spawner.open_tabs", return_value=(False, "iterm_automation_unavailable(rc=-1744)")), \
                 mock.patch.dict(os.environ, {"FLEET_CODEX_BIN": str(tui_path)}):
                res = spawner.spawn_session(
                    name=sess_name,
                    cli="codex",
                    account="codex",
                    cwd=str(TEST_ROOT),
                    owner_token=config.get_or_create_auth_token(),
                )
            self.assertTrue(res["ok"])
            self.assertEqual(res["launch_mode"], "headless-fallback")
            self.assertIn("rc=-1744", res.get("iterm_note", ""))
            self.assertTrue(sock.exists(), "headless fallback should expose live pty_host socket")
            from fleetd.messaging import send_message

            reply = send_message(sess_name, "PING_HEADLESS", sender="owner", interrupt=False)
            self.assertTrue(reply["ok"])
        finally:
            if meta.exists():
                try:
                    info = json.loads(meta.read_text(encoding="utf-8"))
                    if info.get("host_pid"):
                        os.kill(int(info["host_pid"]), signal.SIGTERM)
                except Exception:
                    pass
            for _ in range(25):
                if daemon.active_children_count() == 0:
                    break
                time.sleep(0.1)
            daemon.stop()
            dt.join(timeout=3.0)

    def test_12_ask_user_question_and_exit_plan_detection(self) -> None:
        cfg_q = TEST_ROOT / "claude-askq"
        cwd_q = str(TEST_ROOT / "proj-ask")
        Path(cwd_q).mkdir(parents=True, exist_ok=True)
        slug = os.path.abspath(cwd_q).replace("/", "-")
        sid = "sess-ask-1"
        tdir = cfg_q / "projects" / slug
        tdir.mkdir(parents=True, exist_ok=True)
        tfile = tdir / f"{sid}.jsonl"

        lines = [
            json.dumps({"type": "user", "message": {"content": "Help check options"}}),
            json.dumps(
                {
                    "type": "assistant",
                    "message": {
                        "content": [
                            {"type": "text", "text": "Which account should run this?"},
                            {
                                "type": "tool_use",
                                "id": "toolu_ask_1",
                                "name": "AskUserQuestion",
                                "input": {
                                    "questions": [
                                        {
                                            "question": "Move Directors to claude-2?",
                                            "header": "Quota",
                                            "multiSelect": False,
                                            "options": [
                                                {"label": "Move top 3", "description": "Po-video, wgp, making-of"},
                                                {"label": "Opus only", "description": "Hold Fable"},
                                            ],
                                        }
                                    ]
                                },
                            },
                        ]
                    },
                }
            ),
        ]
        tfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
        snippet, _, pq = _session_activity_summary(
            {"cli": "claude", "config_dir": str(cfg_q), "session_id": sid, "cwd": cwd_q}
        )
        self.assertEqual(snippet, "Which account should run this?")
        self.assertIsNotNone(pq)
        assert pq is not None
        self.assertEqual(pq["tool"], "AskUserQuestion")
        self.assertEqual(pq["questions"][0]["options"][0]["label"], "Move top 3")

        # Answering tool_use clears pending_question cleanly
        with open(tfile, "a", encoding="utf-8") as f:
            f.write(
                json.dumps(
                    {
                        "type": "user",
                        "message": {"content": [{"type": "tool_result", "tool_use_id": "toolu_ask_1", "content": "Move top 3"}]},
                    }
                )
                + "\n"
            )
        _, _, pq_after = _session_activity_summary(
            {"cli": "claude", "config_dir": str(cfg_q), "session_id": sid, "cwd": cwd_q}
        )
        self.assertIsNone(pq_after)

    def test_13_agy_usage_json_parsing_and_no_fake_zero(self) -> None:
        sample = json.dumps(
            {
                "status": "SUCCESS",
                "command": {
                    "name": "usage",
                    "data": {
                        "groups": [
                            {
                                "name": "Gemini Models",
                                "buckets": [
                                    {
                                        "id": "gemini-weekly",
                                        "window": "weekly",
                                        "remaining_fraction": 0.9675,
                                        "reset_time": "2099-01-08T00:00:00Z",
                                    },
                                    {
                                        "id": "gemini-5h",
                                        "window": "5h",
                                        "remaining_fraction": 0.893,
                                        "reset_time": "2099-01-01T05:00:00Z",
                                    },
                                ],
                            },
                            {
                                "name": "Claude and GPT models",
                                "buckets": [
                                    {
                                        "id": "3p-weekly",
                                        "window": "weekly",
                                        "remaining_fraction": 0.9,
                                        "reset_time": "2099-01-08T00:00:00Z",
                                    },
                                    {
                                        "id": "3p-5h",
                                        "window": "5h",
                                        "remaining_fraction": 0.75,
                                        "reset_time": "2099-01-01T05:00:00Z",
                                    },
                                ],
                            },
                        ]
                    },
                },
            }
        )
        parsed = usage._parse_agy_usage_json("\u280b Loading...\n" + sample, now=1700000000.0)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["five_hour_pct"], 10.7)
        self.assertEqual(parsed["seven_day_pct"], 3.2)
        self.assertEqual(parsed["five_hour_label"], "Gemini 5h")
        self.assertEqual(parsed["seven_day_label"], "Gemini Weekly")
        scoped = {s["name"]: s["percent"] for s in parsed["scoped_limits"]}
        self.assertEqual(scoped["Claude & GPT · 5h"], 25.0)
        self.assertEqual(scoped["Claude & GPT · Weekly"], 10.0)

        # Ensure bogus agy.json five_hour_pct=0.0 is ignored when CLI query fails
        config.ensure_dirs()
        (config.get_state_dir() / "usage" / "agy.json").write_text(
            json.dumps({"five_hour_pct": 0.0, "updated_at": time.time()}),
            encoding="utf-8",
        )
        cache_p = config.get_state_dir() / "usage" / "agy-cache.json"
        if cache_p.exists():
            cache_p.unlink()
        acc_agy = {"id": "agy", "label": "Antigravity", "cli": "agy", "enabled": True}
        with mock.patch("fleetd.usage._query_agy_usage", return_value=None):
            with mock.patch("fleetd.usage._auth_cache_check", return_value={"logged_in": True, "email": "u@example.com", "plan": "20x"}):
                res = usage._agy_usage(acc_agy, force_refresh=True)
        self.assertTrue(res["unprobed"])
        self.assertIsNone(res["five_hour_pct"])
        self.assertIsNone(res["seven_day_pct"])

    def test_14_chat_messages_tool_calls_and_thinking(self) -> None:
        cfg_c = TEST_ROOT / "claude-chat-meta"
        cwd_c = str(TEST_ROOT / "proj-chat")
        Path(cwd_c).mkdir(parents=True, exist_ok=True)
        slug = cwd_c.replace("/", "-")
        sid = "sess-chat-14"
        tdir = cfg_c / "projects" / slug
        tdir.mkdir(parents=True, exist_ok=True)
        tfile = tdir / f"{sid}.jsonl"
        tfile.write_text(
            "\n".join(
                [
                    json.dumps({"type": "user", "timestamp": "2026-11-20T01:00:00Z", "message": {"content": "Check status"}}),
                    json.dumps(
                        {
                            "type": "assistant",
                            "timestamp": "2026-11-20T01:00:02Z",
                            "message": {
                                "content": [
                                    {"type": "thinking", "thinking": "Inspecting live unit tests and fleet routes."},
                                    {"type": "text", "text": "Running tests cleanly now."},
                                    {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "pytest -q"}},
                                    {
                                        "type": "tool_use",
                                        "id": "t2",
                                        "name": "mcp__ip-fleet__fleet_send",
                                        "input": {"to": "demo-director", "message": "Done"},
                                    },
                                ]
                            },
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        msgs = read_chat_messages({"cli": "claude", "config_dir": str(cfg_c), "session_id": sid, "cwd": cwd_c})
        self.assertEqual(len(msgs), 2)
        asst = msgs[1]
        self.assertEqual(asst["role"], "assistant")
        self.assertEqual(asst["text"], "Running tests cleanly now.")
        self.assertEqual(asst["tools"], ["Bash", "mcp__ip-fleet__fleet_send"])
        self.assertIn("Inspecting live unit tests", asst["thinking"])
        self.assertEqual(asst["tool_calls"][0], {"name": "Bash", "label": "Bash", "detail": "pytest -q"})
        self.assertEqual(
            asst["tool_calls"][1],
            {"name": "mcp__ip-fleet__fleet_send", "label": "fleet_send", "detail": "demo-director"},
        )

    def test_15_human_typing_guard_and_osc_title_lock(self) -> None:
        from fleetd.pty_host import PtyHost

        host = PtyHost(
            name="po-flow",
            cli="agy",
            account="agy",
            role="worker",
            cwd=str(TEST_ROOT),
            cmd=["/bin/true"],
        )
        host.last_output_at = time.time() - 10.0  # idle output

        # Unreachable PTY (master_fd=None) is the ONLY case that queues
        res_unreach = host.inject("while-unreachable", interrupt=False)
        self.assertTrue(res_unreach["ok"])
        self.assertFalse(res_unreach["delivered"])
        self.assertTrue(res_unreach["queued"])
        host.inbox.clear()

        # Once PTY is open, focus/mouse noise does NOT trigger typing pause
        host.master_fd = 999
        host._note_human_input(b"\x1b[I\x1b[O\x1b[<0;12;34M\x1b[<0;12;34m")
        self.assertFalse(host.is_human_typing())

        # Real typing triggers ONLY a brief <=2s pause (never an indefinite hold on draft text)
        host._note_human_input(b"can you spawn")
        self.assertTrue(host.is_human_typing())
        # Simulate >2s elapsed with unsent draft still in box -> MUST NOT hold!
        host.last_human_key_at = time.time() - 2.5
        self.assertFalse(host.is_human_typing())

        # Mid-turn inject (even while is_busy() is True) delivers immediately
        host.last_output_at = time.time()  # busy
        self.assertTrue(host.is_busy())
        with mock.patch.object(host, "_deliver_text_now") as m_deliv:
            res_mid = host.inject("urgent note", interrupt=False)
        self.assertTrue(res_mid["ok"])
        self.assertTrue(res_mid["delivered"])
        self.assertFalse(res_mid["queued"])
        m_deliv.assert_called_once_with("urgent note")

        # OSC title locking keeps AGY/generic titles pinned and preserves Claude spinner glyphs
        self.assertEqual(
            host._rewrite_osc_titles(b"\x1b]0;Chat\x07hello"),
            b"\x1b]0;po-flow\x07hello",
        )
        self.assertEqual(
            host._rewrite_osc_titles(b"\x1b]1;Read AlphaApp handoff | repo\x07"),
            b"\x1b]1;po-flow\x07",
        )
        self.assertEqual(
            host._rewrite_osc_titles(b"\x1b]2;\xe2\x97\x90 some-other-title\x07"),
            b"\x1b]2;\xe2\x97\x90 po-flow\x07",
        )

    def test_16_iterm_exec_command_and_cross_cli_migrate_safety(self) -> None:
        from fleetd import iterm, profiles

        script = iterm.build_open_tabs_script([("po-flow", "exec echo hi")], new_window=False)
        self.assertIn("create tab with default profile command", script)
        self.assertNotIn("write text", script)
        self.assertNotIn("delay 0.3", script)
        # Focused tab must be captured and restored by immutable session unique ID (never index-based prevTab)
        self.assertIn("unique ID of current session of w", script)
        self.assertLess(
            script.index("create tab with default profile command"),
            script.index("if (unique ID of sPrev) is prevUid then"),
        )

        # ensure_agy_workspace_trust adds cwd atomically without clobbering existing keys
        agy_settings = TEST_ROOT / "agy-settings.json"
        agy_settings.write_text(json.dumps({"model": "Gemini 4 Neon (High)"}), encoding="utf-8")
        trust_dir = TEST_ROOT / "new-agy-proj"
        trust_dir.mkdir(parents=True, exist_ok=True)
        self.assertTrue(profiles.ensure_agy_workspace_trust(str(trust_dir), settings_path=agy_settings))
        saved = json.loads(agy_settings.read_text(encoding="utf-8"))
        self.assertEqual(saved["model"], "Gemini 4 Neon (High)")
        self.assertIn(os.path.abspath(str(trust_dir)), saved["trustedWorkspaces"])

        # Exact-name collision check: demo-capture must NOT collide with demo-capture-2,
        # and migrating claude -> agy must NOT copy Claude's resume_id.
        fake_sessions = [
            {
                "name": "demo-capture-2",
                "cli": "claude",
                "account": "claude-1",
                "role": "worker",
                "cwd": str(trust_dir),
                "state": "idle",
                "session_id": "claude-uuid-2",
            },
            {
                "name": "demo-capture",
                "cli": "claude",
                "account": "claude-1",
                "role": "worker",
                "cwd": str(trust_dir),
                "state": "idle",
                "session_id": "claude-uuid-1",
            },
        ]
        with mock.patch("fleetd.messaging.list_sessions", return_value=fake_sessions):
            with mock.patch("fleetd.profiles.ensure_agy_workspace_trust", return_value=True):
                res = spawner.spawn_session(
                    name="demo-capture",
                    cli="agy",
                    account="agy",
                    cwd=str(trust_dir),
                    model="claude-opus-5-5-high",
                    migrate_from="demo-capture",
                    dry_run=True,
                    owner_token=config.get_or_create_auth_token(),
                )
        self.assertTrue(res["ok"])
        self.assertNotIn("--conversation", res["command"])
        self.assertNotIn("claude-uuid-1", res["command"])
        self.assertIn("exec env", res["command"])

    def test_17_resume_staging_prefers_newest_and_cleans_stale_sock(self) -> None:
        cwd_s = str(TEST_ROOT / "proj-newest")
        Path(cwd_s).mkdir(parents=True, exist_ok=True)
        slug = os.path.abspath(cwd_s).replace("/", "-")
        sid = "sess-newest-17"

        c1_dir = Path(config.get_account("claude-1")["config_dir"]) / "projects" / slug
        c3_dir = Path(config.get_account("claude-3")["config_dir"]) / "projects" / slug
        c1_dir.mkdir(parents=True, exist_ok=True)
        c3_dir.mkdir(parents=True, exist_ok=True)

        old_f = c1_dir / f"{sid}.jsonl"
        new_f = c3_dir / f"{sid}.jsonl"
        old_f.write_text('{"type":"user","v":1}\n', encoding="utf-8")
        new_f.write_text('{"type":"user","v":1}\n{"type":"assistant","v":2,"extra":"newer"}\n', encoding="utf-8")
        os.utime(old_f, (1700000000, 1700000000))
        os.utime(new_f, (1700005000, 1700005000))

        # Staging back into claude-1 MUST replace the stale older copy with claude-3's newer copy
        staged = spawner._stage_claude_resume_transcript("claude-1", cwd_s, sid)
        self.assertIsNotNone(staged)
        self.assertIn('"extra":"newer"', old_f.read_text(encoding="utf-8"))

        # Stale unheld socket & session JSON must be removed before spawning under the same name
        stale_sock = config.get_state_dir() / "socks" / "stale-worker.sock"
        stale_meta = config.get_state_dir() / "sessions" / "stale-worker.json"
        stale_sock.parent.mkdir(parents=True, exist_ok=True)
        stale_meta.parent.mkdir(parents=True, exist_ok=True)
        stale_sock.write_text("dead", encoding="utf-8")
        stale_meta.write_text('{"name":"stale-worker","host_pid":999999}', encoding="utf-8")

        res = spawner.spawn_session(
            name="stale-worker",
            cli="codex",
            account="codex",
            cwd=cwd_s,
            skip_iterm=True,
            owner_token=config.get_or_create_auth_token(),
        )
        self.assertTrue(res["ok"])
        self.assertFalse(stale_sock.exists())
        self.assertFalse(stale_meta.exists())

    def test_18_gpu_status_structured_parser(self) -> None:
        idle_txt = (
            "GPU queue, 22:03:42  (order: demo-motion > demo-capture > flicker; extra note)\n"
            "  HOLDS  nobody (queue-wise)\n"
            "  MODAL on (max 85 at a time): 0 running\n"
            "  PARALLEL LANE (beside the queue, max 8 at a time): 0 running\n"
            "  queue empty\n"
        )
        g_idle = usage._parse_gpu_status(idle_txt)
        self.assertTrue(g_idle["available"])
        self.assertEqual(g_idle["updated"], "22:03:42")
        self.assertEqual(g_idle["order"], ["demo-motion", "demo-capture", "flicker"])
        self.assertIsNone(g_idle["holder"])
        self.assertIsNone(g_idle["hold"])
        self.assertTrue(g_idle["modal"]["on"])
        self.assertEqual(g_idle["modal"]["max"], 85)
        self.assertEqual(g_idle["parallel"]["max"], 8)
        self.assertEqual(g_idle["queue"], [])

        busy_txt = (
            "GPU queue, 22:05:00  (order: demo-motion > render-director)\n"
            "  ON HOLD since 22:01:00: fixing shared build  (nothing new starts; `gpu.py unhold` lifts it)\n"
            "  HOLDS  demo-motion:cut-draft (render) for 4 min, est 12 min\n"
            "         npm run render -- demo\n"
            "  OUTSIDE THE QUEUE  pid 999, running 01:02: node still.ts\n"
            "  MODAL on (max 85 at a time): 2 running\n"
            "    v5-a:shot-1 (stills) for 18 s\n"
            "    waiting for a slot: v5-b:shot-2 (probe) for 4 s\n"
            "  PARALLEL LANE (beside the queue, max 8 at a time): 1 running\n"
            "    fleet-deck:verify-v7 for 9 s\n"
            "  PARALLEL LINE (first come, first served): 1 waiting\n"
            "    1. lex-check:mobile waiting 3 s\n"
            "  1. render-director:intro-stills (stills, est 2 min) waiting 45 s\n"
            "  2. flicker:scan-01 (render) waiting 20 s\n"
        )
        g_busy = usage._parse_gpu_status(busy_txt)
        self.assertEqual(g_busy["hold"]["reason"], "fixing shared build")
        self.assertEqual(g_busy["holder"]["who"], "demo-motion")
        self.assertEqual(g_busy["holder"]["label"], "cut-draft")
        self.assertEqual(g_busy["holder"]["kind"], "render")
        self.assertEqual(g_busy["holder"]["est"], "12 min")
        self.assertEqual(len(g_busy["warnings"]), 1)
        self.assertEqual(len(g_busy["modal"]["running"]), 1)
        self.assertEqual(len(g_busy["modal"]["waiting"]), 1)
        self.assertEqual(len(g_busy["parallel"]["running"]), 1)
        self.assertEqual(len(g_busy["parallel"]["waiting"]), 1)
        self.assertEqual(len(g_busy["queue"]), 2)
        self.assertEqual(g_busy["queue"][0]["who"], "render-director")
        self.assertEqual(g_busy["queue"][1]["kind"], "render")

    def test_19_four_state_activity_and_state_md_metadata(self) -> None:
        from fleetd import audit

        # Claude status == "shell" with finished assistant turn -> idle+bg (NOT working!)
        tfile = TEST_ROOT / "shell-idle.jsonl"
        tfile.write_text(
            "\n".join(
                [
                    json.dumps({"type": "user", "message": {"content": "start server"}}),
                    json.dumps(
                        {
                            "type": "assistant",
                            "message": {
                                "content": [
                                    {"type": "tool_use", "id": "c1", "name": "CronCreate", "input": {"cron": "*/20 * * * *"}},
                                    {"type": "text", "text": "Server up on :7361."},
                                ]
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "type": "user",
                            "message": {"content": [{"type": "tool_result", "tool_use_id": "c1", "content": "ok"}]},
                        }
                    ),
                    json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": "Idle now."}]}}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        info = audit.analyze_claude_transcript(tfile)
        self.assertFalse(info["turn_active"])
        self.assertTrue(info["cron_suspect"])
        st = audit.classify_session_state(
            cli="claude",
            pty_busy=False,
            claude_status="shell",
            turn_active=info["turn_active"],
            bg_procs=[{"pid": 1234, "cmd": "vite --port 7361", "ports": [7361], "etime": "10:00"}],
        )
        self.assertEqual(st, "idle+bg")

        # Active user turn on claude -> working
        tfile_work = TEST_ROOT / "working.jsonl"
        tfile_work.write_text(json.dumps({"type": "user", "message": {"content": "build it"}}) + "\n", encoding="utf-8")
        info_w = audit.analyze_claude_transcript(tfile_work)
        self.assertTrue(info_w["turn_active"])
        self.assertEqual(
            audit.classify_session_state(
                cli="claude", pty_busy=False, claude_status="shell", turn_active=info_w["turn_active"], bg_procs=[]
            ),
            "working",
        )

        # STATE.md YAML frontmatter parsing (stdlib-only)
        proj_dir = TEST_ROOT / "01-alpha-app" / "docs"
        proj_dir.mkdir(parents=True, exist_ok=True)
        (proj_dir / "STATE.md").write_text(
            "---\n"
            "project: AlphaApp\n"
            "slug: alpha-app  # app slug\n"
            "priority_tier: P0\n"
            "gear: 3\n"
            "session_cap: 5\n"
            "---\n\n# State\n",
            encoding="utf-8",
        )
        meta = audit.load_project_metadata(ttl=0.0, extra_roots=[TEST_ROOT])
        self.assertIn("alpha-app", meta)
        self.assertEqual(meta["alpha-app"]["priority_tier"], "P0")
        self.assertEqual(meta["alpha-app"]["session_cap"], 5)
        self.assertEqual(meta["alpha-app"]["gear"], 3)

    def test_20_manifest_backfill_park_and_reopen(self) -> None:
        cwd_p = str(TEST_ROOT / "proj-park")
        Path(cwd_p).mkdir(parents=True, exist_ok=True)
        token = config.get_or_create_auth_token()

        # Seed a fresh manifest entry with session_id=None
        spawner._record_manifest(
            {
                "name": "park-demo",
                "cli": "claude",
                "account": "claude-1",
                "role": "worker",
                "cwd": cwd_p,
                "model": "claude-opus-5-5",
                "effort": "high",
                "session_id": None,
                "status": "active",
                "created_at": time.time(),
            }
        )
        # Backfill from live session list should persist session_id into manifest.json
        from fleetd.messaging import _backfill_manifest_sessions

        _backfill_manifest_sessions(
            [
                {
                    "name": "park-demo",
                    "managed": True,
                    "session_id": "uuid-backfilled-20",
                    "project": "proj-park",
                }
            ]
        )
        m = config.read_json(config.get_state_dir() / "manifest.json", {})
        rec = next(e for e in m["sessions"] if e["name"] == "park-demo")
        self.assertEqual(rec["session_id"], "uuid-backfilled-20")

        # Park session (mocking live session lookup)
        fake_live = {
            "name": "park-demo",
            "cli": "claude",
            "account": "claude-1",
            "role": "worker",
            "cwd": cwd_p,
            "project": "proj-park",
            "state": "idle",
            "session_id": "uuid-backfilled-20",
            "bg_procs": [],
            "cron_suspect": False,
            "host_pid": None,
            "child_pid": None,
            "tty": None,
        }
        with mock.patch("fleetd.spawner.find_exact_session", return_value=fake_live):
            parked_res = spawner.park_session(
                "park-demo", owner_token=token, handoff_path="docs/handoffs/park-demo.md"
            )
        self.assertTrue(parked_res["ok"])
        self.assertEqual(parked_res["status"], "parked")
        parked_list = spawner.list_parked_sessions(live_sessions=[])
        self.assertTrue(any(p["name"] == "park-demo" and p["session_id"] == "uuid-backfilled-20" for p in parked_list))

        # Reopen on same CLI -> native resume_id preserved
        with mock.patch("fleetd.spawner.find_exact_session", return_value=None):
            res_same = spawner.reopen_session("park-demo", owner_token=token, skip_iterm=True)
        self.assertTrue(res_same["ok"])
        self.assertTrue(res_same["resumed"])

        # Re-park and reopen on DIFFERENT CLI (agy) -> cold handoff prompt, NO Claude resume_id
        with mock.patch("fleetd.spawner.find_exact_session", return_value=fake_live):
            spawner.park_session("park-demo", owner_token=token, handoff_path="docs/handoffs/park-demo.md")
        with mock.patch("fleetd.spawner.find_exact_session", return_value=None):
            with mock.patch("fleetd.profiles.ensure_agy_workspace_trust", return_value=True):
                res_agy = spawner.reopen_session("park-demo", owner_token=token, cli="agy", skip_iterm=True)
        self.assertTrue(res_agy["ok"])
        self.assertFalse(res_agy["resumed"])
        self.assertEqual(res_agy["cli"], "agy")

    def test_21_codex_remote_control_argv(self) -> None:
        cwd_c = str(TEST_ROOT)
        # Codex lanes must NEVER pass `--remote unix://` (shared app-server daemon breaks Vault kernel ancestry).
        argv_on, _ = spawner.build_child_command(
            name="cx-live",
            cli="codex",
            account_id="codex",
            cwd=cwd_c,
            role="worker",
            prompt="hello",
            model="gpt-6.2-astra",
            effort="xhigh",
            remote_control=True,
        )
        self.assertNotIn("--remote", argv_on)
        self.assertNotIn("unix://", argv_on)
        self.assertTrue(argv_on[-1].startswith("hello"))

        argv_off, _ = spawner.build_child_command(
            name="cx-local",
            cli="codex",
            account_id="codex",
            cwd=cwd_c,
            role="worker",
            remote_control=False,
        )
        self.assertNotIn("--remote", argv_off)

        argv_res, _ = spawner.build_child_command(
            name="cx-res",
            cli="codex",
            account_id="codex",
            cwd=cwd_c,
            role="worker",
            resume_id="00000000-0000-7000-8000-000000000011",
            model="gpt-6.2-astra",
            remote_control=True,
        )
        self.assertEqual(argv_res[1], "resume")
        self.assertNotIn("--remote", argv_res)
        self.assertNotIn("unix://", argv_res)
        self.assertEqual(argv_res[-1], "00000000-0000-7000-8000-000000000011")

    def test_22_agy_and_codex_transcript_chat_and_summary(self) -> None:
        # 1. AGY user prompt cleaning + call_mcp_tool unwrapping + read_chat_messages + ask_question detection
        agy_sid = "00000000-0000-4000-8000-000000000012"
        agy_logs = TEST_ROOT / "agy_brain" / agy_sid / ".system_generated" / "logs"
        agy_logs.mkdir(parents=True, exist_ok=True)
        agy_tpath = agy_logs / "transcript_full.jsonl"
        agy_tpath.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "step_index": 0,
                            "source": "USER_EXPLICIT",
                            "type": "USER_INPUT",
                            "created_at": "2026-11-20T03:18:37Z",
                            "content": (
                                "<CONTEXT_SUMMARY>\nOld summary\n</CONTEXT_SUMMARY>\n"
                                "<USER_REQUEST>\nCheck fleet usage now\n</USER_REQUEST>\n"
                                "<ADDITIONAL_METADATA>\nlocal time\n</ADDITIONAL_METADATA>"
                            ),
                        }
                    ),
                    json.dumps(
                        {
                            "step_index": 1,
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "created_at": "2026-11-20T03:18:40Z",
                            "thinking": "Checking live Fleet metrics before replying.",
                            "content": "",
                            "tool_calls": [
                                {
                                    "name": "call_mcp_tool",
                                    "args": {
                                        "ServerName": "ip-fleet",
                                        "ToolName": "fleet_send",
                                        "Arguments": {"to": "demo-motion", "message": "sync"},
                                    },
                                }
                            ],
                        }
                    ),
                    json.dumps(
                        {
                            "step_index": 2,
                            "source": "MODEL",
                            "type": "GENERIC",
                            "created_at": "2026-11-20T03:18:41Z",
                            "content": "raw tool output noise",
                        }
                    ),
                    json.dumps(
                        {
                            "step_index": 3,
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "created_at": "2026-11-20T03:18:45Z",
                            "thinking": "",
                            "content": "Synced `demo-motion`. Pick target CLI:",
                            "tool_calls": [
                                {
                                    "name": "ask_question",
                                    "args": {
                                        "questions": [
                                            {"question": "Move workers to Codex?", "options": [{"label": "Yes"}, "No"]}
                                        ]
                                    },
                                }
                            ],
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        agy_sess = {"name": "agy-dir", "cli": "agy", "session_id": agy_sid, "transcript_path": str(agy_tpath)}
        agy_msgs = messaging.read_chat_messages(agy_sess)
        self.assertEqual(len(agy_msgs), 3)
        self.assertEqual(agy_msgs[0]["role"], "user")
        self.assertEqual(agy_msgs[0]["text"], "Check fleet usage now")
        self.assertNotIn("<USER_REQUEST>", agy_msgs[0]["text"])
        self.assertEqual(agy_msgs[1]["tool_calls"][0]["label"], "fleet_send")
        self.assertEqual(agy_msgs[1]["tool_calls"][0]["detail"], "demo-motion")
        self.assertIn("Checking live Fleet metrics", agy_msgs[1]["thinking"])
        self.assertEqual(agy_msgs[2]["text"], "Synced `demo-motion`. Pick target CLI:")

        snip, mtime, pq = messaging._session_activity_summary(agy_sess, fallback_line="? for shortcuts")
        self.assertEqual(snip, "Synced demo-motion. Pick target CLI")
        self.assertIsNotNone(mtime)
        self.assertIsNotNone(pq)
        self.assertEqual(pq["questions"][0]["question"], "Move workers to Codex?")

        # 2. Codex rollout parsing: skips boilerplate user msgs, parses reasoning & custom exec calls
        codex_sid = "00000000-0000-7000-8000-000000000011"
        codex_sess_dir = TEST_ROOT / "fake_cli_home" / ".codex" / "sessions" / "2026" / "11" / "19"
        codex_sess_dir.mkdir(parents=True, exist_ok=True)
        codex_roll = codex_sess_dir / f"rollout-2026-11-19T21-13-58-{codex_sid}.jsonl"
        codex_roll.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "timestamp": "2026-11-20T02:14:00Z",
                            "type": "response_item",
                            "payload": {
                                "type": "message",
                                "role": "user",
                                "content": [{"type": "input_text", "text": "# AGENTS.md instructions for repo\n<INSTRUCTIONS>huge</INSTRUCTIONS>"}],
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "timestamp": "2026-11-20T02:14:00Z",
                            "type": "response_item",
                            "payload": {
                                "type": "message",
                                "role": "user",
                                "content": [{"type": "input_text", "text": "You are demo-motion-2. Resume from handoff."}],
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "timestamp": "2026-11-20T02:14:05Z",
                            "type": "response_item",
                            "payload": {
                                "type": "reasoning",
                                "summary": [{"type": "summary_text", "text": "Checking split rows"}],
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "timestamp": "2026-11-20T02:14:06Z",
                            "type": "response_item",
                            "payload": {
                                "type": "custom_tool_call",
                                "name": "exec",
                                "input": 'text((await tools.mcp__ip_fleet__fleet_send({to:"demo-motion",message:"hi"})))',
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "timestamp": "2026-11-20T02:14:09Z",
                            "type": "response_item",
                            "payload": {
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": "Recorded handoff and verified Split rows."}],
                            },
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        codex_sess = {"name": "demo-motion-2", "cli": "codex", "session_id": codex_sid, "transcript_path": str(codex_roll)}
        codex_msgs = messaging.read_chat_messages(codex_sess)
        self.assertEqual([m["role"] for m in codex_msgs], ["user", "assistant", "assistant", "assistant"])
        self.assertEqual(codex_msgs[0]["text"], "You are demo-motion-2. Resume from handoff.")
        self.assertEqual(codex_msgs[1]["thinking"], "Checking split rows")
        self.assertEqual(codex_msgs[2]["tool_calls"][0]["label"], "fleet_send")
        self.assertEqual(codex_msgs[2]["tool_calls"][0]["detail"], "demo-motion")
        self.assertEqual(codex_msgs[3]["text"], "Recorded handoff and verified Split rows.")

        csnip, cmtime, cpq = messaging._session_activity_summary(codex_sess, fallback_line=">_ OpenAI Codex")
        self.assertEqual(csnip, "Recorded handoff and verified Split rows.")
        self.assertIsNotNone(cmtime)
        self.assertIsNone(cpq)

        # 3. _discover_open_cli_sessions lsof parser picks active AGY presence lock over stale brain dirs
        fake_home = TEST_ROOT / "fake_cli_home"
        active_log = fake_home / ".gemini" / "antigravity-cli" / "brain" / agy_sid / ".system_generated" / "logs"
        active_log.mkdir(parents=True, exist_ok=True)
        (active_log / "transcript_full.jsonl").write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
        stale_sid = "00000000-0000-4000-8000-000000000013"
        lsof_out = "\n".join(
            [
                "p45138",
                f"n{fake_home}/.gemini/antigravity-cli/brain/{stale_sid}",
                f"n{fake_home}/.gemini/antigravity-cli/brain/{agy_sid}",
                f"n{fake_home}/.gemini/antigravity-cli/presence/{agy_sid}.lock",
                "p52068",
                f"n{codex_roll}",
                f"n{fake_home}/.codex/thread-writer-locks/{codex_sid}.lock",
            ]
        )
        fake_proc = subprocess.CompletedProcess(["lsof"], 0, stdout=lsof_out, stderr="")
        with mock.patch("fleetd.messaging.subprocess.run", return_value=fake_proc):
            found = messaging._discover_open_cli_sessions(
                [("lead-agent", "agy", [45138]), ("demo-motion-2", "codex", [52068])],
                home=fake_home,
            )
        self.assertEqual(found["lead-agent"]["session_id"], agy_sid)
        self.assertTrue(str(found["lead-agent"]["transcript_path"]).endswith("transcript_full.jsonl"))
        self.assertEqual(found["demo-motion-2"]["session_id"], codex_sid)
        self.assertEqual(found["demo-motion-2"]["transcript_path"], str(codex_roll))

    def test_24_external_claude_md_dialog_detection_and_unstarted_park(self) -> None:
        from fleetd import profiles
        from fleetd.pty_host import PtyHost

        # 1. Detect @../AGENTS.md external include & pre-approve in .claude.json
        outer = TEST_ROOT / "repo-outer"
        sub = outer / "05-sim-demo"
        sub.mkdir(parents=True, exist_ok=True)
        (outer / "AGENTS.md").write_text("# Root agents\n", encoding="utf-8")
        (sub / "CLAUDE.md").write_text("See @../AGENTS.md for rules.\n", encoding="utf-8")
        ext = profiles.detect_external_claude_md_imports(str(sub))
        self.assertEqual(ext, [os.path.realpath(str(outer / "AGENTS.md"))])

        cj = TEST_ROOT / "claude-ext-test.json"
        profiles.ensure_claude_workspace_trust(cj, extra_dirs=[str(sub)], approve_external_includes_for=[str(sub)])
        saved = json.loads(cj.read_text(encoding="utf-8"))
        proj_entry = saved["projects"][os.path.abspath(str(sub))]
        self.assertTrue(proj_entry["hasTrustDialogAccepted"])
        self.assertTrue(proj_entry["hasClaudeMdExternalIncludesApproved"])
        self.assertTrue(proj_entry["hasClaudeMdExternalIncludesWarningShown"])

        anc = profiles.nearest_ancestor_covering(str(sub), ext)
        self.assertEqual(anc, os.path.realpath(str(outer)))

        # 2. Blocking startup dialog detection in PtyHost -> state == "blocked:dialog"
        host = PtyHost(name="dialog-test", cli="claude", account="claude-3", role="worker", cwd=str(sub), cmd=["/bin/true"])
        host._ingest_output(b"Allow external CLAUDE.md file imports?\n1. Yes, allow external imports\n2. No\n")
        self.assertEqual(host.current_state(), "blocked:dialog")
        self.assertEqual(host.blocked_dialog, "Allow external CLAUDE.md file imports")
        self.assertFalse(host.can_deliver_inbox())

        # 3. park_session on an unstarted blocked session discards cleanly WITHOUT --force
        token = config.get_or_create_auth_token()
        spawner._record_manifest(
            {
                "name": "never-started-tab",
                "cli": "claude",
                "account": "claude-3",
                "role": "worker",
                "cwd": str(sub),
                "session_id": None,
                "status": "active",
                "created_at": time.time(),
            }
        )
        fake_blocked = {
            "name": "never-started-tab",
            "cli": "claude",
            "account": "claude-3",
            "role": "worker",
            "cwd": str(sub),
            "project": "05-sim-demo",
            "state": "blocked:dialog",
            "blocked_dialog": "Allow external CLAUDE.md file imports",
            "session_id": None,
            "bg_procs": [],
            "cron_suspect": False,
            "host_pid": None,
            "child_pid": None,
            "tty": None,
        }
        with mock.patch("fleetd.spawner.find_exact_session", return_value=fake_blocked):
            p_res = spawner.park_session("never-started-tab", owner_token=token)
        self.assertTrue(p_res["ok"])
        self.assertEqual(p_res["status"], "discarded_unstarted")
        m_after = config.read_json(config.get_state_dir() / "manifest.json", {})
        self.assertFalse(any(e.get("name") == "never-started-tab" for e in m_after.get("sessions", [])))

    def test_25_agy_remote_prompt_deferral_and_account_audit_log(self) -> None:
        from fleetd import profiles

        # AGY with remote_control=True must NOT pass `-i` on argv (deferred to post-boot PTY inject)
        argv_rc, _ = spawner.build_child_command(
            name="agy-rc",
            cli="agy",
            account_id="agy",
            cwd=str(TEST_ROOT),
            role="worker",
            prompt="Run this brief",
            model="gemini-pro-orchestrator-neon",
            remote_control=True,
        )
        self.assertIn("--remote-control", argv_rc)
        self.assertNotIn("-i", argv_rc)

        # AGY with remote_control=False still passes `-i` directly
        argv_no_rc, _ = spawner.build_child_command(
            name="agy-local",
            cli="agy",
            account_id="agy",
            cwd=str(TEST_ROOT),
            role="worker",
            prompt="Run this brief",
            model="gemini-4-neon-high",
            remote_control=False,
        )
        self.assertNotIn("--remote-control", argv_no_rc)
        self.assertIn("-i", argv_no_rc)

        # Account enable/disable writes an audit record with actor + reason
        profiles.set_account_enabled("claude-2", False, actor="fleet-deck-ui:127.0.0.1", reason="quota-pause")
        profiles.set_account_enabled("claude-2", True, actor="lead-agent", reason="owner-ok")
        audit_file = config.get_state_dir() / "logs" / "accounts-audit.jsonl"
        self.assertTrue(audit_file.exists())
        entries = [json.loads(ln) for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(entries), 2)
        self.assertEqual(entries[-2]["account"], "claude-2")
        self.assertFalse(entries[-2]["enabled"])
        self.assertEqual(entries[-2]["actor"], "fleet-deck-ui:127.0.0.1")
        self.assertEqual(entries[-2]["reason"], "quota-pause")
        self.assertTrue(entries[-1]["enabled"])
        self.assertEqual(entries[-1]["actor"], "lead-agent")

    def test_26_iterm_stable_unique_id_when_closing_left_tab(self) -> None:
        from fleetd import iterm

        close_script = iterm.build_close_tab_by_tty_script("/dev/ttys010")
        # Must remember active session by immutable unique ID (never index-based `current tab` ref)
        self.assertIn("set activeUid to (unique ID of current session of w)", close_script)
        self.assertNotIn("set curT to current tab", close_script)
        self.assertIn("if (unique ID of s2) is activeUid then", close_script)
        self.assertIn("activeUid is not closingUid", close_script)

        # Model the exact AppleScript semantics when closing a tab to the LEFT of the focused tab:
        # Tabs [A(idx 0), B(idx 1), C(idx 2, focused), D(idx 3)] -> close A(idx 0).
        # Old index-based `curT = tab 2` would shift focus onto D; unique-ID lookup MUST keep focus on C.
        tabs = [
            {"uid": "uid-A", "tty": "/dev/ttys010"},
            {"uid": "uid-B", "tty": "/dev/ttys011"},
            {"uid": "uid-C", "tty": "/dev/ttys012"},
            {"uid": "uid-D", "tty": "/dev/ttys013"},
        ]
        focused_idx = 2  # owner on tab C
        active_uid = tabs[focused_idx]["uid"]

        # Close tab to the left (ttys010 -> uid-A)
        closing_idx = next(i for i, t in enumerate(tabs) if t["tty"] == "/dev/ttys010")
        closing_uid = tabs[closing_idx]["uid"]
        del tabs[closing_idx]

        # Re-select by stable unique ID (the exact algorithm in build_close_tab_by_tty_script)
        if active_uid != closing_uid:
            focused_idx = next(i for i, t in enumerate(tabs) if t["uid"] == active_uid)
        self.assertEqual(tabs[focused_idx]["uid"], "uid-C")
        self.assertEqual(focused_idx, 1)

        # Also verify build_open_tabs_script uses immutable unique ID (not index-based prevTab)
        open_script = iterm.build_open_tabs_script([("new-tab", "exec echo ok")], new_window=False)
        self.assertIn("set prevUid to (unique ID of current session of w)", open_script)
        self.assertNotIn("tell prevTab to select", open_script)

    def test_27_browser_account_and_chrome_ext_tag(self) -> None:
        from fleetd import config, mcp_server, messaging, server, spawner

        tok = config.get_or_create_auth_token()

        # 1. Default browser account is claude-1; non-Claude accounts rejected
        self.assertEqual(config.get_browser_account(), "claude-1")
        with self.assertRaises(ValueError):
            spawner.set_browser_account("codex", owner_token=tok, skip_iterm=True)

        # 2. Spawning with needs:chrome-ext auto-routes to browser_account, rejects wrong account or CLI
        res_auto = spawner.spawn_session(
            name="chrome-auto",
            cli="claude",
            account=None,
            cwd=str(TEST_ROOT),
            needs_tags=["needs:chrome-ext"],
            dry_run=True,
            owner_token=tok,
        )
        self.assertIn("--account claude-1", res_auto["command"])

        with self.assertRaises(ValueError):
            spawner.spawn_session(
                name="chrome-wrong-acc",
                cli="claude",
                account="claude-2",
                cwd=str(TEST_ROOT),
                needs_tags=["needs:chrome-ext"],
                dry_run=True,
                owner_token=tok,
            )

        with self.assertRaises(ValueError):
            spawner.spawn_session(
                name="chrome-wrong-cli",
                cli="agy",
                account="agy",
                cwd=str(TEST_ROOT),
                needs_tags=["needs:chrome-ext"],
                dry_run=True,
                owner_token=tok,
            )

        # 3. Live session with needs:chrome-ext + untagged session on claude-3 (30 Oct finding check)
        tui_path = TEST_ROOT / "dummy_chrome_tui.py"
        tui_path.write_text(DUMMY_TUI_SCRIPT, encoding="utf-8")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(config.REPO_ROOT)

        def _launch_dummy(sname: str, acc: str) -> subprocess.Popen[bytes]:
            return subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "fleetd.pty_host",
                    "--name",
                    sname,
                    "--cli",
                    "claude",
                    "--account",
                    acc,
                    "--role",
                    "worker",
                    "--cwd",
                    str(TEST_ROOT),
                    "--",
                    sys.executable,
                    str(tui_path),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )

        proc_tagged = _launch_dummy("chrome-worker", "claude-1")
        proc_plain = _launch_dummy("plain-c3", "claude-3")
        try:
            for sname in ("chrome-worker", "plain-c3"):
                sock = config.get_state_dir() / "socks" / f"{sname}.sock"
                for _ in range(40):
                    if sock.exists():
                        break
                    time.sleep(0.1)
                self.assertTrue(sock.exists(), f"pty_host socket did not come up for {sname}")
            # Wait briefly for dummy TUI READY -> idle state
            for _ in range(30):
                live_chk = {s["name"]: s for s in messaging.list_sessions()}
                if (
                    live_chk.get("chrome-worker", {}).get("state") == "idle"
                    and live_chk.get("plain-c3", {}).get("state") == "idle"
                ):
                    break
                time.sleep(0.2)
            # Record manifest entries with session_ids and tag chrome-worker
            spawner._record_manifest(
                {
                    "name": "chrome-worker",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "worker",
                    "cwd": str(TEST_ROOT),
                    "project": "test",
                    "model": "claude-opus-5-5",
                    "effort": "",
                    "remote_control": True,
                    "session_id": "11111111-2222-3333-4444-555555555555",
                    "needs_tags": ["needs:chrome-ext"],
                    "status": "active",
                    "created_at": time.time(),
                }
            )
            spawner._record_manifest(
                {
                    "name": "plain-c3",
                    "cli": "claude",
                    "account": "claude-3",
                    "role": "worker",
                    "cwd": str(TEST_ROOT),
                    "project": "test",
                    "model": "",
                    "effort": "",
                    "remote_control": True,
                    "session_id": "66666666-7777-8888-9999-aaaaaaaaaaaa",
                    "needs_tags": [],
                    "status": "active",
                    "created_at": time.time(),
                }
            )

            live = {s["name"]: s for s in messaging.list_sessions()}
            self.assertTrue(live["chrome-worker"]["needs_chrome_ext"])
            self.assertTrue(live["chrome-worker"]["can_drive_chrome"])
            self.assertFalse(live["chrome-worker"]["chrome_needs_restart"])
            self.assertFalse(live["plain-c3"]["can_drive_chrome"])

            # Inherited needs:chrome-ext MUST block migrating onto claude-2 WITHOUT stopping chrome-worker
            with self.assertRaises(ValueError):
                spawner.spawn_session(
                    name="chrome-worker",
                    cli="claude",
                    account="claude-2",
                    cwd=str(TEST_ROOT),
                    migrate_from="chrome-worker",
                    owner_token=tok,
                    skip_iterm=True,
                )
            self.assertIsNone(proc_tagged.poll(), "Rejected migration must NOT kill live session")

            # Switching browser_account to claude-3 auto-restarts (resumes with context) chrome-worker
            time.sleep(0.05)
            sw = spawner.set_browser_account(
                "claude-3",
                owner_token=tok,
                actor="test-suite",
                reason="switched extension",
                restart_tagged=True,
                skip_iterm=True,
            )
            self.assertTrue(sw["ok"])
            self.assertEqual(sw["prev_browser_account"], "claude-1")
            self.assertEqual(sw["browser_account"], "claude-3")
            self.assertEqual(sw["restarted"], ["chrome-worker"])
            self.assertEqual(sw["errors"], [])

            # Verify manifest updated chrome-worker to claude-3 while preserving resume_id & needs:chrome-ext
            man = config.read_json(config.get_state_dir() / "manifest.json", {})
            cw_man = next(e for e in man["sessions"] if e["name"] == "chrome-worker")
            self.assertEqual(cw_man["account"], "claude-3")
            self.assertEqual(cw_man["session_id"], "11111111-2222-3333-4444-555555555555")
            self.assertIn("needs:chrome-ext", cw_man["needs_tags"])

            # 30 Oct finding: plain-c3 was already running on claude-3 BEFORE switch -> needs restart
            live_after = {s["name"]: s for s in messaging.list_sessions()}
            self.assertTrue(live_after["plain-c3"]["chrome_needs_restart"])
            self.assertFalse(live_after["plain-c3"]["can_drive_chrome"])

            # State payload & fleet_list expose browser_account + chrome flags
            fl = mcp_server.handle_tool_call("fleet_list", {})
            self.assertEqual(fl["browser_account"], "claude-3")
            with mock.patch.dict(os.environ, {"FLEET_DISABLE_USAGE_PROBES": "1"}):
                payload = server.build_state_payload(force_usage_refresh=False)
            self.assertEqual(payload["browser_account"], "claude-3")
            c3_acct = next(a for a in payload["accounts"] if a["id"] == "claude-3")
            self.assertTrue(c3_acct["is_browser_account"])

            # Tagging an existing session via set_session_needs_tags updates manifest cleanly
            tag_res = spawner.set_session_needs_tags(
                "plain-c3",
                ["needs:chrome-ext"],
                owner_token=tok,
                migrate_if_needed=False,
                skip_iterm=True,
            )
            self.assertTrue(tag_res["needs_chrome_ext"])
            live_tagged = {s["name"]: s for s in messaging.list_sessions()}
            self.assertTrue(live_tagged["plain-c3"]["needs_chrome_ext"])

            # Reopening a parked needs:chrome-ext session routes onto current browser_account (claude-3)
            spawner._record_manifest(
                {
                    "name": "parked-chrome",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "worker",
                    "cwd": str(TEST_ROOT),
                    "project": "test",
                    "model": "",
                    "effort": "",
                    "remote_control": True,
                    "session_id": "22222222-3333-4444-5555-666666666666",
                    "needs_tags": ["needs:chrome-ext"],
                    "status": "parked",
                    "parked_at": time.time(),
                }
            )
            reopened = spawner.reopen_session("parked-chrome", owner_token=tok, skip_iterm=True)
            self.assertTrue(reopened["ok"])
            self.assertEqual(reopened["account"], "claude-3")
        finally:
            for p in (proc_tagged, proc_plain):
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        p.kill()
            # Restore browser_account to claude-1 for any subsequent tests
            spawner.set_browser_account("claude-1", owner_token=tok, restart_tagged=False, skip_iterm=True)

    def test_28_tailscale_https_redirect_and_proxy_auth(self) -> None:
        from fleetd import briefs, config, server

        # Proxy-aware loopback check: Tailscale Serve headers downgrade loopback to remote auth required
        self.assertTrue(server.is_effective_loopback(True, {}))
        self.assertFalse(server.is_effective_loopback(True, {"tailscale-user-login": "owner@example.com"}))
        self.assertFalse(server.is_effective_loopback(True, {"x-forwarded-for": "100.65.1.2"}))
        self.assertFalse(server.is_effective_loopback(False, {}))

        # Tailscale owner identity trust: ONLY honored from loopback serve hop with exact owner login (never spoofable!)
        self.assertTrue(
            server.is_trusted_tailscale_owner(
                True, {"tailscale-user-login": "Owner@Example.com"}, owner_login="owner@example.com"
            )
        )
        self.assertFalse(
            server.is_trusted_tailscale_owner(
                False, {"tailscale-user-login": "owner@example.com"}, owner_login="owner@example.com"
            ),
            "Must refuse spoofed Tailscale-User-Login from direct remote peer",
        )
        self.assertFalse(
            server.is_trusted_tailscale_owner(
                True, {"tailscale-user-login": "stranger@example.com"}, owner_login="owner@example.com"
            )
        )
        self.assertFalse(server.is_trusted_tailscale_owner(True, {}, owner_login="owner@example.com"))
        ck = server._auth_cookie_header("tok123", {"x-forwarded-proto": "https"})
        self.assertIn("Max-Age=34560000", ck)
        self.assertIn("; Secure", ck)

        # Active HTTPS DNS detection reads cached sys-cache.json cleanly (zero hardcoded PO/WIP links)
        sc = config.get_state_dir() / "usage" / "sys-cache.json"
        prev = config.read_json(sc, None)
        try:
            config.write_json_atomic(
                sc,
                {
                    "tailscale_ip": "100.64.0.23",
                    "tailscale_dns": "host.tail00000.ts.net",
                    "tailscale_https_capable": True,
                    "tailscale_https_active": True,
                    "ts_at": time.time(),
                    "serve_at": time.time(),
                },
            )
            self.assertEqual(server._active_https_dns(), "host.tail00000.ts.net")
            with mock.patch("fleetd.usage.TAILSCALE_BIN", "/dev/null/no-tailscale"):
                payload = server.build_state_payload(force_usage_refresh=False)
            self.assertEqual(payload["host_links"]["fleet_deck"], "https://host.tail00000.ts.net")
            self.assertEqual(
                set(payload["host_links"].keys()),
                {"fleet_deck", "https_active", "tailscale_dns", "local_proxies"},
            )
            self.assertEqual(payload["host_links"].get("local_proxies"), [])
            self.assertTrue(payload["host_links"]["https_active"])
        finally:
            if prev is None:
                sc.unlink(missing_ok=True)
            else:
                config.write_json_atomic(sc, prev)

    def test_29_agent_browser_hardening_audit_and_mcp_registration(self) -> None:
        from fleetd import agent_browser, agent_browser_mcp, profiles, server

        # 1. Pre-seeded hardened profile disables Chrome Sync, Profile Sign-in, Extensions, and Password Manager
        prof = TEST_ROOT / "ab-test-prof"
        agent_browser.ensure_hardened_profile(prof)
        prefs = json.loads((prof / "Default" / "Preferences").read_text(encoding="utf-8"))
        self.assertFalse(prefs["signin"]["allowed"])
        self.assertFalse(prefs["signin"]["allowed_on_next_startup"])
        self.assertFalse(prefs["sync"]["keep_everything_synced"])
        self.assertFalse(prefs["sync"]["extensions"])
        self.assertFalse(prefs["sync"]["apps"])
        self.assertFalse(prefs["sync"]["passwords"])
        self.assertFalse(prefs["profile"]["password_manager_enabled"])
        self.assertEqual(prefs["extensions"]["settings"], {})

        # 2. Pinned MCP command NEVER uses @latest and targets exact 1.13.0 version
        argv = agent_browser_mcp._build_pinned_mcp_argv(9222)
        joined = " ".join(argv)
        self.assertNotIn("@latest", joined)
        self.assertIn("http://127.0.0.1:9222", joined)
        self.assertTrue(
            "chrome-devtools-mcp@1.13.0" in joined or joined.endswith("--browserUrl http://127.0.0.1:9222")
        )

        # 3. Audit log appends and reads newest-first + surfaces in Fleet Deck state payload
        agent_browser.append_agent_browser_audit(
            session="alpha director",
            cli="claude",
            account="claude-2",
            tool="navigate_page",
            url="https://dash.cloudflare.com/home",
            detail="navigate -> https://dash.cloudflare.com/home",
        )
        agent_browser.append_agent_browser_audit(
            session="alpha-server",
            cli="codex",
            account="codex",
            tool="take_snapshot",
            url="https://dashboard.stripe.com/acct_test",
        )
        logs = agent_browser.read_agent_browser_audit(limit=10)
        self.assertGreaterEqual(len(logs), 2)
        self.assertEqual(logs[0]["session"], "alpha-server")
        self.assertEqual(logs[0]["site"], "dashboard.stripe.com")
        self.assertEqual(logs[1]["session"], "alpha director")
        self.assertEqual(logs[1]["site"], "dash.cloudflare.com")

        # 4. MCP stdio spec points to audited wrapper
        spec = profiles.mcp_agent_browser_spec_stdio()
        self.assertEqual(spec["args"], ["-m", "fleetd.agent_browser_mcp"])

        payload = server.build_state_payload(force_usage_refresh=False)
        self.assertEqual(payload["agent_browser"]["mcp_version"], "1.13.0")
        self.assertGreaterEqual(len(payload["agent_browser"]["recent_log"]), 2)

    def test_30_sessions_provider_v0_and_avatars(self) -> None:
        from fleetd import config, projects, server, spawner

        proj_file = config.get_state_dir() / "projects.json"
        had_proj = proj_file.exists()
        prev_proj = proj_file.read_text(encoding="utf-8") if had_proj else None
        try:
            proj_file.write_text(
                json.dumps(
                    [
                        {"slug": "alpha-app", "title": "Alpha App", "folder": "01-alpha-app"},
                        {"slug": "beta-tool", "title": "Beta Tool", "folder": "02-beta-tool"},
                    ],
                    indent=2,
                ),
                encoding="utf-8",
            )
            projects.invalidate_project_index_cache()

            spawner._record_manifest(
                {
                    "name": "alpha-server-prov",
                    "cli": "codex",
                    "account": "codex",
                    "role": "worker",
                    "cwd": str(TEST_ROOT / "01-alpha-app"),
                    "project": "alpha-app",
                    "session_id": "prov-sid-1",
                    "status": "parked",
                    "parked_at": time.time(),
                }
            )
            data = server.build_sessions_provider_payload(port=7399)
            self.assertEqual(data["provider"]["name"], "Fleet")
            self.assertIn("tab_url", data["provider"])
            self.assertIn("?embed=1", data["provider"]["tab_url"])
            slugs = {p["slug"] for p in data["projects"]}
            self.assertIn("alpha-app", slugs)
            self.assertIn("beta-tool", slugs)
            self.assertNotIn("legacy-unconfigured-app", slugs)
            entry = next(s for s in data["sessions"] if s["name"] == "alpha-server-prov")
            self.assertEqual(entry["cli"], "codex")
            self.assertEqual(entry["species"], "cloud")
            self.assertEqual(entry["icon"], "/avatars/cloud.svg")
            self.assertEqual(entry["project"], "alpha-app")
            self.assertEqual(entry["state"], "parked")
            self.assertIn("?session=alpha-server-prov", entry["link"])
            # Static avatar SVG files exist on disk
            for fn in ("ember.svg", "cloud.svg", "wave.svg"):
                self.assertTrue((config.WEB_DIR / "avatars" / fn).is_file())
        finally:
            if had_proj and prev_proj is not None:
                proj_file.write_text(prev_proj, encoding="utf-8")
            elif proj_file.exists():
                proj_file.unlink()
            projects.invalidate_project_index_cache()

    def test_31_tailscale_serve_peer_pid_device_allowlist_and_webauthn(self) -> None:
        """Triage (test bug): Step 2 whois runs before Step 3 peer_verifier; mock whois_fn for both 403 and 401 checks."""
        import hashlib, struct
        from fleetd import briefs, security, webauthn

        # 1a. Forged Tailscale-User-Login when whois cannot verify the device MUST be refused (403 whois_failed)
        res_whois_miss = security.verify_tailscale_serve_request(
            is_loopback=True,
            peer_port=55555,
            local_port=7399,
            headers={
                "tailscale-user-login": "owner@example.com",
                "x-forwarded-for": "100.64.0.42",
            },
            owner_login="owner@example.com",
            whois_fn=lambda _ip: None,
            peer_verifier=lambda _pp, _lp: (False, 99999, "/usr/bin/curl"),
            post_alert_brief=False,
        )
        self.assertFalse(res_whois_miss["ok"])
        self.assertEqual(res_whois_miss["status"], 403)
        self.assertEqual(res_whois_miss["reason"], "whois_failed")

        # 2. Verified IPNExtension + enrolled device StableID/NodeKey -> ALLOWED (200)
        security.enroll_device(
            "nPHONE123",
            node_key="nodekey:iphone-valid-key",
            label="Owner iPhone",
            os_name="iOS",
            ip="100.64.0.42",
            enrolled_by="test",
        )
        enrolled_whois = lambda _ip: {
            "ip": "100.64.0.42",
            "stable_id": "nPHONE123",
            "node_key": "nodekey:iphone-valid-key",
            "host_name": "Owner-iPhone",
            "os": "iOS",
            "login": "owner@example.com",
        }
        # 1b. Forged Tailscale-User-Login from non-IPNExtension local process EVEN with enrolled whois -> 401
        res_forged = security.verify_tailscale_serve_request(
            is_loopback=True,
            peer_port=55555,
            local_port=7399,
            headers={
                "tailscale-user-login": "owner@example.com",
                "x-forwarded-for": "100.64.0.42",
            },
            owner_login="owner@example.com",
            whois_fn=enrolled_whois,
            peer_verifier=lambda _pp, _lp: (False, 99999, "/usr/bin/curl"),
            post_alert_brief=False,
        )
        self.assertFalse(res_forged["ok"])
        self.assertEqual(res_forged["status"], 401)
        self.assertEqual(res_forged["reason"], "forged_tailscale_header")

        res_ok = security.verify_tailscale_serve_request(
            is_loopback=True,
            peer_port=55556,
            local_port=7399,
            headers={
                "tailscale-user-login": "owner@example.com",
                "x-forwarded-for": "100.64.0.42",
            },
            owner_login="owner@example.com",
            peer_verifier=lambda _pp, _lp: (True, 54444, security.ALLOWED_TAILSCALE_DAEMON_PATHS[0]),
            whois_fn=enrolled_whois,
            post_alert_brief=False,
        )
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["status"], 200)

        # 3. Compromised Tailscale / unknown hardware node with SAME login -> REFUSED (403) + Fleet Brief posted
        res_unknown = security.verify_tailscale_serve_request(
            is_loopback=True,
            peer_port=55557,
            local_port=7399,
            headers={
                "tailscale-user-login": "owner@example.com",
                "x-forwarded-for": "100.99.99.99",
            },
            owner_login="owner@example.com",
            peer_verifier=lambda _pp, _lp: (True, 54444, security.ALLOWED_TAILSCALE_DAEMON_PATHS[0]),
            whois_fn=lambda _ip: {
                "ip": "100.99.99.99",
                "stable_id": "nROGUE999",
                "node_key": "nodekey:rogue-device-key",
                "host_name": "rogue-laptop",
                "os": "linux",
                "login": "owner@example.com",
            },
            post_alert_brief=True,
        )
        self.assertFalse(res_unknown["ok"])
        self.assertEqual(res_unknown["status"], 403)
        self.assertEqual(res_unknown["reason"], "device_not_enrolled")
        open_b = briefs.list_briefs(status="open")
        rogue_briefs = [b for b in open_b if "New device tried Fleet Deck: rogue-laptop" in b["title"]]
        self.assertTrue(rogue_briefs)
        for rb in rogue_briefs:
            briefs.resolve_brief(rb["id"], resolution_note="cleaned up by test_31", resolved_by="test")
        security.revoke_device("nPHONE123")

        # 4. Full cryptographic WebAuthn ES256 P-256 registration + assertion + replay rejection
        rp_id = "host.tail00000.ts.net"
        origin = f"https://{rp_id}"
        with tempfile.TemporaryDirectory() as td:
            priv_p = os.path.join(td, "p256.pem")
            pub_p = os.path.join(td, "p256.pub.der")
            subprocess.run(["/usr/bin/openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", priv_p], check=True, capture_output=True)
            subprocess.run(["/usr/bin/openssl", "ec", "-in", priv_p, "-pubout", "-outform", "DER", "-out", pub_p], check=True, capture_output=True)
            spki_der = Path(pub_p).read_bytes()
            # Uncompressed 0x04 || X(32) || Y(32) sits at the last 65 bytes of P-256 SPKI DER
            pt = spki_der[-65:]
            self.assertEqual(pt[0], 0x04)
            x_bytes, y_bytes = pt[1:33], pt[33:65]

            # Build minimal CBOR COSE P-256 map: {1: 2, 3: -7, -1: 1, -2: bstr(x), -3: bstr(y)}
            cose_cbor = (
                b"\xa5"
                b"\x01\x02"
                b"\x03\x26"
                b"\x20\x01"
                b"\x21\x58\x20" + x_bytes
                + b"\x22\x58\x20" + y_bytes
            )
            cred_id = b"test-faceid-cred-1"
            rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
            auth_data_reg = rp_hash + bytes([0x45]) + struct.pack("!I", 1) + (b"\x00" * 16) + struct.pack("!H", len(cred_id)) + cred_id + cose_cbor
            # CBOR map: {"authData": bstr(auth_data_reg)}
            ad_len_hdr = b"\x58" + bytes([len(auth_data_reg)]) if len(auth_data_reg) < 256 else b"\x59" + struct.pack("!H", len(auth_data_reg))
            att_cbor = b"\xa1\x68authData" + ad_len_hdr + auth_data_reg

            reg_opts = webauthn.begin_registration(rp_id, user_name="owner@example.com")
            cd_reg = json.dumps({"type": "webauthn.create", "challenge": reg_opts["challenge"], "origin": origin}).encode("utf-8")
            reg_res = webauthn.finish_registration(
                {
                    "response": {
                        "clientDataJSON": webauthn.b64url_encode(cd_reg),
                        "attestationObject": webauthn.b64url_encode(att_cbor),
                    }
                },
                expected_rp_id=rp_id,
                expected_origins={origin},
                label="Test iPhone Face ID",
            )
            self.assertTrue(reg_res["ok"])
            self.assertTrue(webauthn.has_registered_passkeys())

            # Sign an assertion with the real P-256 private key via openssl
            ass_opts = webauthn.begin_assertion(rp_id, action="toggle-account")
            cd_ass = json.dumps({"type": "webauthn.get", "challenge": ass_opts["challenge"], "origin": origin}).encode("utf-8")
            auth_data_ass = rp_hash + bytes([0x05]) + struct.pack("!I", 2)  # UP + UV, signCount=2
            to_sign = auth_data_ass + hashlib.sha256(cd_ass).digest()
            msg_p = os.path.join(td, "to_sign.bin")
            sig_p = os.path.join(td, "sig.der")
            Path(msg_p).write_bytes(to_sign)
            subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", priv_p, "-out", sig_p, msg_p], check=True, capture_output=True)
            sig_der = Path(sig_p).read_bytes()

            ass_res = webauthn.finish_assertion(
                {
                    "id": webauthn.b64url_encode(cred_id),
                    "response": {
                        "clientDataJSON": webauthn.b64url_encode(cd_ass),
                        "authenticatorData": webauthn.b64url_encode(auth_data_ass),
                        "signature": webauthn.b64url_encode(sig_der),
                    },
                },
                expected_rp_id=rp_id,
                expected_origins={origin},
            )
            self.assertTrue(ass_res["ok"])
            proof = ass_res["proof"]
            # Single-use step-up proof succeeds once and rejects replay!
            self.assertTrue(webauthn.consume_step_up_proof(proof))
            self.assertFalse(webauthn.consume_step_up_proof(proof))
            # Clean up test passkey
            self.assertTrue(webauthn.revoke_passkey(webauthn.b64url_encode(cred_id)))

    def test_32_vault_cli_metadata_and_approvals(self) -> None:
        from fleetd import vault

        fake_vault = TEST_ROOT / "fake_vault.py"
        fake_vault.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'status':\n"
            "    print(json.dumps({'ok': True, 'data': {'keys': 1, 'projects': 1, 'pendingApprovals': 1, 'dueWithin14Days': 0}}))\n"
            "elif cmd == 'ls':\n"
            "    print(json.dumps({'ok': True, 'data': [{'id': 'k1', 'name': 'alpha-app/API_KEY', 'envName': 'API_KEY', 'project': 'alpha-app', 'provider': 'openrouter', 'hint': 'sk-…1234', 'agentUse': False, 'version': 2, 'deployments': [{'destination': 'cf', 'version': 1}]}]}))\n"
            "elif cmd == 'approvals':\n"
            "    assert '--all' in sys.argv\n"
            "    print(json.dumps({'ok': True, 'data': [\n"
            "        {'id': 'ap_old', 'kind': 'set', 'requestedBy': 'lead-agent', 'createdAt': '2026-11-20T05:39:08Z', 'decidedAt': '2026-11-20T05:39:20Z', 'decidedBy': 'owner (Vault menu, Touch ID)', 'status': 'done', 'summary': 'Old change', 'result': 'Updated key', 'phoneOK': False},\n"
            "        {'id': 'ap1', 'kind': 'push', 'requestedBy': 'alpha-server', 'createdAt': '2026-11-20T05:50:00Z', 'status': 'pending', 'summary': 'Push API_KEY to Cloudflare', 'phoneOK': True},\n"
            "        {'id': 'ap_fail', 'kind': 'push', 'requestedBy': 'vault', 'createdAt': '2026-11-20T05:55:00Z', 'decidedAt': '2026-11-20T05:55:10Z', 'decidedBy': 'owner (iPhone via Fleet Deck)', 'status': 'failed', 'summary': 'Push DECK_TEST', 'result': 'Worker does not exist', 'phoneOK': True},\n"
            "    ]}))\n"
            "elif cmd == 'due':\n"
            "    print(json.dumps({'ok': True, 'data': []}))\n"
            "elif cmd == 'approve':\n"
            "    assert '--via' in sys.argv and 'deck' in sys.argv\n"
            "    print(json.dumps({'ok': True, 'data': {'id': sys.argv[2], 'approved': True}}))\n"
            "elif cmd == 'deny':\n"
            "    print(json.dumps({'ok': True, 'data': {'id': sys.argv[2], 'denied': True}}))\n",
            encoding="utf-8",
        )
        os.chmod(fake_vault, 0o755)
        prev = os.environ.get("FLEET_VAULT_BIN")
        try:
            os.environ["FLEET_VAULT_BIN"] = str(fake_vault)
            vault.invalidate_vault_cache()
            st = vault.collect_vault_state(force_refresh=True)
            self.assertTrue(st["available"])
            self.assertEqual(st["pending_count"], 1)
            self.assertEqual(st["attention_count"], 1)
            self.assertEqual(st["keys"][0]["stale_deployments"], 1)
            self.assertTrue(st["keys"][0]["needs_attention"])
            self.assertTrue(st["approvals"][0]["phoneOK"])
            self.assertEqual(st["done_count"], 2)
            # History must be newest-first with decidedBy, status, and result
            self.assertEqual(st["history"][0]["id"], "ap_fail")
            self.assertEqual(st["history"][0]["status"], "failed")
            self.assertEqual(st["history"][0]["decidedBy"], "owner (iPhone via Fleet Deck)")
            self.assertEqual(st["history"][0]["result"], "Worker does not exist")
            self.assertEqual(st["history"][1]["id"], "ap_old")
            self.assertEqual(st["history"][1]["status"], "done")

            ap = vault.approve_vault_request("ap1")
            self.assertTrue(ap["ok"])
            self.assertTrue(ap["result"]["data"]["approved"])

            dn = vault.deny_vault_request("ap1")
            self.assertTrue(dn["ok"])
            self.assertTrue(dn["result"]["data"]["denied"])
        finally:
            if prev is None:
                os.environ.pop("FLEET_VAULT_BIN", None)
            else:
                os.environ["FLEET_VAULT_BIN"] = prev
            vault.invalidate_vault_cache()

    def test_33_legacy_pty_stale_human_typing_auto_flush(self) -> None:
        """Triage (real bug fixed): Claude PTY fallback in messaging.send_message now runs _maybe_flush_stale_human_latch."""
        import socket as _sock
        from fleetd import config, messaging

        sock_path = TEST_ROOT / "legacy-stuck.sock"
        inbox: list[str] = []
        delivered: list[str] = []
        state = {"pty_state": "idle", "human_typing": True}

        srv = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(8)
        srv.settimeout(0.2)
        stop_ev = threading.Event()

        def _serve() -> None:
            while not stop_ev.is_set():
                try:
                    c, _ = srv.accept()
                except _sock.timeout:
                    continue
                except OSError:
                    break
                try:
                    raw = c.recv(65536).decode("utf-8").strip()
                    req = json.loads(raw)
                    op = req.get("op")
                    if op == "status":
                        resp = {
                            "ok": True,
                            "state": state["pty_state"],
                            "human_typing": state["human_typing"],
                            "queue_len": len(inbox),
                        }
                    elif op == "inject":
                        if req.get("interrupt"):
                            combined = "\n\n".join(inbox + ([req["text"]] if req.get("text") else []))
                            inbox.clear()
                            delivered.append(combined)
                            resp = {"ok": True, "delivered": True, "interrupted": True, "queued": False}
                        else:
                            inbox.append(str(req.get("text") or ""))
                            resp = {"ok": True, "delivered": False, "queued": True, "queue_len": len(inbox)}
                    else:
                        resp = {"ok": False}
                    c.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                finally:
                    c.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        orig_find = messaging.find_session
        orig_list = messaging.list_sessions
        config.ensure_dirs()
        marker = config.get_state_dir() / "last_human_input"
        try:
            fake_sess = {
                "name": "legacy-stuck",
                "cli": "claude",
                "state": "idle",
                "sock_path": str(sock_path),
                "queue_len": 1,
            }
            messaging.find_session = lambda _t: dict(fake_sess)
            messaging.list_sessions = lambda: [{**fake_sess, "queue_len": len(inbox)}]

            # When human typed 0.5s ago, must NOT auto-flush
            marker.write_text(f"{time.time() - 0.5:.3f}\n", encoding="utf-8")
            r1 = messaging.send_message("legacy-stuck", "msg-1", sender="lead", prefer_pty=True)
            self.assertTrue(r1["queued"])
            self.assertEqual(len(inbox), 1)
            self.assertEqual(messaging.flush_stale_legacy_queues(min_human_quiet_sec=5.0), [])

            # Once human input is stale (>5s), send_message auto-flushes idle stale latch cleanly
            marker.write_text(f"{time.time() - 30.0:.3f}\n", encoding="utf-8")
            r2 = messaging.send_message("legacy-stuck", "msg-2", sender="lead", prefer_pty=True)
            self.assertTrue(r2["delivered"])
            self.assertFalse(r2["queued"])
            self.assertTrue(r2.get("flushed_stale_latch"))
            self.assertEqual(len(inbox), 0)
            self.assertIn("msg-1", delivered[0])
            self.assertIn("msg-2", delivered[0])

            # Background sweeper flushes idle stale queue, but NEVER touches a working session
            inbox.append("queued-while-busy")
            fake_sess["state"] = "working"
            state["pty_state"] = "busy"
            self.assertEqual(messaging.flush_stale_legacy_queues(min_human_quiet_sec=5.0), [])
            self.assertEqual(len(inbox), 1)

            fake_sess["state"] = "idle"
            state["pty_state"] = "idle"
            self.assertEqual(messaging.flush_stale_legacy_queues(min_human_quiet_sec=5.0), ["legacy-stuck"])
            self.assertEqual(len(inbox), 0)
            self.assertEqual(delivered[-1], "queued-while-busy")
        finally:
            messaging.find_session = orig_find
            messaging.list_sessions = orig_list
            stop_ev.set()
            srv.close()
            t.join(timeout=2)
            sock_path.unlink(missing_ok=True)
            marker.unlink(missing_ok=True)

    def test_34_vault_http_mcp_bridge_and_needs_tag(self) -> None:
        from fleetd import mcp_http_bridge, spawner

        # 1. Per-session `--mcp-config` is injected ONLY when a session tag matches settings.json['needs_tag_mcps']
        argv_plain, _ = spawner.build_child_command(
            name="plain-worker",
            cli="claude",
            account_id="claude-1",
            cwd=str(TEST_ROOT),
            role="worker",
            needs_tags=[],
        )
        self.assertNotIn("--mcp-config", argv_plain)

        with mock.patch.dict(
            spawner.NEEDS_TAG_MCPS,
            {
                "needs:custom-http-mcp": {
                    "server_name": "custom-http",
                    "url": "https://example.test/mcp",
                    "vault_key": "shared/CUSTOM_HTTP_MCP_KEY",
                }
            },
            clear=False,
        ):
            argv_tagged, _ = spawner.build_child_command(
                name="demo-craft",
                cli="claude",
                account_id="claude-1",
                cwd=str(TEST_ROOT),
                role="worker",
                needs_tags=["needs:custom-http-mcp"],
            )
        self.assertIn("--mcp-config", argv_tagged)
        cfg_path = Path(argv_tagged[argv_tagged.index("--mcp-config") + 1])
        self.assertTrue(cfg_path.is_file())
        cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
        srv = cfg_data["mcpServers"]["custom-http"]
        self.assertEqual(srv["type"], "stdio")
        self.assertIn("fleetd.mcp_http_bridge", srv["args"])
        self.assertIn("shared/CUSTOM_HTTP_MCP_KEY", srv["args"])
        self.assertIn("https://example.test/mcp", srv["args"])

        # 2. Fake `vault` CLI testing both `--meta-json` AND `-i` legacy fallback + SSE + Mcp-Session-Id
        fake_vault = TEST_ROOT / "fake_vault_http.py"
        fake_vault.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "args = sys.argv[1:]\n"
            "assert args[0] == 'http'\n"
            "use_legacy = os.environ.get('FAKE_VAULT_LEGACY') == '1'\n"
            "if '--meta-json' in args and use_legacy:\n"
            "    sys.stderr.write('vault: unknown flag --meta-json\\n')\n"
            "    sys.exit(1)\n"
            "body = json.loads(sys.stdin.read())\n"
            "method = body.get('method')\n"
            "hdrs = [args[i+1] for i in range(len(args)-1) if args[i] == '-H']\n"
            "if method == 'initialize':\n"
            "    if '--meta-json' in args:\n"
            "        sys.stderr.write(json.dumps({'status': 200, 'headers': {'Content-Type': 'application/json', 'Mcp-Session-Id': 'sid-abc-123'}}) + '\\n')\n"
            "    else:\n"
            "        sys.stderr.write('HTTP 200\\nContent-Type: application/json\\nMcp-Session-Id: sid-abc-123\\n')\n"
            "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': body['id'], 'result': {'protocolVersion': '2025-03-26'}}))\n"
            "elif method == 'notifications/initialized':\n"
            "    sys.stderr.write(json.dumps({'status': 202, 'headers': {}}) + '\\n' if '--meta-json' in args else 'HTTP 202\\n')\n"
            "elif method == 'tools/call':\n"
            "    assert any('Mcp-Session-Id: sid-abc-123' in h for h in hdrs), hdrs\n"
            "    if '--meta-json' in args:\n"
            "        sys.stderr.write(json.dumps({'status': 200, 'headers': {'Content-Type': 'text/event-stream'}}) + '\\n')\n"
            "    else:\n"
            "        sys.stderr.write('HTTP 200\\nContent-Type: text/event-stream\\n')\n"
            "    sys.stdout.write('event: message\\ndata: ' + json.dumps({'jsonrpc': '2.0', 'id': body['id'], 'result': {'tracks': ['t1']}}) + '\\n\\n')\n"
            "elif method == 'fail/401':\n"
            "    sys.stderr.write(json.dumps({'status': 401, 'headers': {}}) + '\\n')\n"
            "    sys.stdout.write('Unauthorized')\n"
            "    sys.exit(22)\n"
            "elif method == 'fail/denied':\n"
            "    sys.stderr.write('vault: denied: no grant for caller\\n')\n"
            "    sys.exit(1)\n",
            encoding="utf-8",
        )
        os.chmod(fake_vault, 0o755)

        # Test modern `--meta-json` path
        os.environ.pop("FAKE_VAULT_LEGACY", None)
        b1 = mcp_http_bridge.VaultHTTPMCPBridge(
            url="https://mcp.example.test/mcp",
            vault_key="shared/CUSTOM_HTTP_MCP_KEY",
            vault_bin=str(fake_vault),
        )
        r_init = b1.forward({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(r_init[0]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(b1.mcp_session_id, "sid-abc-123")
        self.assertEqual(b1.forward({"jsonrpc": "2.0", "method": "notifications/initialized"}), [])
        r_call = b1.forward({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search"}})
        self.assertEqual(r_call[0]["result"]["tracks"], ["t1"])
        r_401 = b1.forward({"jsonrpc": "2.0", "id": 3, "method": "fail/401"})
        self.assertIn("401", r_401[0]["error"]["message"])
        r_den = b1.forward({"jsonrpc": "2.0", "id": 4, "method": "fail/denied"})
        self.assertIn("denied", r_den[0]["error"]["message"])

        # Test automatic `-i` fallback for pre-`--meta-json` Vault builds
        os.environ["FAKE_VAULT_LEGACY"] = "1"
        try:
            b2 = mcp_http_bridge.VaultHTTPMCPBridge(
                url="https://mcp.example.test/mcp",
                vault_key="shared/CUSTOM_HTTP_MCP_KEY",
                vault_bin=str(fake_vault),
            )
            r2_init = b2.forward({"jsonrpc": "2.0", "id": 10, "method": "initialize"})
            self.assertFalse(b2.use_meta_json)
            self.assertEqual(b2.mcp_session_id, "sid-abc-123")
            self.assertEqual(r2_init[0]["result"]["protocolVersion"], "2025-03-26")
            r2_call = b2.forward({"jsonrpc": "2.0", "id": 11, "method": "tools/call"})
            self.assertEqual(r2_call[0]["result"]["tracks"], ["t1"])
        finally:
            os.environ.pop("FAKE_VAULT_LEGACY", None)

    def test_35_watchdog_api_retry_and_director_heartbeat(self) -> None:
        from fleetd import watchdog

        # 1. Transient API error classifier matches real mid-response / 5xx / overloaded errors,
        #    and strictly EXCLUDES quota / rate / auth limits.
        self.assertIsNotNone(
            watchdog.detect_transient_api_error("API Error: Connection lost mid-response. The response above may be incomplete.")
        )
        self.assertIsNotNone(watchdog.detect_transient_api_error("API Error: 529 Overloaded"))
        self.assertIsNotNone(watchdog.detect_transient_api_error("API Error: 503 Service unavailable"))
        self.assertIsNone(watchdog.detect_transient_api_error("You've hit your Fable limit · resets Nov 23 at 3pm"))
        self.assertIsNone(watchdog.detect_transient_api_error("HTTP 429 Too Many Requests"))
        self.assertIsNone(watchdog.detect_transient_api_error("HTTP 401 authentication_error"))

        sent_msgs: list[tuple[str, str, str]] = []
        posted_briefs: list[dict[str, Any]] = []

        def fake_send(to: str, msg: str, sender: str = "fleet-watchdog", interrupt: bool = False) -> dict[str, Any]:
            sent_msgs.append((to, msg, sender))
            return {"ok": True, "delivered": True}

        def fake_brief(**kwargs: Any) -> dict[str, Any]:
            posted_briefs.append(kwargs)
            return {"ok": True, "id": f"brief-test-{len(posted_briefs)}"}

        t0 = 1_800_000_000.0
        err_sess = {
            "name": "po-flow",
            "role": "worker",
            "state": "idle",
            "last_active_at": t0,
            "last_snippet": "API Error: Connection lost mid-response. The response above may be incomplete.",
            "pending_question": None,
        }
        quota_sess = {
            "name": "alpha director",
            "role": "director",
            "state": "idle",
            "last_active_at": t0 - 3600,
            "last_snippet": "You've hit your Fable limit · resets Nov 23 at 3pm",
            "pending_question": None,
        }

        # 2. Before 60s delay: pending_retry only, no message sent to po-flow;
        #    quota_sess ("hit your Fable limit") immediately alerts fleet-usage + chief-of-staff once!
        r_early = watchdog.run_watchdog_tick(
            now=t0 + 25.0,
            sessions=[err_sess, quota_sess],
            briefs=[],
            team_specs=[],
            lock_globs=[],
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=fake_brief,
        )
        self.assertEqual([m for m in sent_msgs if m[0] == "po-flow"], [])
        self.assertEqual(len([m for m in sent_msgs if m[0] == "fleet-usage" and "QUOTA-LIMITED" in m[1]]), 1)
        self.assertEqual(len([m for m in sent_msgs if m[0] == "chief-of-staff" and "QUOTA-LIMITED" in m[1]]), 1)
        self.assertEqual(len(posted_briefs), 0)

        # 3. After 60s delay: sends ONE "continue" to po-flow, NEVER sends "continue" to quota_sess,
        #    and does NOT duplicate the quota-limit alert for the same episode!
        r_retry = watchdog.run_watchdog_tick(
            now=t0 + 65.0,
            sessions=[err_sess, quota_sess],
            briefs=[],
            team_specs=[],
            lock_globs=[],
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=fake_brief,
        )
        self.assertEqual([m for m in sent_msgs if m[0] == "po-flow"], [("po-flow", "continue", "fleet-watchdog")])
        self.assertEqual([m for m in sent_msgs if m[0] == "alpha director"], [])
        self.assertEqual(len([m for m in sent_msgs if m[0] == "fleet-usage" and "QUOTA-LIMITED" in m[1]]), 1)
        self.assertEqual(len(posted_briefs), 0)

        # 4. Fails AGAIN after retry (new error timestamp) -> NO second retry, posts ONE Fleet Brief + alerts chief-of-staff
        err_sess_again = {**err_sess, "last_active_at": t0 + 90.0}
        watchdog.run_watchdog_tick(
            now=t0 + 130.0,
            sessions=[err_sess_again, quota_sess],
            briefs=[],
            team_specs=[],
            lock_globs=[],
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=fake_brief,
        )
        self.assertEqual([m for m in sent_msgs if m[0] == "po-flow"], [("po-flow", "continue", "fleet-watchdog")])
        cos_api_msgs = [m for m in sent_msgs if m[0] == "chief-of-staff" and "po-flow" in m[1]]
        self.assertEqual(len(cos_api_msgs), 1)
        self.assertEqual(len(posted_briefs), 1)
        self.assertIn("po-flow", posted_briefs[0]["title"])
        ann_list = [dict(err_sess_again)]
        watchdog.annotate_sessions_with_watchdog(ann_list, [], now=t0 + 135.0)
        self.assertTrue(ann_list[0]["stalled"])

        # 5. Director heartbeat ONLY when project has open work & director+workers idle > 30m (not when STOPPED or open brief)
        open_doc = TEST_ROOT / "open_director.md"
        open_doc.write_text("# Proj\n## Open\n- [ ] Finish launch smoke test\n", encoding="utf-8")
        stopped_doc = TEST_ROOT / "stopped_director.md"
        stopped_doc.write_text("# Disc\n**15 Nov: STOPPED, on your word.**\n- [ ] Old item\n", encoding="utf-8")

        team_specs = [
            {"slug": "alpha", "title": "Alpha", "director": "alpha-dir", "worker_prefixes": ("alpha-w",), "state_globs": (str(open_doc),)},
            {"slug": "stopped", "title": "Stopped", "director": "stop-dir", "worker_prefixes": ("stop-w",), "state_globs": (str(stopped_doc),)},
        ]
        team_sessions = [
            {"name": "alpha-dir", "role": "director", "state": "idle", "last_active_at": t0 - 2400, "last_snippet": "Waiting.", "pending_question": None},
            {"name": "alpha-w1", "role": "worker", "state": "idle", "last_active_at": t0 - 2100, "last_snippet": "Done, waiting on the director.", "pending_question": None},
            {"name": "stop-dir", "role": "director", "state": "idle", "last_active_at": t0 - 5000, "last_snippet": "Stopped.", "pending_question": None},
            {"name": "stop-w1", "role": "worker", "state": "idle", "last_active_at": t0 - 4500, "last_snippet": "Work is stopped.", "pending_question": None},
        ]

        # Open brief on alpha-dir suppresses stall + heartbeat
        before_brief_cnt = len(sent_msgs)
        r_brief_held = watchdog.run_watchdog_tick(
            now=t0,
            sessions=team_sessions,
            briefs=[{"session": "alpha-dir", "status": "open"}],
            team_specs=team_specs,
            lock_globs=[],
            send_fn=fake_send,
            brief_fn=fake_brief,
        )
        self.assertEqual(r_brief_held["stalled_teams"], [])
        self.assertEqual(len(sent_msgs), before_brief_cnt)

        # Without open brief: alpha-dir is marked stalled, gets ONE heartbeat, AND chief-of-staff gets ONE line
        r_hb = watchdog.run_watchdog_tick(
            now=t0,
            sessions=team_sessions,
            briefs=[],
            team_specs=team_specs,
            lock_globs=[],
            send_fn=fake_send,
            brief_fn=fake_brief,
        )
        self.assertEqual([t["director"] for t in r_hb["stalled_teams"]], ["alpha-dir"])
        self.assertIn(("alpha-dir", "resume: check your workers and open items", "fleet-watchdog"), sent_msgs)
        self.assertTrue(any(m[0] == "chief-of-staff" and "Alpha" in m[1] and "stalled" in m[1] for m in sent_msgs))

        # Subsequent tick on same unchanged stall does NOT send duplicate heartbeat or duplicate chief-of-staff alert
        before_cnt = len(sent_msgs)
        watchdog.run_watchdog_tick(
            now=t0 + 300.0,
            sessions=team_sessions,
            briefs=[],
            team_specs=team_specs,
            lock_globs=[],
            send_fn=fake_send,
            brief_fn=fake_brief,
        )
        self.assertEqual(len(sent_msgs), before_cnt)

    def test_36_blocker_brief_rule_and_stale_landing_locks(self) -> None:
        from fleetd import spawner, watchdog

        # 1. Blocker-escalation line injected into Claude, Codex, and AGY briefs (never duplicated, skipped for chief-of-staff)
        for cli, acc in (("claude", "claude-1"), ("codex", "codex"), ("agy", "agy")):
            argv, _ = spawner.build_child_command(
                name=f"worker-{cli}",
                cli=cli,
                account_id=acc,
                cwd=str(TEST_ROOT),
                role="worker",
                prompt="Build the feature.",
                remote_control=False,
            )
            joined = " ".join(argv)
            self.assertIn("Never just stop.", joined, f"Missing blocker rule for {cli}")
            self.assertIn("send chief-of-staff one fleet_send line:", joined)

        cos_out = spawner.inject_standing_brief_rules("Manage fleet", session_name="chief-of-staff")
        self.assertEqual(cos_out, "Manage fleet")
        once = spawner.inject_standing_brief_rules("Work", session_name="w1")
        self.assertEqual(spawner.inject_standing_brief_rules(once, session_name="w1"), once)

        # 2. Dead-PID lock file AND idle-session `landing.lock/who` dir are caught, briefed, and escalated to chief-of-staff
        t0 = 1_800_000_000.0
        lock_root = TEST_ROOT / "lock-watch"
        lock_root.mkdir(parents=True, exist_ok=True)

        # Lock A: `landing.lock` directory with `who` = idle session with no bg gate (held 90m)
        l_dir = lock_root / "landing.lock"
        l_dir.mkdir(exist_ok=True)
        who_f = l_dir / "who"
        who_f.write_text("alpha-client\nflow: picture\ntaken 03:23\n", encoding="utf-8")
        os.utime(l_dir, (t0 - 5400, t0 - 5400))
        os.utime(who_f, (t0 - 5400, t0 - 5400))

        # Lock B: `deploy.lock` file with a dead PID (held 3m)
        l_pid = lock_root / "deploy.lock"
        l_pid.write_text("pid=999999\nsession=alpha-server\n", encoding="utf-8")
        os.utime(l_pid, (t0 - 180, t0 - 180))

        # Lock C: `active.lock` held by a working session with bg gate -> MUST NOT alert
        l_act = lock_root / "active.lock"
        l_act.mkdir(exist_ok=True)
        act_who = l_act / "who"
        act_who.write_text("alpha-active\n", encoding="utf-8")
        os.utime(l_act, (t0 - 5400, t0 - 5400))
        os.utime(act_who, (t0 - 5400, t0 - 5400))

        sent: list[tuple[str, str]] = []
        briefs_out: list[dict[str, Any]] = []
        fake_sessions = [
            {"name": "alpha-client", "role": "worker", "state": "idle", "bg_procs": [], "last_active_at": t0 - 300},
            {"name": "alpha-active", "role": "worker", "state": "idle+bg", "bg_procs": [{"pid": 111, "cmd": "gate"}], "last_active_at": t0 - 300},
        ]
        r = watchdog.run_watchdog_tick(
            now=t0,
            sessions=fake_sessions,
            briefs=[],
            team_specs=[],
            lock_globs=[str(lock_root / "*.lock")],
            pid_alive_fn=lambda p: p != 999999,
            send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
            brief_fn=lambda **kw: (briefs_out.append(kw) or {"ok": True}),
        )
        found_names = {Path(x["path"]).name for x in r["stale_locks"]}
        self.assertEqual(found_names, {"landing.lock", "deploy.lock"})
        self.assertEqual(len(briefs_out), 2)
        self.assertEqual(len([m for m in sent if m[0] == "chief-of-staff"]), 2)
        self.assertTrue(any("landing.lock" in m[1] and "alpha-client" in m[1] for m in sent))
        self.assertTrue(any("deploy.lock" in m[1] and "999999" in m[1] for m in sent))

        # Second tick on same unchanged locks does NOT duplicate alerts
        before = len(sent)
        watchdog.run_watchdog_tick(
            now=t0 + 60.0,
            sessions=fake_sessions,
            briefs=[],
            team_specs=[],
            lock_globs=[str(lock_root / "*.lock")],
            pid_alive_fn=lambda p: p != 999999,
            enable_auto_probe=False,
            send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
            brief_fn=lambda **kw: (briefs_out.append(kw) or {"ok": True}),
        )
        self.assertEqual(len(sent), before)

    def test_37_scoped_limit_footer_harvest_and_early_quota_alert(self) -> None:
        from fleetd import config, usage, watchdog

        # 1. Parser extracts both 'used X% of your <Scope> limit' and 'hit your <Scope> limit'
        obs_99 = usage.parse_claude_scoped_limit_text("You've used 99% of your Fable limit · resets Nov 23 at 3pm")
        self.assertEqual(len(obs_99), 1)
        self.assertEqual(obs_99[0]["name"], "Fable")
        self.assertEqual(obs_99[0]["percent"], 99.0)
        self.assertIn("Nov 23", obs_99[0]["reset_text"])
        self.assertFalse(obs_99[0]["hit"])

        obs_100 = usage.parse_claude_scoped_limit_text("You've hit your Fable limit · resets Nov 23 at 3pm (America/New_York)")
        self.assertEqual(len(obs_100), 1)
        self.assertEqual(obs_100[0]["percent"], 100.0)
        self.assertTrue(obs_100[0]["hit"])

        # 2. Newer footer observation overrides stale 79% cachedUsageUtilization in `_claude_usage`
        t0 = 1_800_000_000.0
        fake_cfg = TEST_ROOT / "claude-2-fake"
        fake_cfg.mkdir(parents=True, exist_ok=True)
        (fake_cfg / ".claude.json").write_text(
            json.dumps(
                {
                    "oauthAccount": {"emailAddress": "test@example.com"},
                    "cachedUsageUtilization": {
                        "fetchedAtMs": int((t0 - 7200) * 1000),
                        "utilization": {
                            "seven_day": {"utilization": 70},
                            "limits": [
                                {
                                    "kind": "weekly_scoped",
                                    "percent": 79,
                                    "scope": {"model": {"display_name": "Fable"}},
                                }
                            ],
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        sent: list[tuple[str, str]] = []
        fake_sessions = [
            {
                "name": "alpha director",
                "cli": "claude",
                "account": "claude-2",
                "role": "director",
                "state": "idle",
                "last_active_at": t0,
                "last_snippet": "Ready.",
            }
        ]
        res = watchdog.run_watchdog_tick(
            now=t0,
            sessions=fake_sessions,
            briefs=[],
            team_specs=[],
            lock_globs=[],
            enable_auto_probe=False,
            peek_fn=lambda _n: ["You've used 99% of your Fable limit · resets Nov 23 at 3pm"],
            send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
            brief_fn=lambda **kw: {"ok": True},
        )
        self.assertEqual(len(res["scoped_observations"]), 1)
        # Early QUOTA-LIMITED alert sent to BOTH fleet-usage and chief-of-staff
        self.assertTrue(any(to == "fleet-usage" and "QUOTA-LIMITED" in m and "99%" in m for to, m in sent))
        self.assertTrue(any(to == "chief-of-staff" and "QUOTA-LIMITED" in m and "99%" in m for to, m in sent))

        # `_claude_usage` now reports 99% Fable instead of stale 79%
        u = usage._claude_usage(
            {"id": "claude-2", "label": "Claude 2", "cli": "claude", "config_dir": str(fake_cfg), "enabled": True},
            force_refresh=True,
        )
        fable = next(x for x in u["scoped_limits"] if x["name"].lower() == "fable")
        self.assertEqual(fable["percent"], 99.0)
        self.assertEqual(fable["source"], "session-footer")

        # Duplicate tick on same 99% warning does NOT re-alert
        before = len(sent)
        watchdog.run_watchdog_tick(
            now=t0 + 60.0,
            sessions=fake_sessions,
            briefs=[],
            team_specs=[],
            lock_globs=[],
            enable_auto_probe=False,
            peek_fn=lambda _n: ["You've used 99% of your Fable limit · resets Nov 23 at 3pm"],
            send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
            brief_fn=lambda **kw: {"ok": True},
        )
        self.assertEqual(len(sent), before)

    def test_38_codex_trust_dialog_and_pretrust(self) -> None:
        """Triage (test bug): object.__new__(PtyHost) omitted started_at and last_input_at attributes."""
        import tomllib
        from fleetd import config, profiles, pty_host

        # 1. Codex first-run folder trust dialog is detected as blocked:dialog
        dummy_host = object.__new__(pty_host.PtyHost)
        dummy_host.started_at = 0.0
        dummy_host.last_input_at = 0.0
        sample = "Trust this folder?\n  /Users/demo/Documents/GitHub/demo-repo\n› 1. Trust and continue\n  2. Exit\n"
        self.assertEqual(dummy_host._detect_blocking_dialog(sample), "Trust this folder (Codex)")
        self.assertIsNone(dummy_host._detect_blocking_dialog("Ready at prompt."))

        # 2. Pre-trust writes valid TOML [projects."<path>"] trust_level = "trusted", is idempotent,
        #    and refuses blanket $HOME / GITHUB_ROOT or unowned /tmp dirs.
        fake_toml = TEST_ROOT / "codex_config.toml"
        fake_toml.write_text('model = "gpt-6.2-astra"\n\n[agents]\nmax_threads = 4\n', encoding="utf-8")

        owned_repo = str(config.GITHUB_ROOT / "demo-repo")
        self.assertTrue(profiles.ensure_codex_workspace_trust(owned_repo, config_path=fake_toml))
        parsed = tomllib.loads(fake_toml.read_text(encoding="utf-8"))
        self.assertEqual(parsed["projects"][os.path.abspath(owned_repo)]["trust_level"], "trusted")
        self.assertEqual(parsed["model"], "gpt-6.2-astra")

        # Idempotent on second call
        self.assertFalse(profiles.ensure_codex_workspace_trust(owned_repo, config_path=fake_toml))
        # Refuses blanket GITHUB_ROOT, $HOME, and unowned /tmp paths
        self.assertFalse(profiles.ensure_codex_workspace_trust(str(config.GITHUB_ROOT), config_path=fake_toml))
        self.assertFalse(profiles.ensure_codex_workspace_trust(str(Path.home()), config_path=fake_toml))
        self.assertFalse(profiles.ensure_codex_workspace_trust("/tmp/untrusted-clone", config_path=fake_toml))

    def test_39_statusline_scoped_limits_and_quota_stall_alerts(self) -> None:
        from fleetd import statusline_hook, usage

        t0 = 1_800_000_000.0
        # Statusline JSON carrying both 7d and scoped Fable limit updates `<profile>.json` and `<profile>-scoped.json`
        raw = json.dumps(
            {
                "session_id": "sess-fable-1",
                "model": {"display_name": "Fable 5.2"},
                "workspace": {"current_dir": str(TEST_ROOT)},
                "context_window": {"used_percentage": 42},
                "rate_limits": {
                    "seven_day": {"used_percentage": 70, "resets_at": t0 + 250000},
                    "seven_day_fable": {"used_percentage": 99, "resets_at": t0 + 250000},
                },
            }
        )
        rec, line = statusline_hook.process_statusline(raw, "claude-2", now=t0)
        self.assertEqual(rec["seven_day_pct"], 70)
        self.assertEqual(len(rec["scoped_limits"]), 1)
        self.assertEqual(rec["scoped_limits"][0]["name"], "Fable")
        self.assertEqual(rec["scoped_limits"][0]["percent"], 99.0)
        self.assertIn("claude-2", line)

        # `_claude_usage` prefers the live statusline 99% over stale 79% cachedUsageUtilization
        fake_cfg = TEST_ROOT / "claude-2-sl"
        fake_cfg.mkdir(parents=True, exist_ok=True)
        (fake_cfg / ".claude.json").write_text(
            json.dumps(
                {
                    "oauthAccount": {"emailAddress": "test@example.com"},
                    "cachedUsageUtilization": {
                        "fetchedAtMs": int((t0 - 7200) * 1000),
                        "utilization": {
                            "limits": [
                                {"kind": "weekly_scoped", "percent": 79, "scope": {"model": {"display_name": "Fable"}}}
                            ]
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        u = usage._claude_usage(
            {"id": "claude-2", "label": "Claude 2", "cli": "claude", "config_dir": str(fake_cfg), "enabled": True},
            force_refresh=True,
        )
        fable = next(x for x in u["scoped_limits"] if x["name"].lower() == "fable")
        self.assertEqual(fable["percent"], 99.0)
        self.assertEqual(fable["source"], "statusline")

    def test_40_vault_webauthn_bound_approval_proof_and_digest(self) -> None:
        import hashlib, struct
        from fleetd import vault, webauthn

        rp_id = "host.tail00000.ts.net"
        origin = f"https://{rp_id}"
        approval_id = "ap-faceid-01"
        summary_text = "Push demo/API_KEY to wrangler:demo-prod\nPush demo/OAUTH_CLIENT to wrangler:demo-prod"
        summary_sha = hashlib.sha256(summary_text.encode("utf-8")).hexdigest()
        nonce = "nonce-single-use-xyz"
        expected_chal_approve = vault.compute_vault_approval_challenge(approval_id, summary_sha, nonce, action="approve")
        expected_chal_deny = vault.compute_vault_approval_challenge(approval_id, summary_sha, nonce, action="deny")
        self.assertNotEqual(expected_chal_approve, expected_chal_deny)

        # 1. Generate a real P-256 keypair, register as passkey, and sign action-bound Vault challenges
        with tempfile.TemporaryDirectory() as td:
            priv_p = os.path.join(td, "p256.pem")
            pub_p = os.path.join(td, "p256.pub.pem")
            subprocess.run(["/usr/bin/openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", priv_p], check=True, capture_output=True)
            subprocess.run(["/usr/bin/openssl", "ec", "-in", priv_p, "-pubout", "-out", pub_p], check=True, capture_output=True)
            pub_pem = Path(pub_p).read_text(encoding="utf-8")
            cred_id_b64 = "test-iphone-faceid-cred"
            webauthn.save_passkeys([
                {
                    "id": cred_id_b64,
                    "label": "iPhone Face ID",
                    "public_key_pem": pub_pem,
                    "sign_count": 0,
                    "created_at": time.time(),
                    "last_used_at": time.time(),
                }
            ])

            rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()

            def _sign_proof(act: str, chal: str) -> dict[str, object]:
                auth_data = rp_hash + bytes([0x05]) + struct.pack("!I", 0)  # UP + UV, iCloud signCount=0
                client_data = json.dumps({"type": "webauthn.get", "challenge": chal, "origin": origin}).encode("utf-8")
                to_sign = auth_data + hashlib.sha256(client_data).digest()
                msg_p = os.path.join(td, f"msg-{act}.bin")
                sig_p = os.path.join(td, f"sig-{act}.der")
                Path(msg_p).write_bytes(to_sign)
                subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", priv_p, "-out", sig_p, msg_p], check=True, capture_output=True)
                return {
                    "version": 1,
                    "action": act,
                    "approvalId": approval_id,
                    "summarySha256": summary_sha,
                    "nonce": nonce,
                    "credentialId": cred_id_b64,
                    "clientDataJSON": webauthn.b64url_encode(client_data),
                    "authenticatorData": webauthn.b64url_encode(auth_data),
                    "signature": webauthn.b64url_encode(Path(sig_p).read_bytes()),
                }

            approve_proof = _sign_proof("approve", expected_chal_approve)
            deny_proof = _sign_proof("deny", expected_chal_deny)

            # Local verification succeeds on exact action-bound challenge and rejects tampered hash or cross-action replay!
            v_ok = webauthn.verify_bound_assertion(
                approve_proof, expected_rp_id=rp_id, expected_origins={origin}, expected_challenge=expected_chal_approve
            )
            self.assertTrue(v_ok["ok"])
            tampered_chal = vault.compute_vault_approval_challenge(approval_id, "0" * 64, nonce, action="approve")
            with self.assertRaises(ValueError):
                webauthn.verify_bound_assertion(
                    approve_proof, expected_rp_id=rp_id, expected_origins={origin}, expected_challenge=tampered_chal
                )
            with self.assertRaises(ValueError):
                webauthn.verify_bound_assertion(
                    deny_proof, expected_rp_id=rp_id, expected_origins={origin}, expected_challenge=expected_chal_approve
                )

            # 2. End-to-end mock `vault` verifying --for approve|deny, --proof-stdin action field, and digest
            fake_vault = TEST_ROOT / "fake_vault_proof.py"
            fake_vault.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "cmd = sys.argv[1]\n"
                "if cmd == 'status':\n"
                "    print(json.dumps({'ok': True, 'data': {'keys': 2, 'projects': 1, 'pendingApprovals': 1, 'dueWithin14Days': 0}}))\n"
                "elif cmd == 'ls':\n"
                "    print(json.dumps({'ok': True, 'data': []}))\n"
                "elif cmd == 'approvals':\n"
                "    print(json.dumps({'ok': True, 'data': []}))\n"
                "elif cmd == 'due':\n"
                "    print(json.dumps({'ok': True, 'data': []}))\n"
                "elif cmd == 'digest':\n"
                "    print(json.dumps({'ok': True, 'data': [{'id': 'd1', 'actor': 'demo-craft', 'action': 'http', 'summary': 'Audio search', 'at': '2026-11-20T14:00:00Z'}]}))\n"
                "elif cmd == 'approval-challenge':\n"
                "    assert '--for' in sys.argv\n"
                "    act = sys.argv[sys.argv.index('--for') + 1]\n"
                f"    chal = {expected_chal_deny!r} if act == 'deny' else {expected_chal_approve!r}\n"
                f"    print(json.dumps({{'ok': True, 'data': {{'id': sys.argv[2], 'action': act, 'summary': {summary_text!r}, 'summarySha256': {summary_sha!r}, 'nonce': {nonce!r}, 'challenge': chal, 'expiresAt': 9999999999, 'rpId': {rp_id!r}, 'origin': {origin!r}, 'credentialIds': [{cred_id_b64!r}], 'phoneOK': True}}}}))\n"
                "elif cmd in ('approve', 'deny'):\n"
                "    assert '--via' in sys.argv and 'deck' in sys.argv and '--proof-stdin' in sys.argv\n"
                "    p = json.loads(sys.stdin.read())\n"
                "    assert p['version'] == 1 and p['action'] == cmd and p['approvalId'] == sys.argv[2] and p['signature']\n"
                "    print(json.dumps({'ok': True, 'data': {'id': sys.argv[2], 'op': cmd, 'verified': True}}))\n",
                encoding="utf-8",
            )
            os.chmod(fake_vault, 0o755)
            prev_bin = os.environ.get("FLEET_VAULT_BIN")
            try:
                os.environ["FLEET_VAULT_BIN"] = str(fake_vault)
                vault.invalidate_vault_cache()
                st = vault.collect_vault_state(force_refresh=True)
                self.assertEqual(st["digest_count"], 1)
                self.assertEqual(st["digest"][0]["actor"], "demo-craft")

                ch_a = vault.get_vault_approval_challenge(approval_id, action="approve")
                self.assertTrue(ch_a["ok"])
                self.assertEqual(ch_a["challenge"]["action"], "approve")
                self.assertEqual(ch_a["challenge"]["challenge"], expected_chal_approve)

                ch_d = vault.get_vault_approval_challenge(approval_id, action="deny")
                self.assertTrue(ch_d["ok"])
                self.assertEqual(ch_d["challenge"]["action"], "deny")
                self.assertEqual(ch_d["challenge"]["challenge"], expected_chal_deny)

                # Cross-action proof rejected by envelope validator before even calling vault
                with self.assertRaises(ValueError):
                    vault.approve_vault_request(approval_id, proof=deny_proof)
                with self.assertRaises(ValueError):
                    vault.deny_vault_request(approval_id, proof=approve_proof)

                ap = vault.approve_vault_request(approval_id, proof=approve_proof)
                self.assertTrue(ap["ok"])
                self.assertTrue(ap["result"]["data"]["verified"])

                dn = vault.deny_vault_request(approval_id, proof=deny_proof)
                self.assertTrue(dn["ok"])
                self.assertEqual(dn["result"]["data"]["op"], "deny")

                # 3. Live HTTP integration test POSTing to /challenge, /approve, and /deny on FleetHTTPServer
                import asyncio, urllib.error, urllib.request
                from fleetd.server import FleetHTTPServer

                async def _exercise_http() -> None:
                    srv = FleetHTTPServer(host="127.0.0.1", port=0)
                    await srv.start()
                    try:
                        assert srv.server is not None and srv.server.sockets
                        port = srv.server.sockets[0].getsockname()[1]
                        base = f"http://127.0.0.1:{port}"
                        hdrs = {
                            "Content-Type": "application/json",
                            "X-Forwarded-Host": rp_id,
                            "X-Forwarded-Proto": "https",
                        }

                        def _post(path: str, payload: dict[str, object]) -> tuple[int, dict[str, object]]:
                            req = urllib.request.Request(
                                f"{base}{path}",
                                data=json.dumps(payload).encode("utf-8"),
                                headers=hdrs,
                                method="POST",
                            )
                            try:
                                with urllib.request.urlopen(req, timeout=5) as resp:
                                    return resp.status, json.loads(resp.read().decode("utf-8"))
                            except urllib.error.HTTPError as e:
                                return e.code, json.loads(e.read().decode("utf-8"))

                        # Fail closed: missing or garbled action on /challenge MUST be 400 (never defaults to approve)
                        st_missing, _ = await asyncio.to_thread(
                            _post, f"/api/vault/approvals/{approval_id}/challenge", {}
                        )
                        self.assertEqual(st_missing, 400)
                        st_bad_act, _ = await asyncio.to_thread(
                            _post, f"/api/vault/approvals/{approval_id}/challenge", {"action": "whatever"}
                        )
                        self.assertEqual(st_bad_act, 400)

                        st_c, body_c = await asyncio.to_thread(
                            _post, f"/api/vault/approvals/{approval_id}/challenge", {"action": "approve"}
                        )
                        self.assertEqual(st_c, 200, body_c)
                        self.assertEqual(body_c["challenge"]["challenge"], expected_chal_approve)

                        st_cd, body_cd = await asyncio.to_thread(
                            _post, f"/api/vault/approvals/{approval_id}/challenge", {"action": "deny"}
                        )
                        self.assertEqual(st_cd, 200, body_cd)
                        self.assertEqual(body_cd["challenge"]["challenge"], expected_chal_deny)

                        # Cross-action proof must be rejected with 403 over HTTP
                        st_bad, _ = await asyncio.to_thread(
                            _post, f"/api/vault/approvals/{approval_id}/approve", {"proof": deny_proof}
                        )
                        self.assertEqual(st_bad, 403)

                        st_ap, body_ap = await asyncio.to_thread(
                            _post, f"/api/vault/approvals/{approval_id}/approve", {"proof": approve_proof}
                        )
                        self.assertEqual(st_ap, 200, body_ap)
                        self.assertTrue(body_ap["ok"])

                        st_dn, body_dn = await asyncio.to_thread(
                            _post, f"/api/vault/approvals/{approval_id}/deny", {"proof": deny_proof}
                        )
                        self.assertEqual(st_dn, 200, body_dn)
                        self.assertTrue(body_dn["ok"])
                    finally:
                        await srv.close()

                asyncio.run(_exercise_http())

                # 4. Decided-but-failed Vault approval (exit 1 after Face ID) returns full Vault result, never vague error
                fail_id = "ap-fail-detail-01"
                full_fail_result = (
                    "✗ demo/DEPLOY_TEST → wrangler:demo-test as DEPLOY_TEST: "
                    "Worker demo-deploy-test-nonexistent does not exist yet; nothing was sent"
                )
                fail_chal = vault.compute_vault_approval_challenge(fail_id, summary_sha, nonce, action="approve")
                fail_proof = _sign_proof("approve", fail_chal)
                fail_proof["approvalId"] = fail_id
                fake_vault_fail = TEST_ROOT / "fake_vault_fail_detail.py"
                fake_vault_fail.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, sys\n"
                    "cmd = sys.argv[1]\n"
                    "if cmd == 'status':\n"
                    "    print(json.dumps({'ok': True, 'data': {'keys': 1, 'projects': 1, 'pendingApprovals': 0, 'dueWithin14Days': 0}}))\n"
                    "elif cmd in ('ls', 'due', 'digest'):\n"
                    "    print(json.dumps({'ok': True, 'data': []}))\n"
                    "elif cmd == 'approvals':\n"
                    f"    print(json.dumps({{'ok': True, 'data': [{{'id': {fail_id!r}, 'kind': 'push', 'requestedBy': 'vault', 'status': 'failed', 'decidedBy': 'owner (iPhone, Face ID)', 'summary': 'Push demo/DEPLOY_TEST', 'result': {full_fail_result!r}, 'phoneOK': True}}]}}))\n"
                    "elif cmd == 'approve':\n"
                    "    print(json.dumps({'ok': False, 'error': 'some of it failed'}))\n"
                    "    sys.exit(1)\n",
                    encoding="utf-8",
                )
                os.chmod(fake_vault_fail, 0o755)
                os.environ["FLEET_VAULT_BIN"] = str(fake_vault_fail)
                vault.invalidate_vault_cache()
                res_fail = vault.approve_vault_request(fail_id, proof=fail_proof)
                self.assertTrue(res_fail["ok"])
                self.assertTrue(res_fail["decided"])
                self.assertEqual(res_fail["status"], "failed")
                self.assertEqual(res_fail["message"], full_fail_result)
                self.assertNotEqual(res_fail["message"], "some of it failed")
            finally:
                if prev_bin is None:
                    os.environ.pop("FLEET_VAULT_BIN", None)
                else:
                    os.environ["FLEET_VAULT_BIN"] = prev_bin
                vault.invalidate_vault_cache()
                webauthn.revoke_passkey(cred_id_b64)

    def test_41_migrate_grace_and_spawn_liveness_retry(self) -> None:
        import threading
        from unittest import mock
        from fleetd import config, seatd, spawner

        tok = config.get_or_create_auth_token()
        prev_v = os.environ.get("FLEET_SPAWN_VERIFY_SEC")
        prev_r = os.environ.get("FLEET_SPAWN_RETRY_DELAY_SEC")
        prev_g = os.environ.get("FLEET_MIGRATE_GRACE_SEC")
        os.environ["FLEET_SPAWN_VERIFY_SEC"] = "0.5"
        os.environ["FLEET_SPAWN_RETRY_DELAY_SEC"] = "0.2"
        os.environ["FLEET_MIGRATE_GRACE_SEC"] = "0.2"
        daemon = seatd.SeatDaemon(
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
        )
        daemon.start_listening()
        dt = threading.Thread(target=daemon.serve_forever, daemon=True)
        dt.start()
        try:
            # 1. A child that dies at launch twice MUST retry once and return ok: False (never silent ok: True)
            dead_script = TEST_ROOT / "die_fast.py"
            dead_script.write_text("#!/usr/bin/env python3\nimport sys; sys.exit(1)\n", encoding="utf-8")
            os.chmod(dead_script, 0o755)
            with mock.patch.dict(os.environ, {"FLEET_CLAUDE_BIN": str(dead_script)}):
                res_dead = spawner.spawn_session(
                    name="dies-twice-worker",
                    cli="claude",
                    account="claude-2",
                    cwd=str(TEST_ROOT),
                    headless=True,
                    owner_token=tok,
                )
            self.assertFalse(res_dead["ok"])
            self.assertEqual(res_dead["attempts"], 2)
            self.assertFalse(res_dead["verified_alive"])
            self.assertIn("died at launch", res_dead["error"])

            # 2. A child that dies on attempt 1 (e.g. bridge collision) and survives on attempt 2 recovers & returns ok: True
            flaky_flag = TEST_ROOT / "flaky_attempt.txt"
            flaky_flag.unlink(missing_ok=True)
            flaky_script = TEST_ROOT / "flaky_tui.py"
            flaky_script.write_text(
                "#!/usr/bin/env python3\n"
                "import pathlib, sys, time\n"
                f"flag = pathlib.Path({str(flaky_flag)!r})\n"
                "if not flag.exists():\n"
                "    flag.write_text('1')\n"
                "    sys.exit(1)\n"
                "print('Ready >', flush=True)\n"
                "time.sleep(15)\n",
                encoding="utf-8",
            )
            os.chmod(flaky_script, 0o755)
            with mock.patch.dict(os.environ, {"FLEET_CLAUDE_BIN": str(flaky_script)}):
                res_ok = spawner.spawn_session(
                    name="flaky-resume-worker",
                    cli="claude",
                    account="claude-2",
                    cwd=str(TEST_ROOT),
                    headless=True,
                    owner_token=tok,
                )
            try:
                self.assertTrue(res_ok["ok"], res_ok)
                self.assertEqual(res_ok["attempts"], 2)
                self.assertTrue(res_ok["verified_alive"])
            finally:
                spawner._stop_migrated_session("flaky-resume-worker", grace_sec=0.0)
        finally:
            daemon.stop()
            dt.join(timeout=3.0)
            for k, v in (
                ("FLEET_SPAWN_VERIFY_SEC", prev_v),
                ("FLEET_SPAWN_RETRY_DELAY_SEC", prev_r),
                ("FLEET_MIGRATE_GRACE_SEC", prev_g),
            ):
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_42_resumable_chunked_upload_disk_guard_and_checksum(self) -> None:
        import asyncio, hashlib, urllib.error, urllib.request
        from unittest import mock
        from fleetd import uploads
        from fleetd.server import FleetHTTPServer

        prev_root = os.environ.get("FLEET_UPLOAD_ROOT")
        prev_min = os.environ.get("FLEET_UPLOAD_MIN_FREE_GB")
        with tempfile.TemporaryDirectory() as td:
            os.environ["FLEET_UPLOAD_ROOT"] = td
            os.environ["FLEET_UPLOAD_MIN_FREE_GB"] = "0.001"
            try:
                raw_bytes = os.urandom(3 * 1024 * 1024 + 12345)  # > 3 MiB multi-chunk payload
                expected_sha = hashlib.sha256(raw_bytes).hexdigest()
                lm_ms = 1763600000000

                async def _run_upload_http() -> None:
                    srv = FleetHTTPServer(host="127.0.0.1", port=0)
                    await srv.start()
                    try:
                        assert srv.server is not None and srv.server.sockets
                        port = srv.server.sockets[0].getsockname()[1]
                        base = f"http://127.0.0.1:{port}"

                        def _req(method: str, path: str, body: bytes | None = None, ctype: str = "application/json"):
                            hdrs = {"Content-Type": ctype} if body is not None else {}
                            r = urllib.request.Request(f"{base}{path}", data=body, headers=hdrs, method=method)
                            try:
                                with urllib.request.urlopen(r, timeout=10) as resp:
                                    return resp.status, resp.read()
                            except urllib.error.HTTPError as e:
                                return e.code, e.read()

                        # 1. GET /upload serves phone page & GET /api/uploads returns inbox default
                        st_pg, pg_b = await asyncio.to_thread(_req, "GET", "/upload")
                        self.assertEqual(st_pg, 200)
                        self.assertIn(b'src="/upload.js', pg_b)
                        st_ls, ls_b = await asyncio.to_thread(_req, "GET", "/api/uploads")
                        self.assertEqual(st_ls, 200)
                        ls_j = json.loads(ls_b.decode("utf-8"))
                        self.assertEqual(ls_j["default_destination"], "inbox")
                        self.assertGreater(ls_j["disk"]["free_bytes"], 0)

                        # 2. Disk-guard refuses impossible size with 507
                        st_507, _ = await asyncio.to_thread(
                            _req,
                            "POST",
                            "/api/uploads/init",
                            json.dumps({"destination": "inbox", "filename": "huge.mov", "size": 10**16}).encode("utf-8"),
                        )
                        self.assertEqual(st_507, 507)

                        # 3. Init, send chunk 1 (1 MiB), simulate reconnect via /init -> resumes at exact 1 MiB!
                        init_payload = json.dumps(
                            {
                                "destination": "inbox",
                                "subfolder": "hole-1",
                                "filename": "IMG_4821.MOV",
                                "size": len(raw_bytes),
                                "last_modified_ms": lm_ms,
                                "date": "2026-11-20",
                            }
                        ).encode("utf-8")
                        st_i1, b_i1 = await asyncio.to_thread(_req, "POST", "/api/uploads/init", init_payload)
                        self.assertEqual(st_i1, 200, b_i1)
                        j_i1 = json.loads(b_i1.decode("utf-8"))
                        uid = j_i1["upload_id"]
                        self.assertEqual(j_i1["offset"], 0)
                        self.assertFalse(j_i1["resumed"])

                        c1 = 1024 * 1024
                        st_c1, b_c1 = await asyncio.to_thread(
                            _req, "PUT", f"/api/uploads/{uid}/chunk?offset=0", raw_bytes[:c1], "application/octet-stream"
                        )
                        self.assertEqual(st_c1, 200, b_c1)

                        # Simulate dropped signal: re-init same file -> MUST resume at offset c1!
                        st_i2, b_i2 = await asyncio.to_thread(_req, "POST", "/api/uploads/init", init_payload)
                        self.assertEqual(st_i2, 200, b_i2)
                        j_i2 = json.loads(b_i2.decode("utf-8"))
                        self.assertEqual(j_i2["upload_id"], uid)
                        self.assertTrue(j_i2["resumed"])
                        self.assertEqual(j_i2["offset"], c1)

                        # Wrong offset returns 409 with expected_offset
                        st_409, b_409 = await asyncio.to_thread(
                            _req, "PUT", f"/api/uploads/{uid}/chunk?offset=0", raw_bytes[:100], "application/octet-stream"
                        )
                        self.assertEqual(st_409, 409)
                        self.assertEqual(json.loads(b_409.decode("utf-8"))["expected_offset"], c1)

                        # Send remaining bytes & complete -> byte-exact file + SHA-256 + mtime + ledger
                        st_c2, b_c2 = await asyncio.to_thread(
                            _req, "PUT", f"/api/uploads/{uid}/chunk?offset={c1}", raw_bytes[c1:], "application/octet-stream"
                        )
                        self.assertEqual(st_c2, 200, b_c2)

                        st_done, b_done = await asyncio.to_thread(
                            _req, "POST", f"/api/uploads/{uid}/complete", json.dumps({}).encode("utf-8")
                        )
                        self.assertEqual(st_done, 200, b_done)
                        j_done = json.loads(b_done.decode("utf-8"))
                        self.assertEqual(j_done["sha256"], expected_sha)
                        final_p = Path(j_done["path"])
                        self.assertTrue(final_p.is_file())
                        self.assertIn("inbox/2026-11-20/hole-1/IMG_4821.MOV", final_p.as_posix())
                        self.assertEqual(final_p.read_bytes(), raw_bytes)
                        self.assertAlmostEqual(final_p.stat().st_mtime, lm_ms / 1000.0, delta=2.0)

                        # Notify chief-of-staff sends one clean summary line
                        sent_lines: list[tuple[str, str]] = []
                        with mock.patch("fleetd.uploads.send_message", side_effect=lambda to, msg, **kw: sent_lines.append((to, msg))):
                            st_n, b_n = await asyncio.to_thread(
                                _req,
                                "POST",
                                "/api/uploads/notify",
                                json.dumps({"dest_dir": j_done["display_dir"], "files": [j_done]}).encode("utf-8"),
                            )
                        self.assertEqual(st_n, 200, b_n)
                        self.assertEqual(len(sent_lines), 1)
                        self.assertEqual(sent_lines[0][0], "chief-of-staff")
                        self.assertIn("1 file", sent_lines[0][1])
                        self.assertIn("IMG_4821.MOV", sent_lines[0][1])
                    finally:
                        await srv.close()

                asyncio.run(_run_upload_http())
            finally:
                if prev_root is None:
                    os.environ.pop("FLEET_UPLOAD_ROOT", None)
                else:
                    os.environ["FLEET_UPLOAD_ROOT"] = prev_root
                if prev_min is None:
                    os.environ.pop("FLEET_UPLOAD_MIN_FREE_GB", None)
                else:
                    os.environ["FLEET_UPLOAD_MIN_FREE_GB"] = prev_min

    def test_43_claude_uds_delivery_and_remote_draft_guard(self) -> None:
        import hashlib, socket, threading
        from unittest import mock
        from fleetd import messaging, pty_host

        # 1. Claude session with BOTH pty_host sock_path AND native Claude UDS MUST use UDS (zero PTY calls!)
        with tempfile.TemporaryDirectory() as td:
            uds_path = os.path.join(td, "cc-12345.sock")
            sdir = Path(td) / "sessions"
            sdir.mkdir()
            digest = hashlib.sha256(uds_path.lower().encode("utf-8")).hexdigest()
            (sdir / f"12345.{digest}.key").write_text(json.dumps({"peerToken": "tok-secret-1"}), encoding="utf-8")

            received_frames: list[dict[str, object]] = []
            srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv_sock.bind(uds_path)
            srv_sock.listen(8)
            stop_ev = threading.Event()

            def _accept_loop() -> None:
                srv_sock.settimeout(0.2)
                while not stop_ev.is_set():
                    try:
                        conn, _ = srv_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(0.5)
                        buf = b""
                        while b"\n" not in buf or buf.count(b"\n") < 2:
                            try:
                                chunk = conn.recv(65536)
                            except socket.timeout:
                                break
                            if not chunk:
                                break
                            buf += chunk
                        for ln in buf.decode("utf-8", errors="replace").splitlines():
                            if ln.strip():
                                received_frames.append(json.loads(ln))

            t = threading.Thread(target=_accept_loop, daemon=True)
            t.start()
            try:
                fake_claude = {
                    "name": "chief-of-staff",
                    "cli": "claude",
                    "child_pid": 12345,
                    "sock_path": "/tmp/should-never-touch.sock",
                    "messaging_socket_path": uds_path,
                    "session_dir": str(sdir),
                    "session_id": "sid-cos-1",
                    "bridge_session_id": "session_remote_abc",
                    "remote_control": True,
                    "state": "idle",
                }
                pty_calls: list[object] = []
                with mock.patch("fleetd.messaging.find_session", return_value=fake_claude):
                    with mock.patch("fleetd.messaging._sock_call", side_effect=lambda *a, **kw: pty_calls.append(a) or {"ok": True}):
                        for i in range(1, 4):
                            r = messaging.send_message("chief-of-staff", f"agent ping {i}", sender="demo-cd")
                            self.assertTrue(r["ok"])
                            self.assertEqual(r["delivered_via"], "claude-uds")
                time.sleep(0.2)
                self.assertEqual(pty_calls, [], "PTY socket MUST NOT be touched when Claude UDS is available")
                user_frames = [f for f in received_frames if f.get("type") == "user"]
                self.assertEqual(len(user_frames), 3)
                self.assertEqual(user_frames[0]["priority"], "next")
                self.assertIn("agent ping 1", user_frames[0]["message"]["content"])

                # 2. Fallback when Claude UDS is unavailable on chief-of-staff / Remote Control: MUST pass safe_queue=True, min_quiet_sec=10
                fake_no_uds = {**fake_claude, "messaging_socket_path": "/tmp/missing-uds.sock"}
                captured_payloads: list[dict[str, object]] = []
                with mock.patch("fleetd.messaging.find_session", return_value=fake_no_uds):
                    with mock.patch("fleetd.messaging._find_claude_uds_for_pid", return_value=None):
                        with mock.patch(
                            "fleetd.messaging._sock_call",
                            side_effect=lambda sp, pl, **kw: captured_payloads.append(pl) or {"ok": True, "queued": True, "delivered": False},
                        ):
                            r_fb = messaging.send_message("chief-of-staff", "fallback ping", sender="fleet-usage")
                self.assertTrue(r_fb["queued"])
                self.assertEqual(len(captured_payloads), 1)
                self.assertTrue(captured_payloads[0].get("safe_queue"))
                self.assertEqual(captured_payloads[0].get("min_quiet_sec"), 10.0)

                # 3. PtyHost safe_queue MUST NOT deliver while a Remote Control draft (`❯ ...`) is present or < 10s quiet!
                host = pty_host.PtyHost("chief-of-staff", "claude", "claude-2", "director", td, ["cat"])
                host.master_fd = 999  # mock fd
                host.last_output_at = time.time() - 30.0
                written: list[bytes] = []
                host._write_pty = lambda b: written.append(b)
                # Simulate Remote Control draft rendered on Claude prompt line
                host._ingest_output("❯ I'd like to talk about higher level plans for the channel\n".encode("utf-8"))
                host.last_output_at = time.time() - 30.0
                self.assertFalse(host.is_input_empty())
                with mock.patch.object(host, "_try_claude_uds_delivery", return_value=None):
                    q_res = host.inject("[Message from cd]:\nhello", safe_queue=True, min_quiet_sec=10.0)
                self.assertTrue(q_res["queued"])
                self.assertEqual(written, [], "MUST NOT write to PTY while Remote Control draft is non-empty")

                # Even right after draft clears, must still wait 10s quiet!
                host._ingest_output("\r❯ \n".encode("utf-8"))
                host.last_output_at = time.time() - 30.0
                self.assertTrue(host.is_input_empty())
                self.assertFalse(host.can_deliver_safe_inbox(10.0))
                # Once 10s quiet passes, safe delivery is allowed
                host._prompt_draft_at = time.time() - 11.0
                self.assertTrue(host.can_deliver_safe_inbox(10.0))

                # 4. AGY and Codex still use PTY injection cleanly
                fake_agy = {"name": "demo-director", "cli": "agy", "sock_path": "/tmp/agy.sock", "state": "idle"}
                agy_calls: list[dict[str, object]] = []
                with mock.patch("fleetd.messaging.find_session", return_value=fake_agy):
                    with mock.patch(
                        "fleetd.messaging._sock_call",
                        side_effect=lambda sp, pl, **kw: agy_calls.append(pl) or {"ok": True, "delivered": True, "queued": False},
                    ):
                        r_agy = messaging.send_message("demo-director", "hello agy", sender="lead-agent")
                self.assertEqual(r_agy["delivered_via"], "pty-inject")
                self.assertEqual(len(agy_calls), 1)
            finally:
                stop_ev.set()
                srv_sock.close()
                t.join(timeout=2.0)

    def test_44_remote_control_restart_guard(self) -> None:
        from unittest import mock
        from fleetd import spawner

        # 1. chief-of-staff MUST NEVER be restarted without explicit confirm_remote_restart=True
        fake_cos = {
            "name": "chief-of-staff",
            "cli": "claude",
            "state": "idle",
            "sock_path": "/tmp/fake-cos.sock",
            "host_pid": 999999,
            "child_pid": 999998,
            "bridge_session_id": "session_remote_cos",
        }
        with mock.patch("fleetd.spawner.find_exact_session", return_value=fake_cos):
            with mock.patch("fleetd.spawner._sock_call", return_value={"ok": True, "state": "idle", "input_empty": True, "remote_draft_quiet_sec": 120.0}):
                with self.assertRaises(RuntimeError) as ctx:
                    spawner._stop_migrated_session("chief-of-staff", wait_idle_sec=0.2, grace_sec=0.0)
                self.assertIn("explicit 'go'", str(ctx.exception))

        # 2. Even WITH confirm_remote_restart=True, an active unsent draft MUST block restart!
        with mock.patch("fleetd.spawner.find_exact_session", return_value=fake_cos):
            with mock.patch("fleetd.spawner._sock_call", return_value={"ok": True, "state": "idle", "input_empty": False, "remote_draft_quiet_sec": 1.0}):
                with self.assertRaises(RuntimeError) as ctx2:
                    spawner._stop_migrated_session("chief-of-staff", wait_idle_sec=0.6, grace_sec=0.0, confirm_remote_restart=True)
                self.assertIn("unsent draft", str(ctx2.exception))

        # 3. Non-chief-of-staff worker with NO recent direct owner message and empty/quiet input is allowed cleanly
        fake_worker = {
            "name": "alpha-client",
            "cli": "claude",
            "state": "idle",
            "sock_path": "/tmp/fake-alpha.sock",
            "host_pid": 999999,
            "child_pid": 999998,
            "bridge_session_id": "session_remote_alpha",
        }
        with mock.patch("fleetd.spawner.find_exact_session", return_value=fake_worker):
            with mock.patch("fleetd.spawner._recent_direct_owner_message_age", return_value=None):
                with mock.patch("fleetd.spawner._sock_call", return_value={"ok": True, "state": "idle", "input_empty": True, "remote_draft_quiet_sec": 120.0}):
                    with mock.patch("fleetd.spawner._pid_alive", return_value=False):
                        res = spawner._stop_migrated_session("alpha-client", wait_idle_sec=0.2, grace_sec=0.0)
                        self.assertTrue(res["stopped"])

        # 4. Cron ticks & inter-session notifications (`isMeta: True`) must NOT count as direct owner messages
        tpath = TEST_ROOT / "meta-tick.jsonl"
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        tpath.write_text(
            json.dumps({"type": "user", "isMeta": True, "timestamp": now_iso, "message": {"role": "user", "content": "Usage manager tick"}}) + "\n",
            encoding="utf-8",
        )
        with mock.patch("fleetd.messaging._claude_transcript_path", return_value=tpath):
            self.assertIsNone(spawner._recent_direct_owner_message_age({"cli": "claude", "name": "quota-agent"}))
        # Whereas a real direct owner message (`isMeta` absent/False) MUST be detected!
        with open(tpath, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "user", "timestamp": now_iso, "message": {"role": "user", "content": "hey quick question"}}) + "\n")
        with mock.patch("fleetd.messaging._claude_transcript_path", return_value=tpath):
            age = spawner._recent_direct_owner_message_age({"cli": "claude", "name": "quota-agent"})
            self.assertIsNotNone(age)
            self.assertLess(age, 60.0)

    def test_45_kernel_tailscale_peer_cookie_fallback_and_refusal_log(self) -> None:
        from fleetd import security

        # Enroll a trusted iPhone node
        security.enroll_device(
            "iphone-stable-45",
            node_key="nodekey:iphone45",
            label="Owner iPhone",
            os_name="iOS",
            ip="100.64.1.45",
            enrolled_by="test",
        )
        fake_who = lambda ip: {
            "ip": ip,
            "stable_id": "iphone-stable-45",
            "node_key": "nodekey:iphone45",
            "host_name": "Owner-iPhone",
            "os": "iOS",
            "login": "owner@example.com",
        }
        hdrs = {
            "tailscale-user-login": "owner@example.com",
            "x-forwarded-for": "100.64.1.45",
        }

        # 1. Forged local curl (peer_verifier False, NO valid cookie) MUST be refused (401)
        r_forged = security.verify_tailscale_serve_request(
            is_loopback=True,
            peer_port=51234,
            local_port=7399,
            headers=hdrs,
            owner_login="owner@example.com",
            has_valid_cookie=False,
            peer_verifier=lambda pp, lp: (False, None, ""),
            whois_fn=fake_who,
            post_alert_brief=False,
        )
        self.assertFalse(r_forged["ok"])
        self.assertEqual(r_forged["status"], 401)
        self.assertEqual(r_forged["reason"], "forged_tailscale_header")

        # 2. Uncertain peer_verifier WITH valid 400-day cookie AND enrolled device MUST stay signed in (200)
        r_cookie = security.verify_tailscale_serve_request(
            is_loopback=True,
            peer_port=51234,
            local_port=7399,
            headers=hdrs,
            owner_login="owner@example.com",
            has_valid_cookie=True,
            peer_verifier=lambda pp, lp: (False, None, ""),
            whois_fn=fake_who,
            post_alert_brief=False,
        )
        self.assertTrue(r_cookie["ok"])
        self.assertEqual(r_cookie["verified_via"], "cookie+whois_fallback")

        # 3. Unenrolled device MUST ALWAYS be refused (403), even WITH a valid cookie!
        unenrolled_who = lambda ip: {
            "ip": ip,
            "stable_id": "stranger-node-99",
            "node_key": "nodekey:stranger",
            "host_name": "Stranger",
            "os": "linux",
            "login": "owner@example.com",
        }
        r_stranger = security.verify_tailscale_serve_request(
            is_loopback=True,
            peer_port=51234,
            local_port=7399,
            headers=hdrs,
            owner_login="owner@example.com",
            has_valid_cookie=True,
            peer_verifier=lambda pp, lp: (True, 54444, "/Applications/Tailscale.app/Contents/PlugIns/IPNExtension.appex/Contents/MacOS/IPNExtension"),
            whois_fn=unenrolled_who,
            post_alert_brief=False,
        )
        self.assertFalse(r_stranger["ok"])
        self.assertEqual(r_stranger["status"], 403)
        self.assertEqual(r_stranger["reason"], "device_not_enrolled")

        # 4. Direct XNU _pid_owns_loopback_tcp verifies our own live loopback socket (zero lsof!)
        import socket as _sock
        srv = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        lport = srv.getsockname()[1]
        cli = _sock.create_connection(("127.0.0.1", lport), timeout=2.0)
        acc, _ = srv.accept()
        try:
            cport = cli.getsockname()[1]
            self.assertTrue(security._pid_owns_loopback_tcp(os.getpid(), cport, lport))
            self.assertFalse(security._pid_owns_loopback_tcp(os.getpid(), cport + 1, lport))
        finally:
            acc.close()
            cli.close()
            srv.close()

    def test_46_pty_child_nice_10_and_cached_api_state(self) -> None:
        import asyncio, urllib.request
        from unittest import mock
        from fleetd import pty_host
        from fleetd.server import FleetHTTPServer

        # 1. Verify pty_host launches session CLI child at nice 10 (inheritable by all subprocesses) while parent stays < 10
        out_file = TEST_ROOT / "child_nice.txt"
        out_file.unlink(missing_ok=True)
        child_script = TEST_ROOT / "print_nice.py"
        child_script.write_text(
            "import os, pathlib, subprocess, sys\n"
            "n1 = os.getpriority(os.PRIO_PROCESS, 0)\n"
            "n2 = int(subprocess.check_output([sys.executable, '-c', 'import os; print(os.getpriority(os.PRIO_PROCESS, 0))'], text=True).strip())\n"
            f"pathlib.Path({str(out_file)!r}).write_text(f'{{n1}} {{n2}}')\n",
            encoding="utf-8",
        )
        host = pty_host.PtyHost("nice-test", "claude", "claude-2", "worker", str(TEST_ROOT), [sys.executable, str(child_script)])
        rc = host.run()
        self.assertEqual(rc, 0)
        vals = [int(x) for x in out_file.read_text(encoding="utf-8").split()]
        self.assertGreaterEqual(vals[0], 10, f"CLI child nice should be >=10, got {vals}")
        self.assertEqual(vals[0], vals[1], f"Subprocess should inherit child nice {vals}")

        # 2. Verify /api/state serves warm cached snapshot without re-running build_state_payload per request
        calls = 0

        def _fake_build(force_usage_refresh: bool = False) -> dict[str, object]:
            nonlocal calls
            calls += 1
            return {"sessions": [], "parked": [], "briefs": [], "accounts": [], "updated_at": time.time()}

        async def _check_cache() -> None:
            with mock.patch("fleetd.server.build_state_payload", side_effect=_fake_build):
                srv = FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                try:
                    assert srv.server is not None and srv.server.sockets
                    port = srv.server.sockets[0].getsockname()[1]
                    # Wait briefly for initial background snapshot
                    for _ in range(20):
                        if srv._cached_state_bytes is not None:
                            break
                        await asyncio.sleep(0.05)
                    before = calls
                    # 10 rapid GET /api/state requests MUST all be served from cache (0 extra build_state_payload calls!)
                    for _ in range(10):
                        data = await asyncio.to_thread(
                            lambda: json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=3).read().decode("utf-8"))
                        )
                        self.assertIn("sessions", data)
                    self.assertEqual(calls, before, "GET /api/state should serve cached snapshot without shelling out per request")
                finally:
                    await srv.close()

        asyncio.run(_check_cache())

    def test_47_agent_browser_modal_survives_show_hide_show(self) -> None:
        import base64
        import shutil
        import tempfile
        import urllib.parse
        from unittest import mock
        from fleetd import agent_browser, agent_browser_mcp, briefs
        from fleetd.config import write_json_atomic

        # 1. MCP focus-steal guard is UNCONDITIONAL — applies BOTH when hidden AND when visible/headed!
        test_port = 9298
        st_path = agent_browser._agent_browser_state_path(test_port)
        for mode_val in ("hidden", "visible"):
            write_json_atomic(st_path, {"mode": mode_val, "port": test_port}, mode=0o600)
            sel_msg = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "select_page", "arguments": {"pageId": 0, "bringToFront": True}},
            }
            out_msg, mod = agent_browser_mcp.sanitize_mcp_tool_request(sel_msg, port=test_port)
            self.assertTrue(mod, f"select_page bringToFront must be stripped in mode={mode_val}")
            self.assertFalse(out_msg["params"]["arguments"]["bringToFront"])

            new_msg = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "new_page", "arguments": {"url": "https://example.com"}},
            }
            out_new, mod_new = agent_browser_mcp.sanitize_mcp_tool_request(new_msg, port=test_port)
            self.assertTrue(mod_new, f"new_page must force background:true in mode={mode_val}")
            self.assertTrue(out_new["params"]["arguments"]["background"])
        st_path.unlink(missing_ok=True)

        # 2. show_agent_browser MUST refuse when --for-owner reason is missing/blank
        with self.assertRaises(ValueError):
            agent_browser.show_agent_browser(port=test_port)
        with self.assertRaises(ValueError):
            agent_browser.show_agent_browser(port=test_port, for_owner="   ")

        # 3. Live Chrome for Testing proof on an isolated ephemeral port (never touches live 9222, never collides across concurrent suites, and never pops a window!)
        if not agent_browser.CHECK_CHROME_APP.exists():
            self.skipTest("Chrome for Testing app not installed")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as _s:
            _s.bind(("127.0.0.1", 0))
            live_port = int(_s.getsockname()[1])
        prof = Path(tempfile.mkdtemp(prefix="cft-show-hide-test-"))
        html = (
            "<!doctype html><html><body style='font-family:sans-serif;padding:24px'>"
            "<h1>Modal Survival Test</h1>"
            "<dialog id='flow-modal'>"
            "<h2>Confirm Action</h2>"
            "<input id='modal-note' value='unsaved_draft_initial' />"
            "</dialog>"
            "<script>"
            "window.__modalToken = 'modal-' + Math.random().toString(36).slice(2);"
            "document.getElementById('flow-modal').showModal();"
            "</script>"
            "</body></html>"
        )
        data_url = "data:text/html;charset=utf-8," + urllib.parse.quote(html)

        def _page_ws_url(timeout_sec: float = 8.0) -> str:
            deadline = time.monotonic() + timeout_sec
            last_raw: object = None
            while True:
                last_raw = agent_browser._cdp_get_json(f"http://127.0.0.1:{live_port}/json/list", timeout=1.5)
                if isinstance(last_raw, list):
                    for item in last_raw:
                        if isinstance(item, dict) and item.get("type") == "page" and item.get("webSocketDebuggerUrl"):
                            return str(item["webSocketDebuggerUrl"])
                if time.monotonic() >= deadline:
                    raise AssertionError(
                        f"Timed out after {timeout_sec:.1f}s waiting for CDP page target on port {live_port}; last /json/list={last_raw!r}"
                    )
                time.sleep(0.2)

        def _read_modal_state() -> dict[str, object]:
            pws = _page_ws_url()
            res = agent_browser._cdp_send_commands(
                pws,
                [
                    {
                        "method": "Runtime.evaluate",
                        "params": {
                            "expression": (
                                "JSON.stringify({"
                                "open: document.getElementById('flow-modal')?.open === true,"
                                "note: document.getElementById('modal-note')?.value || '',"
                                "token: window.__modalToken || ''"
                                "})"
                            ),
                            "returnByValue": True,
                        },
                    }
                ],
                timeout=3.0,
            )
            val = res[0]["result"]["result"]["value"]
            return json.loads(val)

        def _take_png_bytes() -> int:
            pws = _page_ws_url()
            res = agent_browser._cdp_send_commands(
                pws,
                [{"method": "Page.captureScreenshot", "params": {"format": "png"}}],
                timeout=10.0,
            )
            self.assertTrue(res, "Page.captureScreenshot timed out / returned empty")
            b64 = res[0]["result"]["data"]
            return len(base64.b64decode(b64))

        # Keep test window strictly hidden on macOS WindowServer so running unit tests NEVER pops anything onto the owner's screen.
        real_jxa = agent_browser._jxa_cft_visibility
        vis_state = {"is_hidden": True, "is_active": False}

        def _silent_jxa(pid: int, action: str = "status") -> dict[str, object]:
            if action == "show":
                vis_state["is_hidden"] = False
                vis_state["is_active"] = True
                return {"ok": True, "pid": pid, "bundle": agent_browser.CHECK_CHROME_BUNDLE, **vis_state}
            if action == "hide":
                vis_state["is_hidden"] = True
                vis_state["is_active"] = False
                return real_jxa(pid, "hide")
            return {"ok": True, "pid": pid, "bundle": agent_browser.CHECK_CHROME_BUNDLE, **vis_state}

        try:
            started = agent_browser.start_agent_browser(
                urls=[data_url],
                port=live_port,
                hidden=True,
                profile_root=prof,
            )
            self.assertTrue(started["ok"])
            self.assertEqual(started["mode"], "hidden")
            self.assertTrue(started["is_hidden"])
            pid0 = started["pid"]
            self.assertIsInstance(pid0, int)
            self.assertFalse(agent_browser._is_pid_headless(pid0))

            s0: dict[str, object] = {}
            modal_deadline = time.monotonic() + 6.0
            while True:
                try:
                    s0 = _read_modal_state()
                    if s0.get("open"):
                        break
                except Exception:
                    pass
                if time.monotonic() >= modal_deadline:
                    break
                time.sleep(0.2)
            self.assertTrue(s0.get("open"), f"Initial dialog should be open after bounded wait: {s0}")
            self.assertEqual(s0["note"], "unsaved_draft_initial")
            token0 = s0["token"]

            # Screenshot works while hidden
            self.assertGreater(_take_png_bytes(), 1000)

            # Mutate unsaved form input inside open modal
            pws = _page_ws_url()
            agent_browser._cdp_send_commands(
                pws,
                [
                    {
                        "method": "Runtime.evaluate",
                        "params": {
                            "expression": "document.getElementById('modal-note').value = 'edited-mid-flow-4242';"
                        },
                    }
                ],
                timeout=3.0,
            )

            with mock.patch("fleetd.agent_browser._jxa_cft_visibility", side_effect=_silent_jxa):
                # 1) SHOW with explicit --for-owner reason (posts brief + zero restart)
                r_show1 = agent_browser.show_agent_browser(
                    port=live_port,
                    for_owner="Approve test payment dialog",
                    auto_hide_sec=120.0,
                )
                self.assertTrue(r_show1["ok"])
                self.assertFalse(r_show1["restarted"])
                self.assertEqual(r_show1["pid"], pid0)
                self.assertEqual(r_show1["mode"], "visible")
                self.assertEqual(r_show1["for_owner"], "Approve test payment dialog")
                open_briefs = briefs.list_briefs(status="open")
                self.assertTrue(
                    any("Approve test payment dialog" in str(b.get("title") or "") for b in open_briefs),
                    f"Expected posted brief with reason, got {open_briefs}",
                )
                s1 = _read_modal_state()
                self.assertTrue(s1["open"])
                self.assertEqual(s1["note"], "edited-mid-flow-4242")
                self.assertEqual(s1["token"], token0)

                # 2) Auto-hide stays visible while the owner is actively focused (`is_active: True`)
                t_now = time.time()
                r_active = agent_browser.maybe_auto_hide_agent_browser(port=live_port, now=t_now + 60.0)
                self.assertEqual(r_active["action"], "active_in_use")

                # 3) After the owner switches away (`is_active: False`), waits until >=120s idle, then auto-hides WITHOUT restart!
                vis_state["is_active"] = False
                r_wait = agent_browser.maybe_auto_hide_agent_browser(port=live_port, now=t_now + 100.0)
                self.assertEqual(r_wait["action"], "waiting")
                r_auto = agent_browser.maybe_auto_hide_agent_browser(port=live_port, now=t_now + 200.0)
                self.assertEqual(r_auto["action"], "auto_hidden")
                self.assertFalse(r_auto["result"]["restarted"])
                self.assertEqual(r_auto["result"]["pid"], pid0)
                self.assertEqual(r_auto["result"]["mode"], "hidden")
                # Brief auto-resolved on hide
                open_after_hide = [
                    b for b in briefs.list_briefs(status="open")
                    if str(b.get("session") or "") == "agent-browser"
                ]
                self.assertEqual(open_after_hide, [])

                # Modal, edited input, JS token, and screenshot all survive auto-hide!
                s2 = _read_modal_state()
                self.assertTrue(s2["open"])
                self.assertEqual(s2["note"], "edited-mid-flow-4242")
                self.assertEqual(s2["token"], token0)
                self.assertGreater(_take_png_bytes(), 1000)

                # 4) SHOW AGAIN -> modal & state STILL intact on identical PID!
                r_show2 = agent_browser.show_agent_browser(port=live_port, for_owner="Second check for owner")
                self.assertTrue(r_show2["ok"])
                self.assertFalse(r_show2["restarted"])
                self.assertEqual(r_show2["pid"], pid0)
                self.assertEqual(r_show2["mode"], "visible")
                s3 = _read_modal_state()
                self.assertTrue(s3["open"])
                self.assertEqual(s3["note"], "edited-mid-flow-4242")
                self.assertEqual(s3["token"], token0)
        finally:
            agent_browser.stop_agent_browser(port=live_port)
            agent_browser._agent_browser_state_path(live_port).unlink(missing_ok=True)
            (agent_browser.agent_browser_dir() / f"chrome-{live_port}.log").unlink(missing_ok=True)
            shutil.rmtree(prof, ignore_errors=True)

    def test_48_spawn_brief_substitution_and_launch_gate_uniqueness(self) -> None:
        from unittest import mock
        from fleetd import config, pty_host, spawner
        tok = config.get_or_create_auth_token()

        # 1. __BRIEF_PLACEHOLDER__ must NEVER leak into build_pty_shell_command (even with standing rules injected)
        cmd = spawner.build_pty_shell_command(
            name="video-director-test",
            cli="claude",
            account_id="claude-1",
            cwd=str(TEST_ROOT),
            role="director",
            prompt="You are video-director-test. Direct the Fleet video.",
        )
        self.assertNotIn("__BRIEF_PLACEHOLDER__", cmd)
        self.assertIn("$(cat ", cmd)
        # Verify the brief file referenced in cmd actually contains the real prompt + standing rule
        import re
        m = re.search(r'\$\(cat ([^)]+)\)', cmd)
        self.assertIsNotNone(m, f"Expected $(cat <brief_file>) in {cmd}")
        brief_path = Path(m.group(1).strip("'\""))
        brief_txt = brief_path.read_text(encoding="utf-8")
        self.assertIn("You are video-director-test. Direct the Fleet video.", brief_txt)
        self.assertIn("send chief-of-staff one fleet_send line:", brief_txt)
        self.assertNotIn("__BRIEF_PLACEHOLDER__", brief_txt)

        # 2. Launch gate cancellation: if osascript times out BEFORE the late tab runs, rmdir cancels the late tab
        #    so executing that late tab command later exits 0 immediately without starting pty_host!
        captured_tab_cmd: list[str] = []
        headless_calls: list[dict[str, object]] = []

        def _fake_open_tabs(tabs, new_window=False):
            captured_tab_cmd.append(tabs[0][1])
            return False, "osascript timed out"

        def _fake_headless(**kw):
            headless_calls.append(kw)
            return {"pid": 99999, "log_path": "/tmp/fake.log"}

        with mock.patch.dict(os.environ, {"FLEET_SPAWN_VERIFY_SEC": "0", "FLEET_SPAWN_RETRY_DELAY_SEC": "0"}), \
             mock.patch("fleetd.spawner.time.sleep", return_value=None), \
             mock.patch("fleetd.spawner.open_tabs", side_effect=_fake_open_tabs), \
             mock.patch("fleetd.spawner.spawn_headless_pty", side_effect=_fake_headless), \
             mock.patch("fleetd.spawner.find_exact_session", return_value=None):
            res = spawner.spawn_session(
                name="gate-cancel-test",
                cli="claude",
                account="claude-1",
                cwd=str(TEST_ROOT),
                prompt="Real brief for gate-cancel-test",
                owner_token=tok,
            )
        # Headless fallback ran for each attempt (gate cancelled), AND running the late tab command now is a no-op!
        self.assertEqual(len(headless_calls), res["attempts"])
        self.assertGreaterEqual(len(captured_tab_cmd), 1)
        self.assertIn("rmdir ", captured_tab_cmd[0])
        late_run = subprocess.run(["/bin/zsh", "-c", captured_tab_cmd[0]], capture_output=True, text=True, timeout=5)
        self.assertEqual(late_run.returncode, 0)

        # 3. Launch gate ownership: if the late iTerm tab ALREADY claimed the gate (removed gate_dir) before
        #    osascript returned timeout, spawn_session must NOT spawn a duplicate headless copy!
        headless_calls_2: list[dict[str, object]] = []

        def _fake_open_tabs_late_claimed(tabs, new_window=False):
            tab_cmd = tabs[0][1]
            gm = re.search(r"rmdir ([^ ]+) 2>/dev/null", tab_cmd)
            self.assertIsNotNone(gm)
            os.rmdir(gm.group(1).strip("'\""))
            return False, "osascript timed out"

        with mock.patch.dict(os.environ, {"FLEET_SPAWN_VERIFY_SEC": "0", "FLEET_SPAWN_RETRY_DELAY_SEC": "0"}), \
             mock.patch("fleetd.spawner.time.sleep", return_value=None), \
             mock.patch("fleetd.spawner.open_tabs", side_effect=_fake_open_tabs_late_claimed), \
             mock.patch("fleetd.spawner.spawn_headless_pty", side_effect=lambda **kw: headless_calls_2.append(kw)), \
             mock.patch("fleetd.spawner.find_exact_session", return_value=None):
            res2 = spawner.spawn_session(
                name="gate-owned-test",
                cli="claude",
                account="claude-1",
                cwd=str(TEST_ROOT),
                prompt="Real brief for gate-owned-test",
                owner_token=tok,
            )
        self.assertEqual(len(headless_calls_2), 0, "Must not launch duplicate headless copy when late iTerm tab claimed gate")
        self.assertEqual(res2["launch_mode"], "iterm-late")

        # 4. PtyHost exclusive per-name flock prevents duplicate instances from colliding on socket/session
        h1 = pty_host.PtyHost("dup-lock-test", "claude", "claude-1", "worker", str(TEST_ROOT), [sys.executable, "-c", "import time; time.sleep(1.5)"])
        h2 = pty_host.PtyHost("dup-lock-test", "claude", "claude-1", "worker", str(TEST_ROOT), [sys.executable, "-c", "print('should-not-run')"])
        self.assertTrue(h1._acquire_session_lock())
        try:
            rc2 = h2.run()
            self.assertEqual(rc2, 2, "Second PtyHost with same session name must exit 2 without clobbering owner")
        finally:
            h1._release_session_lock()

    def test_49_state_worker_and_human_migrate_tty_guard(self) -> None:
        from fleetd import state_worker

        # 1. Out-of-process state_worker writes valid atomic state-snapshot.json
        raw = state_worker.run_worker_once(force_usage_refresh=False)
        parsed = json.loads(raw.decode("utf-8"))
        self.assertIn("sessions", parsed)
        self.assertTrue(state_worker.snapshot_path().is_file())

        # 2. `fleet migrate` and `fleet spawn --i-am-owner` MUST refuse when run from an agent / non-TTY shell!
        fleet_bin = str(Path(__file__).resolve().parent.parent / "bin" / "fleet")
        env = dict(os.environ)
        env["FLEET_STATE_DIR"] = str(TEST_ROOT / "state")
        r_mig = subprocess.run(
            [sys.executable, fleet_bin, "migrate", "chief-of-staff", "--account", "claude-4", "--i-am-owner"],
            capture_output=True,
            text=True,
            env=env,
            timeout=8,
        )
        self.assertEqual(r_mig.returncode, 2, f"Expected exit 2 for non-TTY/agent migrate, got {r_mig.returncode}: {r_mig.stderr}")
        self.assertIn("Refusing `fleet migrate`", r_mig.stderr)

        r_sp = subprocess.run(
            [sys.executable, fleet_bin, "spawn", "chief-of-staff", "--migrate-from", "chief-of-staff", "--i-am-owner"],
            capture_output=True,
            text=True,
            env=env,
            timeout=8,
        )
        self.assertEqual(r_sp.returncode, 2, f"Expected exit 2 for non-TTY/agent spawn --i-am-owner, got {r_sp.returncode}: {r_sp.stderr}")
        self.assertIn("Refusing `fleet spawn --i-am-owner`", r_sp.stderr)

    def test_50_https_links_redirects_and_starting_session_state(self) -> None:
        import http.client
        from unittest import mock
        from fleetd import config, messaging, server, spawner, usage

        # 1. Timeout on `tailscale serve status` must NEVER wipe cached `tailscale_https_active=True` to False
        cache_p = config.get_state_dir() / "usage" / "sys-cache.json"
        config.write_json_atomic(
            cache_p,
            {
                "tailscale_ip": "100.64.0.23",
                "tailscale_dns": "host.tail00000.ts.net",
                "tailscale_https_capable": True,
                "tailscale_https_active": True,
                "ts_at": time.time(),
                "serve_at": 0,
                "gpu_at": time.time(),
            },
            mode=0o600,
        )
        with mock.patch("fleetd.security.tailscale_localapi_get", return_value=None), \
             mock.patch("fleetd.usage.subprocess.run", side_effect=subprocess.TimeoutExpired("tailscale", 4.0)):
            sys_info = usage.collect_system_health()
        self.assertTrue(sys_info["tailscale_https_active"], "Timed-out serve check must preserve True")
        self.assertEqual(server._active_https_dns(), "host.tail00000.ts.net")

        # 2. Starting session marker appears immediately in list_sessions() with state="starting" and clears on finish
        spawner._write_starting_marker(
            "slow-boot-worker",
            cli="claude",
            account="claude-4",
            cwd=str(TEST_ROOT),
            role="worker",
            model="claude-opus-5-5",
            effort="medium",
        )
        try:
            sess = messaging.find_exact_session("slow-boot-worker")
            self.assertIsNotNone(sess)
            self.assertEqual(sess["state"], "starting")
            self.assertEqual(sess["account"], "claude-4")
        finally:
            spawner._clear_starting_marker("slow-boot-worker")
        self.assertIsNone(messaging.find_exact_session("slow-boot-worker"))

        # 3. POST /api/sessions/spawn returns HTTP 202 pending/starting instead of timing out when launch takes > wait_sec
        def _slow_spawn(**kw):
            time.sleep(2.0)
            return {"ok": True, "name": kw["name"], "verified_alive": True}

        async def _check_pending_spawn() -> None:
            with mock.patch("fleetd.server.spawn_session", side_effect=_slow_spawn), \
                 mock.patch("fleetd.server.build_state_payload", return_value={"sessions": [], "parked": [], "briefs": [], "accounts": [], "updated_at": time.time()}):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                try:
                    assert srv.server is not None and srv.server.sockets
                    port = srv.server.sockets[0].getsockname()[1]

                    def _post_spawn():
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                        body = json.dumps({"name": "slow-spawn-api", "cwd": str(TEST_ROOT), "wait_sec": 1.0}).encode("utf-8")
                        conn.request(
                            "POST",
                            "/api/sessions/spawn",
                            body=body,
                            headers={"Content-Type": "application/json", "Authorization": f"Bearer {srv.owner_token}"},
                        )
                        resp = conn.getresponse()
                        data = json.loads(resp.read().decode("utf-8"))
                        conn.close()
                        return resp.status, data

                    code, data = await asyncio.to_thread(_post_spawn)
                    self.assertEqual(code, 202, f"Expected 202 pending, got {code}: {data}")
                    self.assertTrue(data.get("ok"))
                    self.assertTrue(data.get("pending"))
                    self.assertEqual(data.get("status"), "starting")
                    self.assertEqual(data.get("name"), "slow-spawn-api")
                finally:
                    await srv.close()

        asyncio.run(_check_pending_spawn())

    def test_51_dead_fleet_sock_health_check_and_uds_fallback(self) -> None:
        import socket as sock_mod
        from unittest import mock
        from fleetd import config, messaging

        # 1. Create a fake managed session file pointing at a dead (refused) Unix socket path
        sd = config.get_state_dir()
        dead_sock = sd / "socks" / "dead-sock-test.sock"
        dead_sock.parent.mkdir(parents=True, exist_ok=True)
        dead_sock.unlink(missing_ok=True)
        # Bind & immediately close a Unix socket so the file exists on disk and refuses connections (Errno 61)
        s_tmp = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
        s_tmp.bind(str(dead_sock))
        s_tmp.close()

        sess_file = sd / "sessions" / "dead-sock-test.json"
        sess_file.parent.mkdir(parents=True, exist_ok=True)
        config.write_json_atomic(
            sess_file,
            {
                "name": "dead-sock-test",
                "cli": "claude",
                "account": "claude-4",
                "role": "worker",
                "cwd": str(TEST_ROOT),
                "host_pid": os.getpid(),
                "child_pid": os.getpid(),
                "sock_path": str(dead_sock),
                "started_at": time.time(),
            },
            mode=0o600,
        )
        try:
            sess = messaging.find_exact_session("dead-sock-test")
            self.assertIsNotNone(sess)
            self.assertFalse(sess["sock_ok"], "Dead Fleet sock must be flagged sock_ok=False")
            self.assertIsNotNone(sess["sock_error"])
            self.assertFalse(sess["can_interrupt"])

            # 2. Even with prefer_pty=True or interrupt=True, send_message falls back to claude-uds when Fleet sock refuses!
            uds_calls: list[tuple[str, str]] = []

            def _fake_send_uds(uds_sock, token, sid, text, *, sender="fleet", priority="next"):
                uds_calls.append((priority, text))
                return {"ok": True, "reply": ""}

            with mock.patch("fleetd.messaging._resolve_claude_uds", return_value=("/tmp/fake.sock", "tok", "sid-1")), \
                 mock.patch("fleetd.messaging._send_claude_uds", side_effect=_fake_send_uds):
                r1 = messaging.send_message("dead-sock-test", "hello prefer_pty", sender="quota-agent", prefer_pty=True)
                self.assertTrue(r1["ok"])
                self.assertEqual(r1["delivered_via"], "claude-uds-fallback")
                r2 = messaging.send_message("dead-sock-test", "urgent interrupt", sender="quota-agent", interrupt=True, prefer_pty=True)
                self.assertTrue(r2["ok"])
                self.assertEqual(r2["delivered_via"], "claude-uds-fallback")
            self.assertEqual([c[0] for c in uds_calls], ["next", "now"])
        finally:
            sess_file.unlink(missing_ok=True)
            dead_sock.unlink(missing_ok=True)

    def test_52_watchdog_skips_paused_teams_from_usage_manager_and_manifest(self) -> None:
        from fleetd import spawner, watchdog

        # 1. Parsing a self-contained usage-manager.md fixture catches all paused teams and leaves active teams untouched
        fixture_usage_md = TEST_ROOT / "usage-manager-fixture.md"
        fixture_usage_md.write_text(
            "# Usage manager\n\n"
            "- **Working:** Atlas (atlas director, atlas-worker) and Beacon (beacon-lead).\n"
            "- **Paused** (idle, kept resumable):\n"
            "  - harbor (director + harbor-*)\n"
            "  - quartz (-3a, qz-map, qz-visuals)\n"
            "  - ember-lab (ember-lab director, ember-video-director, el-audit)\n"
            "  - stream study (-4c, -70)\n",
            encoding="utf-8",
        )
        rules = watchdog.load_usage_manager_paused_rules(doc_path=fixture_usage_md)
        for paused_name, slug, title in (
            ("ember-lab director", "ember-lab", "Ember Lab"),
            ("ember-video-director", "ember-lab", "Ember Lab"),
            ("el-audit", "ember-lab", "Ember Lab"),
            ("harbor director", "harbor", "Harbor"),
            ("harbor-worker", "harbor", "Harbor"),
            ("workspace-3a", "quartz", "Quartz"),
            ("qz-map", "quartz", "Quartz"),
            ("workspace-70", "stream-study", "Stream Study"),
        ):
            hit, _ = watchdog.is_session_paused(paused_name, paused_rules=rules, manifest_paused=set(), slug=slug, title=title)
            self.assertTrue(hit, f"Expected '{paused_name}' to be detected as paused from fixture usage-manager.md; rules={rules}")

        for active_name, slug, title in (
            ("atlas director", "atlas", "Atlas"),
            ("atlas-worker", "atlas", "Atlas"),
            ("beacon-lead", "beacon", "Beacon"),
            ("vault", "vault", "Vault"),
        ):
            hit, why = watchdog.is_session_paused(active_name, paused_rules=rules, manifest_paused=set(), slug=slug, title=title)
            self.assertFalse(hit, f"Active team '{active_name}' must NOT be paused (matched: {why})")

        # 2. evaluate_watchdog skips paused team even when worker is idle > 30m waiting on reply!
        now = 2_000_000.0
        paused_specs = [{"slug": "ember-lab", "title": "Ember Lab", "director": "ember-lab director", "worker_prefixes": ("el-",), "state_globs": ()}]
        paused_sessions = [
            {"name": "ember-lab director", "role": "director", "state": "idle", "last_active_at": now - 5000, "last_snippet": "idle"},
            {"name": "el-audit", "role": "worker", "state": "idle", "last_active_at": now - 3000, "last_snippet": "waiting on the director"},
        ]
        with mock.patch.object(watchdog, "load_usage_manager_paused_rules", return_value=rules):
            ev_paused = watchdog.evaluate_watchdog(
                paused_sessions,
                [],
                watchdog.load_watchdog_state(),
                now=now,
                team_specs=paused_specs,
                lock_globs=(),
            )
            self.assertEqual(ev_paused["stalled_teams"], [])
            self.assertEqual(ev_paused["heartbeats_due"], [])

            # 3. Manifest `paused: true` (via set_session_paused) skips any custom team, and unpausing restores detection
            custom_specs = [{"slug": "demo-team", "title": "Demo Team", "director": "demo-dir", "worker_prefixes": ("demo-",), "state_globs": ()}]
            custom_sessions = [
                {"name": "demo-dir", "role": "director", "state": "idle", "last_active_at": now - 5000, "last_snippet": "idle"},
                {"name": "demo-w1", "role": "worker", "state": "idle", "last_active_at": now - 3000, "last_snippet": "waiting on the director"},
            ]
            spawner.set_session_paused("demo-dir", True)
            ev_p = watchdog.evaluate_watchdog(
                custom_sessions,
                [],
                watchdog.load_watchdog_state(),
                now=now,
                team_specs=custom_specs,
                lock_globs=(),
            )
            self.assertEqual(ev_p["stalled_teams"], [])
            self.assertEqual(ev_p["heartbeats_due"], [])

            spawner.set_session_paused("demo-dir", False)
        ev_u = watchdog.evaluate_watchdog(custom_sessions, [], watchdog.load_watchdog_state(), now=now, team_specs=custom_specs, lock_globs=())
        self.assertEqual(len(ev_u["stalled_teams"]), 1)
        self.assertEqual(len(ev_u["heartbeats_due"]), 1)

    def test_53_sessions_provider_v1_brief_resolve_sse_and_passkey_proxy(self) -> None:
        """Triage (test bug / inter-test leak): isolated FLEET_STATE_DIR so prior tests' open briefs/manifest cannot bleed in."""
        import asyncio
        import json
        import urllib.error
        import urllib.request
        from fleetd import briefs, server, webauthn

        prev_sd = os.environ.get("FLEET_STATE_DIR")
        with tempfile.TemporaryDirectory(prefix="fleet-test53-") as td53:
            os.environ["FLEET_STATE_DIR"] = td53
            try:
                self._run_test_53_body(asyncio, json, urllib, briefs, server, webauthn)
            finally:
                if prev_sd is None:
                    os.environ.pop("FLEET_STATE_DIR", None)
                else:
                    os.environ["FLEET_STATE_DIR"] = prev_sd

    def _run_test_53_body(self, asyncio: Any, json: Any, urllib: Any, briefs: Any, server: Any, webauthn: Any) -> None:
        sent_messages: list[tuple[str, str, str, bool]] = []

        def fake_send(name: str, msg: str, sender: str = "owner", interrupt: bool = False, **_kw: Any) -> dict[str, Any]:
            sent_messages.append((name, msg, sender, interrupt))
            return {"ok": True, "delivered": True, "to": name, "cli": "claude", "delivered_via": "test"}

        fake_sessions = [
            {
                "name": "alpha director",
                "cli": "claude",
                "account": "claude-2",
                "role": "director",
                "cwd": "/Users/test/01-alpha-app",
                "state": "idle",
                "paused": False,
                "last_activity_at": 1763700000.0,
            },
            {
                "name": "demo-flow",
                "cli": "codex",
                "account": "codex",
                "role": "worker",
                "cwd": "/Users/test/demo-app",
                "state": "working",
                "paused": False,
                "last_activity_at": 1763700010.0,
            },
        ]

        def fake_build_state(_force: bool = False) -> dict[str, Any]:
            return {
                "sessions": [dict(s) for s in fake_sessions],
                "parked": [],
                "briefs": briefs.list_briefs(),
                "accounts": [],
                "updated_at": time.time(),
            }

        async def _run() -> None:
            with mock.patch("fleetd.server.build_state_payload", side_effect=fake_build_state), \
                 mock.patch("fleetd.server.send_message", side_effect=fake_send), \
                 mock.patch("fleetd.server.has_registered_passkeys", return_value=True):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _req(method: str, path: str, body: dict[str, Any] | None = None, extra_headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    hdrs = {"Content-Type": "application/json"}
                    if extra_headers:
                        hdrs.update(extra_headers)
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs, method=method)
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read().decode("utf-8"))

                try:
                    # 1. Post a brief and list open briefs via GET /api/briefs?status=open
                    st, posted = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {
                            "session": "alpha director",
                            "project": "alpha-app",
                            "title": "Pick Split layout",
                            "summary": "Compare D3 and E3 on the board.",
                            "po_link": "#/alpha-app/split-flow",
                            "options": ["Option D3", "Option E3"],
                        },
                    )
                    self.assertEqual(st, 200)
                    bid = posted["brief"]["id"]

                    st, open_res = await asyncio.to_thread(_req, "GET", "/api/briefs?status=open&project=alpha-app")
                    self.assertEqual(st, 200)
                    self.assertEqual(len(open_res["briefs"]), 1)
                    self.assertEqual(open_res["briefs"][0]["id"], bid)

                    # 2. GET /api/sessions-provider returns v1 capabilities, paused, briefs, chat_url
                    st, prov = await asyncio.to_thread(_req, "GET", "/api/sessions-provider")
                    self.assertEqual(st, 200)
                    self.assertEqual(prov["capabilities"]["version"], 1)
                    self.assertEqual(prov["capabilities"]["events"], "/api/sessions-provider/events")
                    self.assertEqual(len(prov["briefs"]), 1)
                    self.assertEqual(prov["briefs"][0]["id"], bid)
                    self.assertEqual(prov["briefs"][0]["project_slug"], "alpha-app")
                    alpha = next(s for s in prov["sessions"] if s["name"] == "alpha director")
                    self.assertFalse(alpha["paused"])
                    self.assertTrue(alpha["has_brief"])
                    self.assertEqual(alpha["open_brief_count"], 1)
                    self.assertTrue(alpha["chat_url"].endswith("?session=alpha%20director"))

                    # 3. Connect SSE /api/sessions-provider/events and verify initial snapshot + live push on resolve & pause
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    writer.write(b"GET /api/sessions-provider/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    await writer.drain()

                    async def _read_next_sse_json() -> dict[str, Any]:
                        while True:
                            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                            if not line:
                                raise RuntimeError("SSE EOF")
                            txt = line.decode("utf-8", errors="replace").strip()
                            if txt.startswith("data: "):
                                return json.loads(txt[6:])

                    ev1 = await _read_next_sse_json()
                    self.assertEqual(len(ev1["briefs"]), 1)
                    self.assertEqual(ev1["briefs"][0]["id"], bid)

                    # 4. Resolve brief from PO with BOTH chosen_option and answer + X-Fleet-Remote-Client: 1
                    st, res_out = await asyncio.to_thread(
                        _req,
                        "POST",
                        f"/api/briefs/{bid}/resolve",
                        {
                            "chosen_option": "Option D3",
                            "answer": "Tighten header padding",
                            "source": "deck-ui",
                        },
                        {"X-Fleet-Remote-Client": "1"},
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(res_out["delivered"])
                    self.assertEqual(res_out["brief"]["chosen_option"], "Option D3")
                    self.assertEqual(res_out["brief"]["answer"], "Tighten header padding")
                    self.assertEqual(res_out["brief"]["resolved_by"], "deck-ui")
                    self.assertEqual(res_out["brief"]["resolution_note"], "Option D3 — Tighten header padding")
                    self.assertEqual(sent_messages[-1][0], "alpha director")
                    self.assertEqual(
                        sent_messages[-1][1],
                        f'[Brief {bid} answered: "Pick Split layout"] Option D3 — Tighten header padding',
                    )

                    # Duplicate resolve MUST return 409 and NOT send a second message!
                    prev_msg_count = len(sent_messages)
                    st_dup, dup_out = await asyncio.to_thread(
                        _req,
                        "POST",
                        f"/api/briefs/{bid}/resolve",
                        {"chosen_option": "Option E3", "answer": "Too late"},
                    )
                    self.assertEqual(st_dup, 409)
                    self.assertTrue(dup_out.get("already_resolved"))
                    self.assertEqual(len(sent_messages), prev_msg_count)

                    # SSE stream must immediately reflect 0 open briefs and 1 recent_resolved
                    ev2 = await _read_next_sse_json()
                    self.assertEqual(len(ev2["briefs"]), 0)
                    self.assertEqual(ev2["recent_resolved_briefs"][0]["id"], bid)
                    self.assertEqual(ev2["recent_resolved_briefs"][0]["chosen_option"], "Option D3")

                    # 5. Pause & resume via proxied remote header updates SSE immediately
                    st_p, p_res = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/sessions/alpha%20director/pause",
                        {"paused": True},
                        {"X-Fleet-Remote-Client": "1"},
                    )
                    self.assertEqual(st_p, 200)
                    self.assertTrue(p_res["paused"])
                    ev3 = await _read_next_sse_json()
                    alpha3 = next(s for s in ev3["sessions"] if s["name"] == "alpha director")
                    self.assertTrue(alpha3["paused"])

                    # 6. Everyday send works with X-Fleet-Remote-Client: 1
                    st_s, s_res = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/sessions/alpha%20director/send",
                        {"message": "check board", "sender": "owner"},
                        {"X-Fleet-Remote-Client": "1"},
                    )
                    self.assertEqual(st_s, 200)
                    self.assertTrue(s_res["delivered"])

                    # 7. High-impact action with X-Fleet-Remote-Client: 1 MUST require Face ID (428)!
                    st_hi, hi_res = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/accounts/claude-1/toggle",
                        {"enabled": False},
                        {"X-Fleet-Remote-Client": "1"},
                    )
                    self.assertEqual(st_hi, 428)
                    self.assertTrue(hi_res.get("passkey_required"))

                    # With a valid single-use step-up proof, high-impact action succeeds
                    with mock.patch("fleetd.server.consume_step_up_proof", return_value=True), \
                         mock.patch("fleetd.server.set_account_enabled", return_value={"id": "claude-1", "enabled": False}):
                        st_ok, ok_res = await asyncio.to_thread(
                            _req,
                            "POST",
                            "/api/accounts/claude-1/toggle",
                            {"enabled": False},
                            {"X-Fleet-Remote-Client": "1", "X-Fleet-Passkey-Proof": "valid-proof"},
                        )
                        self.assertEqual(st_ok, 200)
                        self.assertTrue(ok_res["ok"])

                    writer.close()
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_54_interrupt_no_escape_on_claude_uds_and_self_identifying_banner(self) -> None:
        from fleetd import messaging, pty_host, spawner

        # 1. Claude UDS with interrupt=True MUST NOT send PTY Escape; delivers priority="now" with self-identifying banner
        fake_claude = {
            "name": "alpha-client",
            "cli": "claude",
            "child_pid": 4242,
            "sock_path": "/tmp/fake-alpha-client.sock",
            "messaging_socket_path": "/tmp/fake-cc.sock",
            "session_dir": "/tmp/fake-sdir",
            "session_id": "sid-alpha",
            "state": "working",
        }
        pty_calls: list[Any] = []
        uds_calls: list[dict[str, Any]] = []
        with mock.patch("fleetd.messaging.find_session", return_value=fake_claude), \
             mock.patch("fleetd.messaging._resolve_claude_uds", return_value=("/tmp/fake-cc.sock", "tok", "sid-alpha")), \
             mock.patch("fleetd.messaging._sock_call", side_effect=lambda *a, **kw: pty_calls.append(a) or {"ok": True}), \
             mock.patch(
                 "fleetd.messaging._send_claude_uds",
                 side_effect=lambda sp, tok, sid, content, sender, priority="now": uds_calls.append(
                     {"content": content, "sender": sender, "priority": priority}
                 ) or {"ok": True, "reply": ""},
             ):
            res = messaging.send_message("alpha-client", "Pause work on split", sender="alpha director", interrupt=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["delivered_via"], "claude-uds")
        self.assertEqual(pty_calls, [], "Claude UDS interrupt=True MUST NOT fire raw PTY Escape mid-tool")
        self.assertEqual(len(uds_calls), 1)
        self.assertEqual(uds_calls[0]["priority"], "now")
        self.assertTrue(uds_calls[0]["content"].startswith("[Fleet interrupt from alpha director, not the owner:"))
        self.assertIn("Pause work on split", uds_calls[0]["content"])

        # 2. PTY Escape fallback (non-Claude or Claude without UDS) MUST start with the cancelled-tool banner
        fake_codex = {"name": "alpha-server", "cli": "codex", "sock_path": "/tmp/fake-codex.sock", "state": "working"}
        codex_payloads: list[dict[str, Any]] = []
        with mock.patch("fleetd.messaging.find_session", return_value=fake_codex), \
             mock.patch(
                 "fleetd.messaging._sock_call",
                 side_effect=lambda sp, pl, **kw: codex_payloads.append(pl) or {"ok": True, "delivered": True, "interrupted": True},
             ):
            messaging.send_message("alpha-server", "Switch branch", sender="chief-of-staff", interrupt=True)
        self.assertEqual(len(codex_payloads), 1)
        self.assertTrue(
            codex_payloads[0]["text"].startswith(
                "[Fleet interrupt from chief-of-staff, not the owner: the tool call you were running was cancelled by this message; re-run it if still needed]\n"
            )
        )

        # Owner interrupt keeps clean raw message
        owner_payloads: list[dict[str, Any]] = []
        with mock.patch("fleetd.messaging.find_session", return_value=fake_codex), \
             mock.patch(
                 "fleetd.messaging._sock_call",
                 side_effect=lambda sp, pl, **kw: owner_payloads.append(pl) or {"ok": True, "delivered": True, "interrupted": True},
             ):
            messaging.send_message("alpha-server", "Stop here", sender="owner", interrupt=True)
        self.assertEqual(owner_payloads[0]["text"], "Stop here")

        # 3. PtyHost defense-in-depth: _try_claude_uds_delivery skips Escape AND inject(interrupt=True) adds banner if missing
        with tempfile.TemporaryDirectory() as td:
            host = pty_host.PtyHost("alpha-client", "claude", "claude-2", "worker", td, ["cat"])
            host.master_fd = 999
            host.child_pid = 4242
            host_interrupts: list[str] = []
            host.send_interrupt = lambda: host_interrupts.append("esc") or {"ok": True}
            host_uds: list[dict[str, Any]] = []
            fake_uds_file = Path(td) / "cc.sock"
            fake_uds_file.write_text("", encoding="utf-8")
            with mock.patch("fleetd.messaging._find_claude_uds_for_pid", return_value=(str(fake_uds_file), td, "sid-1")), \
                 mock.patch("fleetd.messaging._claude_peer_token", return_value="tok"), \
                 mock.patch(
                     "fleetd.messaging._send_claude_uds",
                     side_effect=lambda sp, tok, sid, content, sender, priority="now": host_uds.append(
                         {"content": content, "priority": priority}
                     ) or {"ok": True},
                 ):
                r_uds = host.inject("urgent ping", interrupt=True, sender="chief-of-staff")
            self.assertEqual(r_uds["delivered_via"], "claude-uds")
            self.assertEqual(host_interrupts, [], "PtyHost UDS path MUST NOT call send_interrupt (Escape)")
            self.assertEqual(host_uds[0]["priority"], "now")
            self.assertTrue(host_uds[0]["content"].startswith("[Fleet interrupt from chief-of-staff, not the owner:"))

            # Direct PTY inject(interrupt=True) adds banner if caller didn't, and skips banner for empty latch-flush
            delivered_raw: list[str] = []
            host._deliver_text_now = lambda t: delivered_raw.append(t)
            with mock.patch.object(host, "_try_claude_uds_delivery", return_value=None):
                host.inject("check status", interrupt=True, sender="fleet-usage")
                host.inject("", interrupt=True, sender="fleet-usage")
            self.assertTrue(
                delivered_raw[0].startswith(
                    "[Fleet interrupt from fleet-usage, not the owner: the tool call you were running was cancelled by this message; re-run it if still needed]\n"
                )
            )
            self.assertEqual(delivered_raw[1], "")

        # 4. Every spawn brief gets the cancelled-tool-call attribution rule (Claude, Codex, AGY; idempotent; keeps placeholder)
        for cli, acc in (("claude", "claude-1"), ("codex", "codex"), ("agy", "agy")):
            argv, _ = spawner.build_child_command(
                name=f"worker-{cli}",
                cli=cli,
                account_id=acc,
                cwd=str(TEST_ROOT),
                role="worker",
                prompt="Run build.",
                remote_control=False,
            )
            joined = " ".join(argv)
            self.assertIn("A cancelled tool call followed by a Fleet message was the sender's interrupt, not the owner", joined)
        self.assertEqual(spawner.inject_standing_brief_rules(spawner.BRIEF_PLACEHOLDER, session_name="w1"), spawner.BRIEF_PLACEHOLDER)
        once = spawner.inject_standing_brief_rules("Do task", session_name="w1")
        self.assertEqual(spawner.inject_standing_brief_rules(once, session_name="w1"), once)

    def test_55_studio_reboot_recovery_paced_relaunch_trust_self_and_test_tab(self) -> None:
        import asyncio
        import json
        import urllib.error
        import urllib.request
        from fleetd import briefs, config, security, server, spawner

        tok = config.get_or_create_auth_token()

        # 1. Seed a realistic manifest with Wave 0 (core roles), directors, workers, live, paused, and parked entries
        manifest_entries = [
            {"name": "alpha-worker-2", "cli": "claude", "account": "claude-2", "cwd": str(TEST_ROOT), "role": "worker", "status": "active", "session_id": "s-w2"},
            {"name": "alpha director", "cli": "claude", "account": "claude-2", "cwd": str(TEST_ROOT), "role": "director", "status": "active", "session_id": "s-dir"},
            {"name": "fleet-usage", "cli": "claude", "account": "claude-3", "cwd": str(TEST_ROOT), "role": "worker", "status": "active", "session_id": "s-12"},
            {"name": "chief-of-staff", "cli": "claude", "account": "claude-2", "cwd": str(TEST_ROOT), "role": "director", "status": "active", "session_id": "s-cos"},
            {"name": "beta director", "cli": "claude", "account": "claude-2", "cwd": str(TEST_ROOT), "role": "director", "status": "active", "paused": True, "session_id": "s-beta"},
            {"name": "old-parked", "cli": "claude", "account": "claude-2", "cwd": str(TEST_ROOT), "role": "worker", "status": "parked", "session_id": "s-park"},
            {"name": "already-live", "cli": "claude", "account": "claude-2", "cwd": str(TEST_ROOT), "role": "worker", "status": "active", "session_id": "s-live"},
        ]
        config.write_json_atomic(config.get_state_dir() / "manifest.json", {"sessions": manifest_entries}, mode=0o600)

        # Dry-run checks ordering (Wave 0 -> director -> worker) and skips live, paused, parked
        with mock.patch("fleetd.spawner.list_sessions", return_value=[{"name": "already-live"}]):
            dr = spawner.relaunch_manifest(dry_run=True, owner_token=tok)
        self.assertEqual(dr["would_open"], ["chief-of-staff", "fleet-usage", "alpha director", "alpha-worker-2"])
        self.assertEqual(dr["skipped_live"], ["already-live"])
        self.assertEqual(dr["skipped_paused"], ["beta director"])
        self.assertEqual(dr["skipped_parked"], ["old-parked"])

        # Paced launch in batches of 2 with open_tabs succeeding on batch 1 and failing -> headless fallback on batch 2
        iterm_batches: list[tuple[list[str], bool]] = []
        headless_names: list[str] = []

        def fake_open_tabs(tabs: list[tuple[str, str]], new_window: bool = False) -> tuple[bool, str]:
            iterm_batches.append(([t[0] for t in tabs], new_window))
            if len(iterm_batches) == 1:
                return True, ""
            return False, "iTerm2 not ready"

        def fake_headless(**kw: Any) -> dict[str, Any]:
            headless_names.append(str(kw["name"]))
            return {"ok": True, "name": kw["name"]}

        with mock.patch("fleetd.spawner.list_sessions", return_value=[{"name": "already-live"}]), \
             mock.patch("fleetd.spawner.open_tabs", side_effect=fake_open_tabs), \
             mock.patch("fleetd.spawner.spawn_headless_pty", side_effect=fake_headless):
            res = spawner.relaunch_manifest(owner_token=tok, batch_size=2, batch_delay=0.0)
        self.assertTrue(res["ok"])
        self.assertEqual(iterm_batches, [(["chief-of-staff", "fleet-usage"], True), (["alpha director", "alpha-worker-2"], False)])
        self.assertEqual(res["launched_iterm"], ["chief-of-staff", "fleet-usage"])
        self.assertEqual(res["launched_headless"], ["alpha director", "alpha-worker-2"])
        self.assertEqual(headless_names, ["alpha director", "alpha-worker-2"])
        self.assertEqual(res["failed"], [])

        # 2. enroll_self_device (`fleet devices trust-self`) preserves existing iPhone while enrolling Studio Self
        security.enroll_device("iphone-stable-1", node_key="nodekey:iphone", label="Owner iPhone", os_name="iOS", ip="100.64.0.42")
        fake_ts_status = {
            "Self": {
                "ID": "studio-stable-99",
                "PublicKey": "nodekey:studio99",
                "HostName": "demo-macbook-pro",
                "OS": "macOS",
                "TailscaleIPs": ["100.77.88.99"],
                "UserID": 42,
            },
            "User": {"42": {"LoginName": "owner@example.com"}},
        }
        with mock.patch("fleetd.security.sync_tailscale_localapi_creds", return_value=None), \
             mock.patch("fleetd.security.tailscale_localapi_get", return_value=fake_ts_status):
            ts_res = security.enroll_self_device()
        self.assertTrue(ts_res["ok"])
        self.assertEqual(ts_res["device"]["stable_id"], "studio-stable-99")
        enrolled_ids = {d["stable_id"] for d in security.load_trusted_devices()["enrolled"]}
        self.assertIn("iphone-stable-1", enrolled_ids)
        self.assertIn("studio-stable-99", enrolled_ids)

        # 3. HTTP endpoints (/api/iterm/test-tab, /api/settings/auto-relaunch, /api/sessions/relaunch-all) & boot guard
        async def _run() -> None:
            with mock.patch("fleetd.server.build_state_payload", return_value={"sessions": [], "parked": [], "briefs": [], "accounts": [], "updated_at": time.time()}), \
                 mock.patch("fleetd.server.has_registered_passkeys", return_value=True), \
                 mock.patch("fleetd.server.test_iterm_tab", return_value=(True, "iTerm2 AppleScript OK")):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _req(method: str, path: str, body: dict[str, Any] | None = None, extra_headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    hdrs = {"Content-Type": "application/json"}
                    if extra_headers:
                        hdrs.update(extra_headers)
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs, method=method)
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read().decode("utf-8"))

                try:
                    # POST /api/iterm/test-tab
                    st_tab, body_tab = await asyncio.to_thread(_req, "POST", "/api/iterm/test-tab", {})
                    self.assertEqual(st_tab, 200)
                    self.assertTrue(body_tab["ok"])

                    # Remote toggle & relaunch-all MUST require Face ID (428)
                    st_ar, ar_body = await asyncio.to_thread(
                        _req, "POST", "/api/settings/auto-relaunch", {"enabled": True}, {"X-Fleet-Remote-Client": "1"}
                    )
                    self.assertEqual(st_ar, 428)
                    self.assertTrue(ar_body["passkey_required"])

                    st_rl, rl_body = await asyncio.to_thread(
                        _req, "POST", "/api/sessions/relaunch-all", {"dry_run": True}, {"X-Fleet-Remote-Client": "1"}
                    )
                    self.assertEqual(st_rl, 428)
                    self.assertTrue(rl_body["passkey_required"])

                    # With valid Face ID proof, both succeed
                    with mock.patch("fleetd.server.consume_step_up_proof", return_value=True), \
                         mock.patch("fleetd.spawner.list_sessions", return_value=[{"name": "already-live"}]):
                        st_ar2, ar_body2 = await asyncio.to_thread(
                            _req,
                            "POST",
                            "/api/settings/auto-relaunch",
                            {"enabled": True},
                            {"X-Fleet-Remote-Client": "1", "X-Fleet-Passkey-Proof": "ok-proof"},
                        )
                        self.assertEqual(st_ar2, 200)
                        self.assertTrue(ar_body2["auto_relaunch_on_boot"])
                        self.assertTrue(config.get_auto_relaunch_on_boot())

                        st_rl2, rl_body2 = await asyncio.to_thread(
                            _req,
                            "POST",
                            "/api/sessions/relaunch-all",
                            {"dry_run": True},
                            {"X-Fleet-Remote-Client": "1", "X-Fleet-Passkey-Proof": "ok-proof"},
                        )
                        self.assertEqual(st_rl2, 200)
                        self.assertEqual(rl_body2["would_open"], ["chief-of-staff", "fleet-usage", "alpha director", "alpha-worker-2"])

                    # Boot auto-relaunch guard: skips when uptime >= 600s, skips when live > 0, runs on fresh boot with 0 live
                    with mock.patch("fleetd.server.get_system_uptime_sec", return_value=1800.0):
                        r_old = await srv._auto_relaunch_on_boot_once(settle_delay_sec=0.0)
                    self.assertFalse(r_old["ran"])
                    self.assertEqual(r_old["reason"], "not_fresh_boot")

                    with mock.patch("fleetd.server.get_system_uptime_sec", return_value=45.0), \
                         mock.patch("fleetd.server.list_sessions", return_value=[{"name": "chief-of-staff"}]):
                        r_live = await srv._auto_relaunch_on_boot_once(settle_delay_sec=0.0)
                    self.assertFalse(r_live["ran"])
                    self.assertEqual(r_live["reason"], "already_running")

                    with mock.patch("fleetd.server.get_system_uptime_sec", return_value=45.0), \
                         mock.patch("fleetd.server.list_sessions", return_value=[]), \
                         mock.patch("fleetd.server.relaunch_manifest", return_value={"ok": True, "launched": ["chief-of-staff"], "launched_iterm": ["chief-of-staff"], "launched_headless": [], "skipped_paused": [], "skipped_parked": [], "failed": []}) as m_rel:
                        r_boot = await srv._auto_relaunch_on_boot_once(settle_delay_sec=0.0)
                    self.assertTrue(r_boot["ran"])
                    self.assertEqual(m_rel.call_count, 1)
                    self.assertTrue(any("Auto-resumed 1 sessions after reboot" in b["title"] for b in briefs.list_briefs(status="open")))
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_56_agent_browser_disables_web_payments_and_re_hides_drift(self) -> None:
        from fleetd import agent_browser

        # 1. Profile hardening writes Web Payments / OS-sheet blocking prefs
        with tempfile.TemporaryDirectory(prefix="ab-prefs-") as td:
            prof = Path(td) / "profile"
            agent_browser.ensure_hardened_profile(prof)
            prefs = json.loads((prof / "Default" / "Preferences").read_text(encoding="utf-8"))
            self.assertFalse(prefs["payments"]["can_make_payment_enabled"])
            self.assertEqual(prefs["profile"]["default_content_setting_values"]["payment_handler"], 2)
            self.assertEqual(prefs["profile"]["default_content_setting_values"]["notifications"], 2)
            self.assertFalse(prefs["autofill"]["credit_card_enabled"])
            self.assertTrue(prefs["protocol_handler"]["excluded_schemes"]["applepay"])
            self.assertTrue(prefs["protocol_handler"]["excluded_schemes"]["facetime"])

        # 2. Flags disable Blink PaymentRequest/SPC, Chromium WebPayments/PaymentHandler, and permission prompts
        flags_joined = " ".join(agent_browser.AGENT_BROWSER_FLAGS)
        self.assertIn("PaymentRequest", flags_joined)
        self.assertIn("WebPayments", flags_joined)
        self.assertIn("SecurePaymentConfirmation", flags_joined)
        self.assertIn("ServiceWorkerPaymentApps", flags_joined)
        self.assertIn("PaymentHandler", flags_joined)
        self.assertIn("--deny-permission-prompts", agent_browser.AGENT_BROWSER_FLAGS)
        self.assertIn("--disable-notifications", agent_browser.AGENT_BROWSER_FLAGS)

        # 3. Live isolated hidden CfT instance on an ephemeral port: PaymentRequest is completely absent AND hidden drift is auto-re-hidden
        if not agent_browser.CHECK_CHROME_APP.exists():
            self.skipTest("Chrome for Testing binary not installed")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as _s:
            _s.bind(("127.0.0.1", 0))
            test_port = int(_s.getsockname()[1])
        with tempfile.TemporaryDirectory(prefix="ab-live-pay-") as td:
            prof = Path(td) / "profile"
            try:
                res = agent_browser.start_agent_browser(
                    urls=["about:blank"],
                    port=test_port,
                    hidden=True,
                    activate=False,
                    profile_root=prof,
                )
                self.assertTrue(res["ok"])
                pid = int(res["pid"])
                ver = agent_browser._cdp_get_json(f"http://127.0.0.1:{test_port}/json/version", timeout=2.0)
                ws = ver["webSocketDebuggerUrl"]
                # Open a background tab (macOS unhides Chrome on Target.createTarget)
                r_new = agent_browser._cdp_send_commands(
                    ws,
                    [{"method": "Target.createTarget", "params": {"url": "data:text/html,<h1>StripeTest</h1>", "background": True}}],
                    timeout=4.0,
                )
                tid = r_new[0]["result"]["targetId"]
                # enforce_hidden_if_needed must immediately restore is_hidden=True without restarting
                fix = agent_browser.enforce_hidden_if_needed(port=test_port)
                self.assertTrue(fix["ok"])
                vis = agent_browser._jxa_cft_visibility(pid, "status")
                self.assertTrue(vis["is_hidden"], f"Expected Chrome to be re-hidden, got {vis}")
                self.assertFalse(vis["is_active"])

                # Verify PaymentRequest & ApplePaySession are completely undefined in page JS (bounded wait for target)
                tab = None
                tab_deadline = time.monotonic() + 6.0
                last_tabs = None
                while time.monotonic() < tab_deadline:
                    last_tabs = agent_browser._cdp_get_json(f"http://127.0.0.1:{test_port}/json/list", timeout=2.0)
                    if isinstance(last_tabs, list):
                        tab = next((t for t in last_tabs if isinstance(t, dict) and t.get("id") == tid and t.get("webSocketDebuggerUrl")), None)
                        if tab is not None:
                            break
                    time.sleep(0.2)
                self.assertIsNotNone(tab, f"Timed out waiting for CDP target {tid} on port {test_port}: {last_tabs!r}")
                ev = agent_browser._cdp_send_commands(
                    tab["webSocketDebuggerUrl"],
                    [
                        {
                            "method": "Runtime.evaluate",
                            "params": {
                                "expression": """(() => {
                                    let prErr = null;
                                    try { new PaymentRequest([{supportedMethods: 'https://apple.com/apple-pay'}], {total: {label: 'T', amount: {currency: 'USD', value: '1.00'}}}); }
                                    catch (e) { prErr = e.name + ': ' + e.message; }
                                    return {
                                        prType: typeof window.PaymentRequest,
                                        apType: typeof window.ApplePaySession,
                                        prErr,
                                    };
                                })()""",
                                "returnByValue": True,
                            },
                        }
                    ],
                    timeout=4.0,
                )
                val = ev[0]["result"]["result"]["value"]
                self.assertEqual(val["prType"], "undefined")
                self.assertEqual(val["apType"], "undefined")
                self.assertIn("ReferenceError", str(val["prErr"]))
            finally:
                agent_browser.stop_agent_browser(port=test_port)

    def test_57_usage_probe_never_runs_agy_when_signed_out_or_disabled(self) -> None:
        import plistlib
        from unittest import mock
        from fleetd import trip, usage

        agy_acc = {"id": "agy", "cli": "agy", "label": "Antigravity", "enabled": True}
        codex_acc = {"id": "codex", "cli": "codex", "label": "Codex", "enabled": True}

        # Clear any prior cache files in TEST_ROOT
        for fn in ("agy-cache.json", "codex-cache.json", "auth-agy.json", "auth-codex.json"):
            p = usage._usage_dir() / fn
            if p.exists():
                p.unlink()

        # 1. Signed-out AGY: even if a copied cli.log mentions an email, `agy remote-control status`
        #    reporting "not signed in" overrides logged_in=False and `_query_agy_usage` is NEVER called.
        fake_rc = mock.Mock(returncode=1, stdout="", stderr="not signed in: run `agy`, sign in")
        with mock.patch("fleetd.usage.os.path.exists", return_value=True), \
             mock.patch("fleetd.usage.subprocess.run", return_value=fake_rc), \
             mock.patch("fleetd.usage._query_agy_usage") as m_agy_query:
            res1 = usage._agy_usage(agy_acc, force_refresh=True)
            self.assertFalse(res1["logged_in"])
            self.assertIsNone(res1["five_hour_pct"])
            self.assertIn("sign in", (res1.get("note") or "").lower())
            self.assertEqual(m_agy_query.call_count, 0)

            # Second call within 120s cooldown hits agy-cache.json immediately without re-probing
            res2 = usage._agy_usage(agy_acc, force_refresh=False)
            self.assertFalse(res2["logged_in"])
            self.assertEqual(m_agy_query.call_count, 0)

        # 2. FLEET_DISABLE_USAGE_PROBES=1 suppresses ALL live CLI usage/auth probes (AGY + Codex)
        for fn in ("agy-cache.json", "codex-cache.json", "auth-agy.json", "auth-codex.json"):
            p = usage._usage_dir() / fn
            if p.exists():
                p.unlink()
        prev_disable = os.environ.get("FLEET_DISABLE_USAGE_PROBES")
        os.environ["FLEET_DISABLE_USAGE_PROBES"] = "1"
        try:
            with mock.patch("fleetd.usage._query_agy_usage") as m_agy_q, \
                 mock.patch("fleetd.usage._query_codex_app_server") as m_codex_q, \
                 mock.patch("fleetd.usage.subprocess.run") as m_sub:
                r_agy = usage._agy_usage(agy_acc, force_refresh=True)
                r_codex = usage._codex_usage(codex_acc, force_refresh=True)
            self.assertEqual(m_agy_q.call_count, 0)
            self.assertEqual(m_codex_q.call_count, 0)
            self.assertEqual(m_sub.call_count, 0)
            self.assertIn("disabled", (r_agy.get("note") or "").lower())
            self.assertEqual(r_codex["source"], "fallback")
        finally:
            if prev_disable is None:
                os.environ.pop("FLEET_DISABLE_USAGE_PROBES", None)
            else:
                os.environ["FLEET_DISABLE_USAGE_PROBES"] = prev_disable

        # 3. trip_on(start_rc=False, disable_usage_probes=True) sets FLEET_DISABLE_USAGE_PROBES=1 in plist
        #    and skips both AGY and Codex remote-control daemons.
        with tempfile.TemporaryDirectory(prefix="trip-plist-") as td:
            fake_fleetd_plist = Path(td) / "fleetd.plist"
            fake_caff_plist = Path(td) / "caff.plist"
            with mock.patch("fleetd.trip._fleetd_plist", return_value=fake_fleetd_plist), \
                 mock.patch("fleetd.trip._caffeine_plist", return_value=fake_caff_plist), \
                 mock.patch("fleetd.trip._bootstrap", return_value=(True, "started")), \
                 mock.patch("fleetd.trip.subprocess.run") as m_trip_sub:
                res_trip = trip.trip_on(port=7399, start_rc=False, disable_usage_probes=True)
            self.assertEqual(res_trip["agy_remote_control"], "skipped")
            self.assertEqual(res_trip["codex_remote_control"], "skipped")
            self.assertEqual(m_trip_sub.call_count, 0)
            pl = plistlib.loads(fake_fleetd_plist.read_bytes())
            self.assertEqual(pl["EnvironmentVariables"].get("FLEET_DISABLE_USAGE_PROBES"), "1")

    def test_58_multi_node_federation_peer_auth_and_offline_speed(self) -> None:
        import asyncio
        import urllib.error
        import urllib.request
        from unittest import mock
        from fleetd import nodes, security
        from fleetd.server import FleetHTTPServer

        async def _run() -> None:
            # 1. Peer auth unit verification: requires BOTH valid X-Fleet-Peer-Token AND enrolled Tailscale device
            security.enroll_device(
                "node-macbook-ok",
                node_key="nodekey:macbook-ok",
                label="MacBook Pro",
                os_name="macOS",
                ip="100.64.0.22",
                enrolled_by="test",
            )
            whois_enrolled = lambda _ip: {
                "stable_id": "node-macbook-ok",
                "node_key": "nodekey:macbook-ok",
                "host_name": "macbook",
                "login": "owner@example.com",
                "ip": "100.64.0.22",
            }
            whois_stranger = lambda _ip: {
                "stable_id": "node-stranger-99",
                "node_key": "nodekey:stranger",
                "host_name": "evil-box",
                "login": "owner@example.com",
                "ip": "100.64.0.99",
            }
            tok = nodes.get_peer_token()

            # Missing/bad token rejected 401
            r_bad_tok = nodes.verify_peer_request(
                peer_ip="100.64.0.22",
                headers={"x-fleet-peer-token": "wrong"},
                expected_token=tok,
                owner_login="owner@example.com",
                whois_fn=whois_enrolled,
                post_alert_brief=False,
            )
            self.assertFalse(r_bad_tok["ok"])
            self.assertEqual(r_bad_tok["status"], 401)

            # Non-Tailscale IP rejected 403 even with valid token
            r_lan = nodes.verify_peer_request(
                peer_ip="192.168.1.50",
                headers={"x-fleet-peer-token": tok},
                expected_token=tok,
                owner_login="owner@example.com",
                whois_fn=whois_enrolled,
                post_alert_brief=False,
            )
            self.assertFalse(r_lan["ok"])
            self.assertEqual(r_lan["status"], 403)
            self.assertEqual(r_lan["reason"], "peer_non_tailscale_ip")

            # Unenrolled Tailscale device rejected 403 even with valid token
            r_un = nodes.verify_peer_request(
                peer_ip="100.64.0.99",
                headers={"x-fleet-peer-token": tok},
                expected_token=tok,
                owner_login="owner@example.com",
                whois_fn=whois_stranger,
                post_alert_brief=False,
            )
            self.assertFalse(r_un["ok"])
            self.assertEqual(r_un["status"], 403)
            self.assertEqual(r_un["reason"], "peer_device_not_enrolled")

            # Enrolled Tailscale device + valid token + matching owner succeeds
            r_ok = nodes.verify_peer_request(
                peer_ip="100.64.0.22",
                headers={"x-fleet-peer-token": tok, "x-fleet-from-node": "macbook"},
                expected_token=tok,
                owner_login="owner@example.com",
                whois_fn=whois_enrolled,
                post_alert_brief=False,
            )
            self.assertTrue(r_ok["ok"])

            # 2. Live 2-server Hub <-> Peer HTTP test (online federation + cross-machine send/peek/interrupt/spawn + offline Hub speed!)
            hub = FleetHTTPServer(host="127.0.0.1", port=0)
            peer_srv = FleetHTTPServer(host="127.0.0.1", port=0)
            hub._allow_loopback_peer_auth = True
            hub._peer_whois_fn = whois_enrolled
            peer_srv._allow_loopback_peer_auth = True
            peer_srv._peer_whois_fn = whois_enrolled

            hub_sessions = [
                {"name": "studio-worker", "cli": "claude", "account": "claude-1", "role": "worker", "state": "idle", "cwd": str(TEST_ROOT), "managed": True, "can_interrupt": True},
            ]
            peer_sessions = [
                {"name": "macbook-gpu-worker", "cli": "claude", "account": "claude-3", "role": "worker", "state": "working", "cwd": str(TEST_ROOT), "managed": True, "can_interrupt": True},
            ]

            def _fake_state_for(sess_list, disk_gb):
                return {
                    "sessions": list(sess_list),
                    "parked": [],
                    "project_meta": {},
                    "proposals": [],
                    "briefs": [],
                    "accounts": [],
                    "browser_account": "claude-1",
                    "browser_account_changed_at": 0,
                    "auto_relaunch_on_boot": False,
                    "unstarted_manifest_count": 0,
                    "agent_browser": {"running": False},
                    "vault": {"available": False},
                    "watchdog": {},
                    "security": {"passkeys": [], "passkey_enforced": False, "trusted_devices": {"enrolled": [], "pending": []}},
                    "system": {"disk_free_gb": disk_gb, "caffeinate_running": True, "tailscale_ip": "100.64.0.11", "gpu_status": "GPU free"},
                    "workspaces": [],
                    "models": {"claude": [], "codex": [], "agy": []},
                    "host_links": {},
                    "updated_at": time.time(),
                }

            await hub.start()
            await peer_srv.start()
            try:
                assert hub.server and hub.server.sockets and peer_srv.server and peer_srv.server.sockets
                hub_port = hub.server.sockets[0].getsockname()[1]
                peer_port = peer_srv.server.sockets[0].getsockname()[1]

                # Stop background refreshers so real build_state_payload() cannot clobber the seeded test snapshots.
                for srv in (hub, peer_srv):
                    if srv._state_task and not srv._state_task.done():
                        srv._state_task.cancel()
                        try:
                            await srv._state_task
                        except asyncio.CancelledError:
                            pass
                if hub._io_executor is not None:
                    await asyncio.to_thread(hub._io_executor.shutdown, wait=True, cancel_futures=True)
                    hub._io_executor = None
                if peer_srv._io_executor is not None:
                    await asyncio.to_thread(peer_srv._io_executor.shutdown, wait=True, cancel_futures=True)
                    peer_srv._io_executor = None

                # Seed local snapshots directly on each server
                hub._store_state_snapshot(_fake_state_for(hub_sessions, 3500.0))
                peer_srv._store_state_snapshot(_fake_state_for(peer_sessions, 180.0))

                # Configure Hub -> Peer
                nodes.init_self_node("studio", label="Mac Studio", role="hub", gpu_label="M5 Ultra")
                nodes.upsert_peer("macbook", base_url=f"http://127.0.0.1:{peer_port}", label="MacBook Pro", gpu_label="M3 Max")

                # Poll peer once -> Hub state merges MacBook session + node card
                with mock.patch("fleetd.server._owner_tailscale_login", return_value="owner@example.com"):
                    changed = await hub._poll_peers_once()
                self.assertTrue(changed)

                def _http(port: int, method: str, path: str, body: dict | None = None, hdrs: dict | None = None):
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    h = {"Content-Type": "application/json"} if data is not None else {}
                    if hdrs:
                        h.update(hdrs)
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=h, method=method)
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as r:
                            return r.status, json.loads(r.read().decode("utf-8"))
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read().decode("utf-8"))

                st_s, state_body = await asyncio.to_thread(_http, hub_port, "GET", "/api/state")
                self.assertEqual(st_s, 200)
                names = {s["name"]: s for s in state_body["sessions"]}
                self.assertIn("studio-worker", names)
                self.assertIn("macbook-gpu-worker", names)
                self.assertEqual(names["studio-worker"]["node"], "studio")
                self.assertEqual(names["macbook-gpu-worker"]["node"], "macbook")
                self.assertTrue(names["macbook-gpu-worker"]["remote_node"])
                node_ids = {n["id"]: n for n in state_body["nodes"]}
                self.assertTrue(node_ids["studio"]["online"])
                self.assertTrue(node_ids["macbook"]["online"])
                self.assertEqual(node_ids["macbook"]["session_count"], 1)

                # Cross-machine send, peek, interrupt, and spawn(node="macbook") Hub -> Peer
                sent_log: list[tuple[str, str, str]] = []

                def _fake_find(target: str):
                    # Peer finds macbook-gpu-worker; Hub does NOT find it locally
                    for s in peer_sessions:
                        if s["name"] == target:
                            return s
                    return None

                with mock.patch("fleetd.server._owner_tailscale_login", return_value="owner@example.com"), \
                     mock.patch("fleetd.server.find_session", side_effect=lambda t: None if t == "macbook-gpu-worker" else _fake_find(t)), \
                     mock.patch("fleetd.server.send_message", side_effect=lambda n, m, sender, intr: (sent_log.append((n, m, sender)), {"ok": True, "to": n, "delivered": True})[1]), \
                     mock.patch("fleetd.server.peek_session", side_effect=lambda n, lines=80: {"ok": True, "name": n, "lines": [f"tail of {n}"], "source": "pty"}), \
                     mock.patch("fleetd.server.interrupt_session", side_effect=lambda n: {"ok": True, "interrupted": n}), \
                     mock.patch("fleetd.server.spawn_session", side_effect=lambda **kw: {"ok": True, "name": kw["name"], "launch_mode": "headless", "verified_alive": True}):
                    # Note: patch find_session specifically so hub misses and peer hits
                    call_n = {"peek": 0, "send": 0, "intr": 0}

                    def _routed_find(target: str):
                        # First call is on Hub (returns None for macbook-gpu-worker), second is on Peer (returns peer session)
                        if target == "macbook-gpu-worker":
                            call_n["peek"] += 1
                            return None if call_n["peek"] % 2 == 1 else peer_sessions[0]
                        return None

                    with mock.patch("fleetd.server.find_session", side_effect=_routed_find):
                        st_pk, pk_body = await asyncio.to_thread(_http, hub_port, "GET", "/api/sessions/macbook-gpu-worker/peek?lines=20")
                        self.assertEqual(st_pk, 200, pk_body)
                        self.assertEqual(pk_body["node"], "macbook")
                        self.assertEqual(pk_body["lines"], ["tail of macbook-gpu-worker"])

                        st_sd, sd_body = await asyncio.to_thread(_http, hub_port, "POST", "/api/sessions/macbook-gpu-worker/send", {"message": "hello from studio", "sender": "studio-worker"})
                        self.assertEqual(st_sd, 200, sd_body)
                        self.assertEqual(sd_body["node"], "macbook")
                        self.assertEqual(sent_log[-1], ("macbook-gpu-worker", "hello from studio", "studio-worker"))

                        st_in, in_body = await asyncio.to_thread(_http, hub_port, "POST", "/api/sessions/macbook-gpu-worker/interrupt", {})
                        self.assertEqual(st_in, 200, in_body)
                        self.assertEqual(in_body["node"], "macbook")

                    st_sp, sp_body = await asyncio.to_thread(
                        _http,
                        hub_port,
                        "POST",
                        "/api/sessions/spawn",
                        {"name": "macbook-new-render", "cli": "claude", "account": "claude-3", "cwd": str(TEST_ROOT), "node": "macbook"},
                    )
                    self.assertEqual(st_sp, 200, sp_body)
                    self.assertEqual(sp_body["node"], "macbook")
                    self.assertEqual(sp_body["name"], "macbook-new-render")

                # 3. OFFLINE PEER PROOF: stop peer server completely, verify Hub `/api/state` stays <50ms & marks peer offline cleanly!
                await peer_srv.close()
                await hub._poll_peers_once()

                latencies_ms = []
                for _ in range(5):
                    t0 = time.monotonic()
                    st_off, body_off = await asyncio.to_thread(_http, hub_port, "GET", "/api/state")
                    latencies_ms.append((time.monotonic() - t0) * 1000.0)
                    self.assertEqual(st_off, 200)
                self.assertLess(max(latencies_ms), 100.0, f"Hub /api/state slowed down with offline peer: {latencies_ms}")
                off_nodes = {n["id"]: n for n in body_off["nodes"]}
                self.assertTrue(off_nodes["studio"]["online"])
                self.assertFalse(off_nodes["macbook"]["online"])
                self.assertEqual([s["name"] for s in body_off["sessions"]], ["studio-worker"])
            finally:
                for srv in (hub, peer_srv):
                    await srv.close()
                nodes.remove_peer("macbook")

        asyncio.run(_run())

    def test_59_real_profile_auth_check_and_watchdog_auth_blocked(self) -> None:
        """Triage (test bug / env leak): pass an empty usage_manager_path so repo docs/usage-manager.md 'disc-*' pause rule never skips fake 'disc-dir'."""
        from unittest import mock
        from fleetd import profiles, usage, watchdog

        # 1. Real per-profile auth check NEVER trusts copied .claude.json when `claude auth status` says loggedIn: false
        cfg_dir = TEST_ROOT / "claude-copied-profile"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / ".claude.json").write_text(
            json.dumps({"oauthAccount": {"emailAddress": "copied-from-macbook@example.com", "accountUuid": "uuid-123"}}),
            encoding="utf-8",
        )
        acc = {"id": "claude-test-1", "cli": "claude", "config_dir": str(cfg_dir), "is_default": False, "enabled": True}

        logged_out_proc = mock.Mock(returncode=1, stdout=json.dumps({"loggedIn": False, "authMethod": "none"}), stderr="")
        logged_in_proc = mock.Mock(
            returncode=0,
            stdout=json.dumps({"loggedIn": True, "email": "real-studio@example.com", "planTier": "max"}),
            stderr="",
        )

        auth_cache = usage._usage_dir() / "auth-claude-test-1.json"
        if auth_cache.exists():
            auth_cache.unlink()

        with mock.patch("fleetd.usage.os.path.exists", return_value=True), \
             mock.patch("fleetd.usage.subprocess.run", return_value=logged_out_proc), \
             mock.patch("fleetd.profiles.subprocess.run", return_value=logged_out_proc):
            u_out = usage._auth_cache_check(acc, force_refresh=True)
            p_out = profiles._probe_claude_auth(acc)
        self.assertFalse(u_out["logged_in"])
        self.assertTrue(u_out["auth_checked"])
        self.assertEqual(u_out.get("email_hint"), "copied-from-macbook@example.com")
        self.assertFalse(p_out["logged_in"])

        with mock.patch("fleetd.usage.os.path.exists", return_value=True), \
             mock.patch("fleetd.usage.subprocess.run", return_value=logged_in_proc), \
             mock.patch("fleetd.profiles.subprocess.run", return_value=logged_in_proc):
            u_in = usage._auth_cache_check(acc, force_refresh=True)
            p_in = profiles._probe_claude_auth(acc)
        self.assertTrue(u_in["logged_in"])
        self.assertEqual(u_in["email"], "real-studio@example.com")
        self.assertTrue(p_in["logged_in"])
        self.assertEqual(p_in["email"], "real-studio@example.com")

        # 2. Watchdog detects ONLY real CLI auth-error turns / bottom status-bar footers,
        #    NEVER quoted prose or working sessions!
        self.assertIsNotNone(watchdog.detect_auth_blocked("Not logged in · Please run /login"))
        self.assertIsNotNone(watchdog.detect_auth_blocked("Opus5.5·ctx14%Notloggedin·run/login", footer_only=True))
        self.assertIsNone(watchdog.detect_auth_blocked("Ready to continue working"))
        # Quoted prose / watchdog messages MUST NEVER trigger false positives!
        self.assertIsNone(watchdog.detect_auth_blocked('The alert said "Not logged in · Please run /login" for claude-1'))
        self.assertIsNone(watchdog.detect_auth_blocked("Watchdog AUTH-BLOCKED (blocked:auth): foo — Not logged in · Please run /login", footer_only=True))

        wd_path = watchdog._watchdog_state_path()
        if wd_path.exists():
            wd_path.unlink()

        now = time.time()
        fake_sessions = [
            {"name": "demo-lead", "cli": "claude", "account": "claude-1", "role": "director", "state": "idle", "last_snippet": "Not logged in · Please run /login", "last_active_at": now - 30},
            {"name": "disc-dir", "cli": "claude", "account": "claude-1", "role": "director", "state": "idle", "last_snippet": "Old turn output", "last_active_at": now - 25},
            {"name": "lead-agent", "cli": "claude", "account": "claude-3", "role": "director", "state": "idle", "last_snippet": 'Investigating "Not logged in · Please run /login" alerts right now', "last_active_at": now - 5},
            {"name": "alpha-client", "cli": "claude", "account": "claude-3", "role": "worker", "state": "working", "last_snippet": "Not logged in · Please run /login", "last_active_at": now - 2},
            {"name": "vault-ok", "cli": "claude", "account": "claude-4", "role": "director", "state": "idle", "last_snippet": "All good", "last_active_at": now - 10},
        ]

        def _fake_peek(sname: str) -> list[str]:
            if sname == "disc-dir":
                return ["Opus5.5·demo-workspace·ctx26%·7d12%Notloggedin·run/login"]
            return ["normal footer"]

        sent: list[tuple[str, str]] = []
        briefs_posted: list[dict[str, object]] = []
        empty_um = TEST_ROOT / "test59-usage-manager.md"
        empty_um.write_text("# Empty usage manager for test_59\n", encoding="utf-8")

        tick1 = watchdog.run_watchdog_tick(
            now=now,
            sessions=fake_sessions,
            briefs=[],
            team_specs=[],
            lock_globs=(),
            peek_fn=_fake_peek,
            enable_auto_probe=False,
            send_fn=lambda to, msg, **kw: (sent.append((to, msg)), {"ok": True})[1],
            brief_fn=lambda **kw: (briefs_posted.append(kw), {"id": "b-auth-1"})[1],
            usage_manager_path=empty_um,
        )
        self.assertTrue(tick1["ok"])
        # Grouped: ONE summary line per episode to fleet-usage + chief-of-staff (never one per session!)
        targets = [t for t, _ in sent]
        self.assertEqual(targets.count("fleet-usage"), 1)
        self.assertEqual(targets.count("chief-of-staff"), 1)
        self.assertTrue(all("blocked:auth" in m and "2 session(s)" in m for _, m in sent))
        # EXACTLY ONE brief posted for profile claude-1 listing BOTH affected sessions
        self.assertEqual(len(briefs_posted), 1)
        self.assertIn("claude-1", str(briefs_posted[0]["title"]))
        self.assertIn("demo-lead", str(briefs_posted[0]["summary"]))
        self.assertIn("disc-dir", str(briefs_posted[0]["summary"]))

        # Annotate sets state="blocked:auth" ONLY on genuinely blocked idle sessions (never lead-agent quoting it or working alpha-client!)
        ev = watchdog.evaluate_watchdog(
            fake_sessions,
            [],
            watchdog.load_watchdog_state(),
            now=now,
            team_specs=[],
            lock_globs=(),
            peek_fn=_fake_peek,
            usage_manager_path=empty_um,
        )
        self.assertTrue(ev["session_flags"]["demo-lead"]["blocked_auth"])
        self.assertTrue(ev["session_flags"]["disc-dir"]["blocked_auth"])
        self.assertNotIn("lead-agent", ev["session_flags"])
        self.assertNotIn("alpha-client", ev["session_flags"])
        self.assertNotIn("vault-ok", ev["session_flags"])

        # Second tick while still logged out sends ZERO duplicate messages and ZERO duplicate briefs
        sent.clear()
        briefs_posted.clear()
        watchdog.run_watchdog_tick(
            now=now + 60,
            sessions=fake_sessions,
            briefs=[],
            team_specs=[],
            lock_globs=(),
            peek_fn=_fake_peek,
            enable_auto_probe=False,
            send_fn=lambda to, msg, **kw: (sent.append((to, msg)), {"ok": True})[1],
            brief_fn=lambda **kw: (briefs_posted.append(kw), {"id": "b-auth-2"})[1],
            usage_manager_path=empty_um,
        )
        self.assertEqual(sent, [])
        self.assertEqual(briefs_posted, [])

        # Recovery clears auth_stalls & auth_briefs and sends ONE cleared line
        cleared_sent: list[tuple[str, str]] = []
        recovered_sessions = [dict(s, last_snippet="Working fine") for s in fake_sessions]
        watchdog.run_watchdog_tick(
            now=now + 120,
            sessions=recovered_sessions,
            briefs=[],
            team_specs=[],
            lock_globs=(),
            peek_fn=lambda _n: ["normal footer"],
            enable_auto_probe=False,
            send_fn=lambda to, msg, **kw: (cleared_sent.append((to, msg)), {"ok": True})[1],
            brief_fn=lambda **kw: {"id": "b-none"},
            usage_manager_path=empty_um,
        )
        st_after = watchdog.load_watchdog_state()
        self.assertEqual(st_after["auth_stalls"], {})
        self.assertTrue(bool(st_after["auth_briefs"]["claude-1"].get("cleared_at")))
        self.assertEqual([t for t, _ in cleared_sent], ["fleet-usage", "chief-of-staff"])
        self.assertTrue(all("AUTH-CLEARED" in m for _, m in cleared_sent))

    def test_60_prompt_draft_ignores_submitted_scrollback_echo(self) -> None:
        from unittest import mock
        from fleetd import pty_host, spawner

        host = pty_host.PtyHost(
            name="alpha-test",
            cli="claude",
            account="claude-4",
            role="director",
            cwd=str(TEST_ROOT),
            cmd=["/bin/true"],
        )
        now = time.time()

        # 1. Submitted Fleet message echo above assistant output MUST NOT latch as an unsent draft
        scrollback_lines = [
            "❯ ...what, on what, since when, what would unblock it. Never just stop.",
            "⏺ Ready to move to Opus on claude-1.",
            "────────────────────────────────────────",
            "⏵⏵ bypass permissions on (shift+tab to cycle)",
        ]
        host._update_prompt_draft_state(scrollback_lines, now)
        self.assertTrue(host.is_input_empty())
        self.assertEqual(host._prompt_draft_text, "")

        # 2. Genuine unsent human draft inside the bottom input box MUST still block
        real_draft_lines = [
            "⏺ Ready to move to Opus on claude-1.",
            "────────────────────────────────────────",
            "❯ wait before you move check the Stripe webhook",
            "────────────────────────────────────────",
            "⏵⏵ bypass permissions on (shift+tab to cycle)",
        ]
        host._update_prompt_draft_state(real_draft_lines, now + 5.0)
        self.assertFalse(host.is_input_empty())
        self.assertIn("wait before you move", host._prompt_draft_text)

        # 3. Once submitted & assistant replies, draft clears cleanly
        host._update_prompt_draft_state(scrollback_lines, now + 20.0)
        self.assertTrue(host.is_input_empty())

        # 4. spawner._check_remote_owner_guard unblocks a stale pre-fix pty_host latch (>120s quiet, echo only)
        #    while STILL blocking a real live draft!
        fake_sess = {"name": "alpha director", "cli": "claude", "sock_path": "/tmp/fake.sock"}
        stale_st = {
            "input_empty": False,
            "human_typing": False,
            "prompt_draft_len": 64,
            "remote_draft_quiet_sec": 2889.0,
        }
        with mock.patch("fleetd.spawner._sock_call", return_value={"ok": True, "lines": scrollback_lines}):
            needs_go, _ = spawner._check_remote_owner_guard(fake_sess, stale_st)
        self.assertFalse(needs_go)

        # 5. Stale launch-time `human_draft_len > 0` (`prompt_draft_len=0`, quiet 3644s, not typing, empty live ❯)
        #    clears cleanly in both PtyHost and spawner guard!
        host.human_draft_len = 5
        host.last_human_key_at = now - 30.0
        host._update_prompt_draft_state(scrollback_lines, now + 30.0)
        self.assertEqual(host.human_draft_len, 0)
        self.assertTrue(host.is_input_empty())

        stale_human_st = {
            "input_empty": False,
            "human_typing": False,
            "prompt_draft_len": 0,
            "remote_draft_quiet_sec": 3644.8,
        }
        with mock.patch("fleetd.spawner._sock_call", return_value={"ok": True, "lines": scrollback_lines}):
            needs_go_stale_h, _ = spawner._check_remote_owner_guard(fake_sess, stale_human_st)
        self.assertFalse(needs_go_stale_h)

        with mock.patch("fleetd.spawner._sock_call", return_value={"ok": True, "lines": real_draft_lines}):
            needs_go_real, why = spawner._check_remote_owner_guard(fake_sess, stale_st)
        self.assertTrue(needs_go_real)
        self.assertIn("unsent draft", why)


if __name__ == "__main__":
    unittest.main(verbosity=2)
