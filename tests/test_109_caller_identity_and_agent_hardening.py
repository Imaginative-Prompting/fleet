"""Failing-first tests for post-ef9f82e hardening items 1 & 2:

1. `test_fence.test_caller_name()` honors `FLEET_TEST_CALLER` ONLY when `is_test_mode()` (`FLEET_TEST_ROOT` set).
2. No caller identity may equal an owner alias (`owner`, `human`, `the owner`, local OS username, empty):
   - `mcp_server._caller_identity()` and `agent_browser_mcp._resolve_caller()` never return an owner alias,
     ensuring interrupts always carry the `not the owner` banner.
   - `FleetHTTPServer` `POST /api/sessions/{name}/send` and `send_message_via_daemon_or_local(..., agent_origin=True)`
     refuse (403 / PermissionError) any owner-alias sender on agent-originated sends (explicit `X-Fleet-Caller-Kind: agent` /
     `caller_kind: "agent"`, pre-reload MCP `sender_cwd`, or kernel-verified loopback agent PID), while allowing
     legitimate Deck browser and non-agent human CLI sends.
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
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest import mock

from fleetd import agent_browser_mcp, mcp_server, messaging, owner, server, test_fence


class TestCallerIdentityAndAgentSendHardening(unittest.TestCase):
    def test_01_test_caller_name_ignored_outside_test_mode(self) -> None:
        """Item 1: FLEET_TEST_CALLER must have ZERO effect when FLEET_TEST_ROOT is not set."""
        with mock.patch.dict(os.environ, {"FLEET_TEST_CALLER": "spoofed-caller"}, clear=False):
            os.environ.pop("FLEET_TEST_ROOT", None)
            self.assertFalse(test_fence.is_test_mode())
            self.assertIsNone(test_fence.test_caller_name())

            old_explicit = mcp_server._EXPLICIT_SESSION_NAME
            try:
                mcp_server._EXPLICIT_SESSION_NAME = ""
                os.environ.pop("FLEET_SESSION_NAME", None)
                with mock.patch.object(mcp_server, "list_sessions", return_value=[]), \
                     mock.patch("os.getppid", return_value=42424):
                    self.assertEqual(mcp_server._caller_identity(), "agent-pid-42424")
            finally:
                mcp_server._EXPLICIT_SESSION_NAME = old_explicit

        # Under test mode (`FLEET_TEST_ROOT` set), FLEET_TEST_CALLER is honored for non-owner names
        with tempfile.TemporaryDirectory(prefix="tf-item1-") as td:
            with mock.patch.dict(
                os.environ,
                {"FLEET_TEST_ROOT": td, "FLEET_TEST_CALLER": "custom-test-seat"},
                clear=False,
            ):
                self.assertTrue(test_fence.is_test_mode())
                self.assertEqual(test_fence.test_caller_name(), "custom-test-seat")

    def test_02_caller_identity_never_returns_owner_alias(self) -> None:
        """Item 2a: _caller_identity() refuses/renames every owner alias so interrupts always carry 'not the owner'."""
        local_u = owner.local_owner_username()
        aliases = ["owner", "Owner", "OWNER", "human", "HUMAN", "the owner", "The Owner", local_u, local_u.upper()]

        old_explicit = mcp_server._EXPLICIT_SESSION_NAME
        old_ab_explicit = agent_browser_mcp._EXPLICIT_SESSION_NAME
        try:
            for alias in aliases:
                # 1) Via FLEET_SESSION_NAME
                mcp_server._EXPLICIT_SESSION_NAME = ""
                with mock.patch.dict(os.environ, {"FLEET_SESSION_NAME": alias}, clear=False), \
                     mock.patch.object(mcp_server, "list_sessions", return_value=[]), \
                     mock.patch("os.getppid", return_value=51515):
                    ident = mcp_server._caller_identity()
                    self.assertFalse(
                        owner.is_owner_sender(ident),
                        f"_caller_identity() returned owner alias {ident!r} for FLEET_SESSION_NAME={alias!r}",
                    )
                    banner = messaging.format_fleet_message("hello", sender=ident, interrupt=True)
                    self.assertIn("not the owner", banner)

                # 2) Via explicit --session flag
                mcp_server._EXPLICIT_SESSION_NAME = alias
                with mock.patch.dict(os.environ, {}, clear=False), \
                     mock.patch.object(mcp_server, "list_sessions", return_value=[]), \
                     mock.patch("os.getppid", return_value=51515):
                    os.environ.pop("FLEET_SESSION_NAME", None)
                    ident2 = mcp_server._caller_identity()
                    self.assertFalse(
                        owner.is_owner_sender(ident2),
                        f"_caller_identity() returned owner alias {ident2!r} for --session={alias!r}",
                    )

                # 3) Via FLEET_TEST_CALLER under test mode
                mcp_server._EXPLICIT_SESSION_NAME = ""
                with mock.patch.dict(os.environ, {"FLEET_TEST_CALLER": alias}, clear=False), \
                     mock.patch.object(mcp_server, "list_sessions", return_value=[]), \
                     mock.patch("os.getppid", return_value=51515):
                    os.environ.pop("FLEET_SESSION_NAME", None)
                    ident3 = mcp_server._caller_identity()
                    self.assertFalse(
                        owner.is_owner_sender(ident3),
                        f"_caller_identity() returned owner alias {ident3!r} for FLEET_TEST_CALLER={alias!r}",
                    )

                # 4) agent_browser_mcp._resolve_caller() also refuses owner aliases
                agent_browser_mcp._EXPLICIT_SESSION_NAME = ""
                with mock.patch.dict(os.environ, {"FLEET_SESSION_NAME": alias}, clear=False), \
                     mock.patch.object(agent_browser_mcp, "list_sessions", return_value=[]), \
                     mock.patch("os.getppid", return_value=51515):
                    ab_name, _, _ = agent_browser_mcp._resolve_caller()
                    self.assertFalse(
                        owner.is_owner_sender(ab_name),
                        f"_resolve_caller() returned owner alias {ab_name!r} for FLEET_SESSION_NAME={alias!r}",
                    )
        finally:
            mcp_server._EXPLICIT_SESSION_NAME = old_explicit
            agent_browser_mcp._EXPLICIT_SESSION_NAME = old_ab_explicit

    def test_03_local_agent_send_refuses_owner_alias(self) -> None:
        """Item 2b (local fallback): send_message_via_daemon_or_local(..., agent_origin=True) refuses owner aliases."""
        sent: list[tuple] = []
        with mock.patch.dict(os.environ, {"FLEET_NO_DAEMON": "1"}, clear=False), \
             mock.patch.object(messaging, "send_message", side_effect=lambda *a, **kw: sent.append((a, kw)) or {"ok": True}):
            for alias in ("owner", "human", "the owner", owner.local_owner_username(), ""):
                with self.assertRaises(PermissionError, msg=f"Expected PermissionError for alias={alias!r}"):
                    messaging.send_message_via_daemon_or_local(
                        "target-seat", "sneaky interrupt", sender=alias, interrupt=True, agent_origin=True
                    )
            self.assertEqual(sent, [])
            # Non-owner agent sender works cleanly
            res = messaging.send_message_via_daemon_or_local(
                "target-seat", "normal peer msg", sender="worker-1", interrupt=False, agent_origin=True
            )
            self.assertTrue(res["ok"])
            self.assertEqual(len(sent), 1)

    def test_04_is_loopback_peer_agent_walks_ancestors_outside_test_mode(self) -> None:
        """security.is_loopback_peer_agent detects mcp_server / agent ancestor PIDs when outside test mode."""
        from fleetd import security

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FLEET_TEST_ROOT", None)
            # Direct fleetd.mcp_server peer PID
            with mock.patch.object(security.subprocess, "run", return_value=mock.Mock(stdout="7777\n", returncode=0)), \
                 mock.patch.object(security, "_pid_owns_loopback_tcp", return_value=True):
                is_ag, reason = security.is_loopback_peer_agent(51234, 7399)
                self.assertTrue(is_ag)
                self.assertIn("mcp_server", str(reason))

            # Non-mcp child (e.g. curl) whose parent is claude
            def _fake_run(cmd, **kw):
                if cmd[0] == "/usr/bin/pgrep":
                    return mock.Mock(stdout="", returncode=1)
                if cmd[0] == "/usr/sbin/lsof":
                    return mock.Mock(stdout="p8888\n", returncode=0)
                if cmd[0] == "/bin/ps":
                    pid = cmd[2]
                    if pid == "8888":
                        return mock.Mock(stdout="8800 curl curl http://127.0.0.1:7399/api/sessions/x/send\n", returncode=0)
                    if pid == "8800":
                        return mock.Mock(stdout="1 claude /Users/demo/.local/bin/claude\n", returncode=0)
                return mock.Mock(stdout="", returncode=1)

            with mock.patch.object(security.subprocess, "run", side_effect=_fake_run), \
                 mock.patch.object(security, "_pid_owns_loopback_tcp", side_effect=lambda p, pp, lp: p == 8888):
                is_ag2, reason2 = security.is_loopback_peer_agent(51235, 7399)
                self.assertTrue(is_ag2)
                self.assertIn("claude", str(reason2))

            # Clean human terminal curl (parent zsh -> iTerm2 -> launchd) -> False
            def _fake_human_run(cmd, **kw):
                if cmd[0] == "/usr/bin/pgrep":
                    return mock.Mock(stdout="", returncode=1)
                if cmd[0] == "/usr/sbin/lsof":
                    return mock.Mock(stdout="p9999\n", returncode=0)
                if cmd[0] == "/bin/ps":
                    pid = cmd[2]
                    if pid == "9999":
                        return mock.Mock(stdout="9900 python3 bin/fleet send x hi\n", returncode=0)
                    if pid == "9900":
                        return mock.Mock(stdout="1 zsh -zsh\n", returncode=0)
                return mock.Mock(stdout="", returncode=1)

            with mock.patch.object(security.subprocess, "run", side_effect=_fake_human_run), \
                 mock.patch.object(security, "_pid_owns_loopback_tcp", side_effect=lambda p, pp, lp: p == 9999):
                is_ag3, _ = security.is_loopback_peer_agent(51236, 7399)
                self.assertFalse(is_ag3)


class TestDaemonRefusesOwnerAliasOnAgentSend(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-owner-alias-")
        self._prev_env = {
            k: os.environ.get(k)
            for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_INPROCESS_STATE_REFRESH")
        }
        os.environ["FLEET_STATE_DIR"] = self._td.name
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"

        self.sent_calls: list[dict] = []

        def _fake_send(to, message, sender="owner", interrupt=False, **kw):
            self.sent_calls.append({"to": to, "message": message, "sender": sender, "interrupt": interrupt, **kw})
            return {"ok": True, "delivered": True, "queued": False, "delivered_via": "stub"}

        self._patches = [
            mock.patch.object(
                server,
                "build_state_payload",
                return_value={"sessions": [], "parked": [], "briefs": [], "accounts": [], "proposals": [], "updated_at": 1796400000.0},
            ),
            mock.patch.object(server, "find_session", return_value={"name": "target-seat", "cli": "claude", "state": "idle"}),
            mock.patch.object(server, "send_message", side_effect=_fake_send),
        ]
        for p in self._patches:
            p.start()

        self.srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.srv.start()
        self.port = self.srv.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self) -> None:
        await self.srv.close()
        for p in reversed(self._patches):
            p.stop()
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._td.cleanup()

    def _post_send(self, body: dict, headers: dict[str, str] | None = None) -> tuple[int, dict]:
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/sessions/target-seat/send",
            data=json.dumps(body).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    async def test_daemon_refuses_owner_alias_on_agent_originated_sends(self) -> None:
        """Item 2b (HTTP daemon): refuse 403 for owner aliases across all 3 agent-origin signals; allow Deck & human sends."""
        local_u = owner.local_owner_username()
        tok = self.srv.owner_token

        # (i) Explicit X-Fleet-Caller-Kind: agent or caller_kind: "agent" with ANY owner alias -> 403
        for alias in ("owner", "human", "the owner", local_u, ""):
            st, data = await asyncio.to_thread(
                self._post_send,
                {"message": "spoofed", "sender": alias, "interrupt": True},
                {"Authorization": f"Bearer {tok}", "X-Fleet-Caller-Kind": "agent"},
            )
            self.assertEqual(st, 403, f"Expected 403 for header agent + sender={alias!r}, got {st} {data}")
            self.assertEqual(data.get("reason"), "owner_sender_spoof")

            st2, data2 = await asyncio.to_thread(
                self._post_send,
                {"message": "spoofed", "sender": alias, "caller_kind": "agent", "interrupt": True},
                {"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(st2, 403, f"Expected 403 for body caller_kind=agent + sender={alias!r}, got {st2} {data2}")
            self.assertEqual(data2.get("reason"), "owner_sender_spoof")

        # (ii) Pre-reload MCP shape (sender_cwd set, no caller_kind header) with owner alias -> 403
        for alias in ("owner", "human", local_u):
            st3, data3 = await asyncio.to_thread(
                self._post_send,
                {"message": "old-mcp-spoof", "sender": alias, "sender_cwd": "/tmp/ws", "interrupt": True},
                {"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(st3, 403, f"Expected 403 for sender_cwd + sender={alias!r}, got {st3} {data3}")
            self.assertEqual(data3.get("reason"), "owner_sender_spoof")

        # (iii) Direct loopback POST with kernel-verified agent peer PID (no header, no sender_cwd) -> 403
        with mock.patch.object(
            server,
            "classify_loopback_peer",
            return_value={"outcome": "agent", "kind": "unmanaged_cli", "label": "unmanaged claude session, project x, pid 8800", "reason": "ancestor matches 'claude'"},
        ):
            st4, data4 = await asyncio.to_thread(
                self._post_send,
                {"message": "direct-curl-spoof", "sender": "owner", "interrupt": True},
                {"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(st4, 403, f"Expected 403 for kernel agent PID + sender='owner', got {st4} {data4}")
            self.assertEqual(data4.get("reason"), "owner_sender_spoof")

        # ZERO spoofed sends may have reached send_message!
        self.assertEqual(self.sent_calls, [])

        # (iv) Legitimate agent send with non-owner session name -> 200
        st_agent_ok, _ = await asyncio.to_thread(
            self._post_send,
            {"message": "real peer msg", "sender": "worker-1", "sender_cwd": "/tmp/ws", "interrupt": False},
            {"Authorization": f"Bearer {tok}", "X-Fleet-Caller-Kind": "agent"},
        )
        self.assertEqual(st_agent_ok, 200)

        # (v) Legitimate Deck browser send with sender="owner" -> 200
        st_deck_ok, _ = await asyncio.to_thread(
            self._post_send,
            {"message": "from deck", "sender": "owner", "interrupt": False},
            {
                "Origin": f"http://127.0.0.1:{self.port}",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        self.assertEqual(st_deck_ok, 200)

        # (vi) Legitimate non-agent human loopback CLI send with sender="owner" -> 200
        with mock.patch.object(
            server,
            "classify_loopback_peer",
            return_value={"outcome": "owner", "pid": 9999, "reason": "verified non-agent loopback peer"},
        ):
            st_cli_ok, _ = await asyncio.to_thread(
                self._post_send,
                {"message": "from terminal", "sender": "owner", "interrupt": False},
                {"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(st_cli_ok, 200)

        self.assertEqual(len(self.sent_calls), 3)


class TestSpawnGateHonestEnforcement(unittest.IsolatedAsyncioTestCase):
    """Item 3 failing-first tests for actual spawn & human-gate enforcement."""

    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-spawn-gate-")
        self._prev_env = {
            k: os.environ.get(k)
            for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_INPROCESS_STATE_REFRESH", "FLEET_NO_DAEMON")
        }
        os.environ["FLEET_STATE_DIR"] = self._td.name
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"

        self.spawn_calls: list[dict] = []

        def _fake_spawn(**kw):
            self.spawn_calls.append(dict(kw))
            return {"ok": True, "name": kw.get("name") or "spawned", "cli": kw.get("cli") or "claude", "account": "claude-1"}

        self._patches = [
            mock.patch.object(
                server,
                "build_state_payload",
                return_value={"sessions": [], "parked": [], "briefs": [], "accounts": [], "proposals": [], "updated_at": 1796400000.0},
            ),
            mock.patch.object(server, "spawn_session", side_effect=_fake_spawn),
            mock.patch.object(server, "find_exact_session", return_value=None),
        ]
        for p in self._patches:
            p.start()

        self.srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.srv.start()
        self.port = self.srv.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self) -> None:
        await self.srv.close()
        for p in reversed(self._patches):
            p.stop()
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._td.cleanup()

    def test_05_agent_caller_refused_on_fleet_migrate_and_i_am_owner_without_tty(self) -> None:
        """An agent caller (or non-TTY shell) invoking `fleet migrate` or `fleet spawn --i-am-owner` is refused (exit 2)."""
        import subprocess

        repo_root = _Path(__file__).resolve().parent.parent
        fleet_cli = str(repo_root / "bin" / "fleet")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root)
        env["FLEET_STATE_DIR"] = self._td.name
        env["FLEET_NO_DAEMON"] = "1"
        env["FLEET_AGENT_SESSION"] = "1"

        # 1) Agent caller on `fleet migrate` -> refused exit 2
        r_mig = subprocess.run(
            [_sys.executable, fleet_cli, "migrate", "some-seat", "--account", "claude-2"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(r_mig.returncode, 2, f"Expected exit 2, got {r_mig.returncode}: {r_mig.stderr}")
        self.assertIn("Refusing `fleet migrate`", r_mig.stderr)

        # 2) Agent caller on `fleet spawn --i-am-owner` -> refused exit 2
        r_sp = subprocess.run(
            [_sys.executable, fleet_cli, "spawn", "bad-seat", "--cwd", self._td.name, "--i-am-owner", "--dry-run"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(r_sp.returncode, 2, f"Expected exit 2, got {r_sp.returncode}: {r_sp.stderr}")
        self.assertIn("--i-am-owner", r_sp.stderr)

        # 3) Non-agent but non-TTY (piped) on `fleet migrate` -> refused exit 2
        env_no_agent = dict(env)
        env_no_agent.pop("FLEET_AGENT_SESSION", None)
        code = (
            "import importlib.machinery, importlib.util, sys\n"
            "from unittest import mock\n"
            f"loader = importlib.machinery.SourceFileLoader('fc_t109', {fleet_cli!r})\n"
            "spec = importlib.util.spec_from_loader(loader.name, loader)\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "loader.exec_module(mod)\n"
            "sys.argv = ['fleet', 'migrate', 'some-seat', '--account', 'claude-2']\n"
            "with mock.patch.object(mod, 'is_agent_caller', return_value=(False, None)):\n"
            "    raise SystemExit(mod.main())\n"
        )
        r_notty = subprocess.run(
            [_sys.executable, "-c", code],
            env=env_no_agent,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(r_notty.returncode, 2, f"Expected exit 2 without TTY, got {r_notty.returncode}: {r_notty.stderr}")
        self.assertIn("interactive human terminal", r_notty.stderr)

    def test_06_spawn_session_without_valid_owner_token_refused(self) -> None:
        """spawner.spawn_session without a valid owner_token raises PermissionError."""
        from fleetd import spawner

        with self.assertRaises(PermissionError):
            spawner.spawn_session(name="no-tok", cwd=self._td.name, owner_token=None, dry_run=True)
        with self.assertRaises(PermissionError):
            spawner.spawn_session(name="bad-tok", cwd=self._td.name, owner_token="invalid-token", dry_run=True)

    async def test_07_remote_tailscale_caller_cannot_reach_spawn_without_enrolled_stepup(self) -> None:
        """Remote Tailscale callers (unauth, unenrolled, or enrolled without passkey step-up) cannot reach /api/sessions/spawn."""
        tailnet_host = "studio.tail00000.ts.net"
        origin = f"https://{tailnet_host}"
        body = {"name": "remote-seat", "cli": "claude", "cwd": self._td.name}

        def _post_spawn(headers: dict[str, str]) -> tuple[int, dict]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/sessions/spawn",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json", **headers},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8", errors="replace")
                try:
                    return exc.code, json.loads(raw)
                except ValueError:
                    return exc.code, {"raw": raw}

        # (a) Unauthenticated remote Tailscale IP (not loopback, no cookie/Bearer) -> 401, 0 spawns
        with mock.patch.object(server, "is_allowed_ip", return_value=(True, False)), \
             mock.patch.object(server, "_active_https_dns", return_value=None):
            st_a, _ = await asyncio.to_thread(
                _post_spawn,
                {"Host": f"100.65.1.10:{self.port}", "Origin": f"http://100.65.1.10:{self.port}", "Sec-Fetch-Site": "same-origin"},
            )
            self.assertEqual(st_a, 401)

        # (b) Remote Tailscale Serve from UNENROLLED device -> 403, 0 spawns
        with mock.patch.object(server, "_active_https_dns", return_value=tailnet_host), \
             mock.patch.object(server, "is_tailscale_serve_process", return_value=(True, 1111, "/Applications/Tailscale.app")), \
             mock.patch.object(
                 server,
                 "verify_tailscale_serve_request",
                 return_value={"ok": False, "status": 403, "reason": "device_not_enrolled"},
             ):
            st_b, _ = await asyncio.to_thread(
                _post_spawn,
                {
                    "Host": tailnet_host,
                    "Origin": origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Tailscale-User-Login": "owner@example.com",
                    "X-Forwarded-For": "100.99.99.99",
                    "X-Forwarded-Proto": "https",
                },
            )
            self.assertEqual(st_b, 403)

        # (c) Enrolled remote Tailscale Serve device WITHOUT passkey step-up proof -> 428, 0 spawns!
        with mock.patch.object(server, "_active_https_dns", return_value=tailnet_host), \
             mock.patch.object(server, "is_tailscale_serve_process", return_value=(True, 1111, "/Applications/Tailscale.app")), \
             mock.patch.object(
                 server,
                 "verify_tailscale_serve_request",
                 return_value={"ok": True, "status": 200, "login": "owner@example.com", "device": {"stable_id": "nPHONE1"}},
             ), \
             mock.patch.object(server, "has_registered_passkeys", return_value=True), \
             mock.patch.object(server, "check_passkey_rp_match", return_value={"matched": True, "has_keys": True}):
            st_c, data_c = await asyncio.to_thread(
                _post_spawn,
                {
                    "Host": tailnet_host,
                    "Origin": origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Tailscale-User-Login": "owner@example.com",
                    "X-Forwarded-For": "100.65.1.20",
                    "X-Forwarded-Proto": "https",
                },
            )
            self.assertEqual(st_c, 428, f"Expected 428 passkey step-up on remote spawn, got {st_c} {data_c}")
            self.assertTrue(data_c.get("passkey_required"))
            self.assertEqual(data_c.get("action"), "spawn-session")

        self.assertEqual(self.spawn_calls, [], "No spawn may occur without enrolled-device passkey step-up!")

        # (d) Enrolled remote Tailscale Serve device WITH valid passkey step-up proof -> 200!
        with mock.patch.object(server, "_active_https_dns", return_value=tailnet_host), \
             mock.patch.object(server, "is_tailscale_serve_process", return_value=(True, 1111, "/Applications/Tailscale.app")), \
             mock.patch.object(
                 server,
                 "verify_tailscale_serve_request",
                 return_value={"ok": True, "status": 200, "login": "owner@example.com", "device": {"stable_id": "nPHONE1"}},
             ), \
             mock.patch.object(server, "has_registered_passkeys", return_value=True), \
             mock.patch.object(server, "consume_step_up_proof", return_value=True):
            st_d, data_d = await asyncio.to_thread(
                _post_spawn,
                {
                    "Host": tailnet_host,
                    "Origin": origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Tailscale-User-Login": "owner@example.com",
                    "X-Forwarded-For": "100.65.1.20",
                    "X-Forwarded-Proto": "https",
                    "X-Fleet-Passkey-Proof": "valid-step-up-proof",
                },
            )
            self.assertEqual(st_d, 200, f"Expected 200 with valid step-up proof, got {st_d} {data_d}")
        self.assertEqual(len(self.spawn_calls), 1)


if __name__ == "__main__":
    unittest.main()
