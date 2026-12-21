"""Test 74: Preserve exact Codex session identity across `--remote unix://` shared app-server-daemon."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import fleetd.agent_browser_mcp as ab_mcp
import fleetd.mcp_server as mcp_server
import fleetd.spawner as spawner


class TestCodexSessionIdentity(unittest.TestCase):
    def test_build_child_command_injects_codex_mcp_session_identity_for_spawn_and_resume(self) -> None:
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(spawner, "ensure_codex_workspace_trust"):
            argv_fresh, env_fresh = spawner.build_child_command(
                name="windmill-astra",
                cli="codex",
                account_id="codex",
                cwd=td,
                role="worker",
                prompt="Do work.",
                remote_control=True,
            )
            self.assertEqual(env_fresh.get("FLEET_SESSION_NAME"), "windmill-astra")
            joined_fresh = " ".join(argv_fresh)
            self.assertIn('mcp_servers.ip_fleet.args=["-m", "fleetd.mcp_server", "--session", "windmill-astra"]', joined_fresh)
            self.assertIn('mcp_servers.ip_fleet.env.FLEET_SESSION_NAME="windmill-astra"', joined_fresh)
            self.assertIn('mcp_servers.agent_browser.args=["-m", "fleetd.agent_browser_mcp", "--session", "windmill-astra"]', joined_fresh)
            self.assertIn('mcp_servers.agent_browser.env.FLEET_SESSION_NAME="windmill-astra"', joined_fresh)

            argv_resume, env_resume = spawner.build_child_command(
                name="windmill-astra",
                cli="codex",
                account_id="codex",
                cwd=td,
                role="worker",
                remote_control=True,
                resume_id="019abc-resume",
            )
            self.assertEqual(env_resume.get("FLEET_SESSION_NAME"), "windmill-astra")
            joined_resume = " ".join(argv_resume)
            self.assertIn('mcp_servers.ip_fleet.args=["-m", "fleetd.mcp_server", "--session", "windmill-astra"]', joined_resume)
            self.assertIn('mcp_servers.ip_fleet.env.FLEET_SESSION_NAME="windmill-astra"', joined_resume)
            self.assertEqual(argv_resume[-1], "019abc-resume")

    def test_mcp_server_caller_identity_prefers_explicit_session_then_unique_codex_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            sessions = [
                {"name": "windmill-astra", "cli": "codex", "cwd": td1, "host_pid": 61360, "child_pid": 61361},
                {"name": "xmas-astra", "cli": "codex", "cwd": td2, "host_pid": 87642, "child_pid": 87643},
            ]
            # 1. Explicit --session flag wins even with empty env and non-matching ppid
            old_explicit = mcp_server._EXPLICIT_SESSION_NAME
            try:
                mcp_server._EXPLICIT_SESSION_NAME = mcp_server._parse_session_arg(["--session", "windmill-astra"])
                with mock.patch.dict(os.environ, {}, clear=True), \
                     mock.patch.object(mcp_server, "list_sessions", return_value=sessions):
                    self.assertEqual(mcp_server._caller_identity(), "windmill-astra")

                # 2. Without --session or env, unique live Codex cwd resolves cleanly
                mcp_server._EXPLICIT_SESSION_NAME = ""
                with mock.patch.dict(os.environ, {}, clear=True), \
                     mock.patch.object(mcp_server, "list_sessions", return_value=sessions), \
                     mock.patch("os.getppid", return_value=89498), \
                     mock.patch("os.getcwd", return_value=td1):
                    self.assertEqual(mcp_server._caller_identity(), "windmill-astra")

                # 3. Ambiguous shared cwd (2 Codex sessions in td1) must NOT guess -> falls back to agent-pid
                dup_sessions = [
                    {"name": "windmill-astra", "cli": "codex", "cwd": td1, "host_pid": 61360, "child_pid": 61361},
                    {"name": "windmill-astra-grind", "cli": "codex", "cwd": td1, "host_pid": 85302, "child_pid": 85303},
                ]
                with mock.patch.dict(os.environ, {}, clear=True), \
                     mock.patch.object(mcp_server, "list_sessions", return_value=dup_sessions), \
                     mock.patch("os.getppid", return_value=89498), \
                     mock.patch("os.getcwd", return_value=td1):
                    self.assertEqual(mcp_server._caller_identity(), "agent-pid-89498")
            finally:
                mcp_server._EXPLICIT_SESSION_NAME = old_explicit

    def test_agent_browser_mcp_resolves_explicit_session_and_unique_codex_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as td1:
            sessions = [
                {"name": "windmill-astra", "cli": "codex", "account": "codex", "cwd": td1, "host_pid": 61360, "child_pid": 61361},
            ]
            old_explicit = ab_mcp._EXPLICIT_SESSION_NAME
            try:
                ab_mcp._EXPLICIT_SESSION_NAME = ab_mcp._parse_session_arg(["--session=windmill-astra"])
                with mock.patch.dict(os.environ, {}, clear=True), \
                     mock.patch.object(ab_mcp, "list_sessions", return_value=sessions):
                    self.assertEqual(ab_mcp._resolve_caller(), ("windmill-astra", "codex", "codex"))

                ab_mcp._EXPLICIT_SESSION_NAME = ""
                with mock.patch.dict(os.environ, {}, clear=True), \
                     mock.patch.object(ab_mcp, "list_sessions", return_value=sessions), \
                     mock.patch("os.getppid", return_value=89498), \
                     mock.patch("os.getcwd", return_value=td1):
                    self.assertEqual(ab_mcp._resolve_caller(), ("windmill-astra", "codex", "codex"))
            finally:
                ab_mcp._EXPLICIT_SESSION_NAME = old_explicit


if __name__ == "__main__":
    unittest.main()
