"""Failing-first tests for Tailscale IPv4 validation, LocalAPI/CLI-mode probing, and `fleet doctor` WARN wording.

Covers:
1. Signed-out Tailscale (`BackendState: "NeedsLogin"` / empty IPs) -> `tailscale_ip is None`, doctor WARNs
   `"Tailscale not connected — sign in to Tailscale"`.
2. macOS Tailscale GUI error sentence emitted on stdout with exit 0 -> rejected (never accepted as IPv4).
3. Garbage strings and previously poisoned `sys-cache.json` -> rejected & healed.
4. Non-100.64.0.0/10 addresses (`192.168.1.50`, `127.0.0.1`, `10.0.0.5`, `100.63.255.255`, `100.128.0.1`, IPv6) -> rejected.
5. Real `100.64.0.0/10` IPv4 (`100.64.0.1`, `100.100.12.34`, `100.127.255.254`) -> accepted via LocalAPI
   (without invoking Tailscale.app CLI at all), via `status --json`, or via `ip -4` with `TAILSCALE_BE_CLI=1`.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from fleetd import config, nodes, security, server, trip, usage


GUI_ERR_STDOUT = (
    "The Tailscale GUI failed to start: Cannot run Tailscale GUI. Another instance is already running.\n"
)


class TestTailscaleIpv4Validation(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="ts-ip-val-")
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

    def _clear_sys_cache(self) -> None:
        p = self.state_dir / "usage" / "sys-cache.json"
        if p.exists():
            p.unlink()

    def _fake_run_router(
        self,
        *,
        status_rc: int = 1,
        status_stdout: str = "",
        ip4_rc: int = 1,
        ip4_stdout: str = "",
        recorded: list[dict[str, Any]] | None = None,
    ):
        def _run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            if recorded is not None:
                recorded.append({"cmd": list(cmd), "env": dict(kw.get("env") or {}), "timeout": kw.get("timeout")})
            if len(cmd) >= 2 and cmd[1] == "status":
                return subprocess.CompletedProcess(cmd, status_rc, stdout=status_stdout, stderr="")
            if len(cmd) >= 2 and cmd[1] == "ip":
                return subprocess.CompletedProcess(cmd, ip4_rc, stdout=ip4_stdout, stderr="")
            if cmd and cmd[0] == "pgrep":
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

        return _run

    def test_01_shared_helper_accepts_only_tailscale_cgnat_ipv4(self) -> None:
        self.assertTrue(hasattr(nodes, "is_tailscale_ipv4"), "Shared nodes.is_tailscale_ipv4 helper missing")
        # Valid 100.64.0.0/10 boundaries & interior
        for good in ("100.64.0.1", "100.100.12.34", "100.127.255.254"):
            self.assertTrue(nodes.is_tailscale_ipv4(good), f"Expected valid Tailscale IPv4: {good}")
            self.assertTrue(nodes.is_tailscale_ip(good))
        # Invalid: GUI error text, garbage, non-100.64/10 IPv4, IPv6
        for bad in (
            "",
            "   ",
            GUI_ERR_STDOUT.strip(),
            "not-an-ip",
            "127.0.0.1",
            "192.168.1.50",
            "10.0.0.5",
            "100.63.255.255",
            "100.128.0.1",
            "fd7a:115c:a1e0::1",
        ):
            self.assertFalse(nodes.is_tailscale_ipv4(bad), f"Must reject non-Tailscale-IPv4: {bad!r}")

    def test_02_signed_out_gui_error_garbage_and_non_cgnat_rejected_with_doctor_warn(self) -> None:
        fake_bin = str(Path(self._td.name) / "Tailscale")
        Path(fake_bin).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        bad_cases = [
            (
                "signed_out_needs_login",
                {"status_rc": 0, "status_stdout": json.dumps({"BackendState": "NeedsLogin", "Self": {"TailscaleIPs": []}}), "ip4_rc": 0, "ip4_stdout": GUI_ERR_STDOUT},
            ),
            (
                "signed_out_stale_ip_in_status",
                {"status_rc": 0, "status_stdout": json.dumps({"BackendState": "NeedsLogin", "Self": {"TailscaleIPs": ["100.88.1.2"]}}), "ip4_rc": 0, "ip4_stdout": "100.88.1.2\n"},
            ),
            (
                "gui_error_on_ip4_exit_0",
                {"status_rc": 1, "status_stdout": "", "ip4_rc": 0, "ip4_stdout": GUI_ERR_STDOUT},
            ),
            (
                "garbage_output",
                {"status_rc": 0, "status_stdout": "not-json-at-all", "ip4_rc": 0, "ip4_stdout": "garbage-line-1\n"},
            ),
            (
                "non_100_64_lan_ip",
                {"status_rc": 0, "status_stdout": json.dumps({"BackendState": "Running", "Self": {"TailscaleIPs": ["192.168.1.50", "10.0.0.4", "100.128.0.1"]}}), "ip4_rc": 0, "ip4_stdout": "192.168.1.50\n"},
            ),
            (
                "ipv6_only_not_ipv4",
                {"status_rc": 0, "status_stdout": json.dumps({"BackendState": "Running", "Self": {"TailscaleIPs": ["fd7a:115c:a1e0::1"]}}), "ip4_rc": 0, "ip4_stdout": "fd7a:115c:a1e0::1\n"},
            ),
        ]

        for label, cfg in bad_cases:
            with self.subTest(case=label):
                self._clear_sys_cache()
                calls: list[dict[str, Any]] = []
                with (
                    mock.patch.object(usage, "TAILSCALE_BIN", fake_bin),
                    mock.patch.object(security, "tailscale_localapi_get", return_value=None),
                    mock.patch.object(usage.subprocess, "run", side_effect=self._fake_run_router(**cfg, recorded=calls)),
                    mock.patch.object(trip, "check_seat_keeper_status", return_value={"name": "Seat keeper (fleet-seats)", "ok": True, "detail": "ok"}),
                    mock.patch.object(trip, "codex_remote_control_status", return_value={"desktop_running": False, "websocket_conflict_409": False, "slot_owner": "cli-daemon", "mobile_paired": True}),
                    mock.patch.object(trip, "account_statuses", return_value=[]),
                ):
                    health = usage.collect_system_health()
                    self.assertIsNone(health["tailscale_ip"], f"{label}: must reject bad IP, got {health['tailscale_ip']!r}")

                    # Every CLI fallback call must set TAILSCALE_BE_CLI=1 so macOS Tailscale.app never spawns GUI.
                    ts_calls = [c for c in calls if c["cmd"] and c["cmd"][0] == fake_bin]
                    for c in ts_calls:
                        self.assertEqual(c["env"].get("TAILSCALE_BE_CLI"), "1", f"Missing TAILSCALE_BE_CLI=1 on {c['cmd']}")
                    # Signed-out status --json MUST NOT also invoke `ip -4`.
                    if label.startswith("signed_out"):
                        self.assertFalse(any(len(c["cmd"]) >= 2 and c["cmd"][1] == "ip" for c in ts_calls))

                    doc = trip.run_doctor()
                    ts_chk = next(c for c in doc["checks"] if c["name"] == "Tailscale IPv4")
                    self.assertFalse(ts_chk["ok"], f"{label}: doctor must WARN on Tailscale IPv4")
                    self.assertEqual(ts_chk["detail"], "Tailscale not connected — sign in to Tailscale")

    def test_03_poisoned_sys_cache_heals_and_real_address_works_via_localapi_and_cli(self) -> None:
        fake_bin = str(Path(self._td.name) / "Tailscale")
        Path(fake_bin).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        # 1. Poisoned sys-cache.json from an older buggy run must NEVER be returned as a valid IP!
        cache_file = self.state_dir / "usage" / "sys-cache.json"
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        config.write_json_atomic(
            cache_file,
            {"tailscale_ip": GUI_ERR_STDOUT.strip(), "tailscale_dns": "hub.tail99999.ts.net", "ts_at": 9_999_999_999},
        )
        with (
            mock.patch.object(usage, "TAILSCALE_BIN", fake_bin),
            mock.patch.object(security, "tailscale_localapi_get", return_value=None),
            mock.patch.object(usage.subprocess, "run", side_effect=self._fake_run_router(status_rc=1, ip4_rc=0, ip4_stdout=GUI_ERR_STDOUT)),
        ):
            health_healed = usage.collect_system_health()
            self.assertIsNone(health_healed["tailscale_ip"], "Poisoned sys-cache.json must be rejected & healed")

        # 2. LocalAPI returns Running + real 100.64.0.0/10 IPv4 -> accepted WITHOUT invoking TAILSCALE_BIN at all!
        self._clear_sys_cache()
        localapi_payload = {
            "BackendState": "Running",
            "Self": {"TailscaleIPs": ["100.99.42.7", "fd7a:115c:a1e0::42"], "DNSName": "studio.tail99999.ts.net."},
            "CertDomains": ["studio.tail99999.ts.net"],
        }
        calls_localapi: list[dict[str, Any]] = []
        with (
            mock.patch.object(usage, "TAILSCALE_BIN", fake_bin),
            mock.patch.object(
                security,
                "tailscale_localapi_get",
                side_effect=lambda path, **_kw: localapi_payload if "status" in path else {"Web": {}},
            ),
            mock.patch.object(usage.subprocess, "run", side_effect=self._fake_run_router(recorded=calls_localapi)),
            mock.patch.object(trip, "check_seat_keeper_status", return_value={"name": "Seat keeper (fleet-seats)", "ok": True, "detail": "ok"}),
            mock.patch.object(trip, "codex_remote_control_status", return_value={"desktop_running": False, "websocket_conflict_409": False, "slot_owner": "cli-daemon", "mobile_paired": True}),
            mock.patch.object(trip, "account_statuses", return_value=[]),
        ):
            health_ok = usage.collect_system_health()
            self.assertEqual(health_ok["tailscale_ip"], "100.99.42.7")
            self.assertEqual(health_ok["tailscale_dns"], "studio.tail99999.ts.net")
            self.assertFalse(
                any(c["cmd"] and c["cmd"][0] == fake_bin for c in calls_localapi),
                f"LocalAPI path must NOT invoke Tailscale.app binary: {calls_localapi}",
            )
            doc_ok = trip.run_doctor()
            ts_chk = next(c for c in doc_ok["checks"] if c["name"] == "Tailscale IPv4")
            self.assertTrue(ts_chk["ok"])
            self.assertEqual(ts_chk["detail"], "100.99.42.7")

        # 3. CLI fallback `ip -4` with real 100.100.5.9 -> accepted (with TAILSCALE_BE_CLI=1)
        self._clear_sys_cache()
        calls_ip4: list[dict[str, Any]] = []
        with (
            mock.patch.object(usage, "TAILSCALE_BIN", fake_bin),
            mock.patch.object(security, "tailscale_localapi_get", return_value=None),
            mock.patch.object(usage.subprocess, "run", side_effect=self._fake_run_router(status_rc=1, ip4_rc=0, ip4_stdout="100.100.5.9\n", recorded=calls_ip4)),
        ):
            health_ip4 = usage.collect_system_health()
            self.assertEqual(health_ip4["tailscale_ip"], "100.100.5.9")
            ts_calls = [c for c in calls_ip4 if c["cmd"] and c["cmd"][0] == fake_bin]
            self.assertTrue(ts_calls)
            for c in ts_calls:
                self.assertEqual(c["env"].get("TAILSCALE_BE_CLI"), "1")

    def test_04_doctor_user_facing_labels_and_mcp_name_preserved(self) -> None:
        from fleetd import pty_host

        fake_agy = str(Path(self._td.name) / "agy")
        Path(fake_agy).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_home = Path(self._td.name) / "home"
        codex_cfg = fake_home / ".codex" / "config.toml"
        codex_cfg.parent.mkdir(parents=True, exist_ok=True)
        codex_cfg.write_text("[mcp_servers.ip_fleet]\ncommand = 'python3'\n", encoding="utf-8")

        def _fake_trip_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if cmd and cmd[0] == fake_agy and cmd[1:] == ["mcp", "list"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="ip-fleet (stdio)\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch.object(trip, "AGY_BIN", fake_agy),
            mock.patch.object(trip, "trip_status", return_value={"fleetd_up": True, "caffeinate_running": True, "tailscale_ip": None, "disk_free_gb": 100.0}),
            mock.patch.object(trip, "check_seat_keeper_status", return_value={"name": "Seat keeper (fleet-seats)", "ok": True, "detail": "ok"}),
            mock.patch.object(trip, "codex_remote_control_status", return_value={"desktop_running": False, "websocket_conflict_409": False, "slot_owner": "cli-daemon", "mobile_paired": True}),
            mock.patch.object(trip, "account_statuses", return_value=[]),
            mock.patch.object(trip.Path, "home", return_value=fake_home),
            mock.patch.object(trip.subprocess, "run", side_effect=_fake_trip_run),
        ):
            doc = trip.run_doctor()

        by_name = {c["name"]: c for c in doc["checks"]}
        self.assertIn("Codex: Fleet tools (MCP)", by_name)
        self.assertIn("Antigravity: Fleet tools (MCP)", by_name)
        self.assertIn("Antigravity CLI", by_name)
        # Registered MCP server name ("ip-fleet") stays unchanged underneath
        self.assertTrue(by_name["Codex: Fleet tools (MCP)"]["ok"])
        self.assertTrue(by_name["Antigravity: Fleet tools (MCP)"]["ok"])
        # No user-facing "AGY" or legacy "ip-fleet MCP" in any doctor check name
        for name in by_name:
            self.assertNotIn("AGY", name, f"Doctor label leaked AGY: {name!r}")
            self.assertNotIn("ip-fleet MCP", name, f"Legacy doctor label still present: {name!r}")
        for m in config.AGY_MODELS:
            self.assertNotIn("AGY", str(m.get("label") or ""))
        for _rx, label in pty_host.BLOCKING_DIALOG_PATTERNS:
            self.assertNotIn("AGY", label)

    def test_05_doctor_missing_binaries_say_not_installed(self) -> None:
        """Missing Claude/Codex/Antigravity CLIs and iTerm2 must say 'not installed', not bare fallback path."""
        fake_root = Path(self._td.name) / "missing-bins"
        missing_claude = str(fake_root / "claude")
        missing_codex = str(fake_root / "codex")
        missing_agy = str(fake_root / "agy")
        present_claude = str(fake_root / "claude-present")
        fake_root.mkdir(parents=True, exist_ok=True)
        Path(present_claude).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        real_exists = os.path.exists

        def _fake_exists(p: Any) -> bool:
            if str(p) == "/Applications/iTerm.app":
                return False
            return real_exists(p)

        with (
            mock.patch.object(trip, "CLAUDE_BIN", missing_claude),
            mock.patch.object(trip, "CODEX_BIN", missing_codex),
            mock.patch.object(trip, "AGY_BIN", missing_agy),
            mock.patch.object(trip.os.path, "exists", side_effect=_fake_exists),
            mock.patch.object(trip, "trip_status", return_value={"fleetd_up": True, "caffeinate_running": True, "tailscale_ip": None, "disk_free_gb": 100.0}),
            mock.patch.object(trip, "check_seat_keeper_status", return_value={"name": "Seat keeper (fleet-seats)", "ok": True, "detail": "ok"}),
            mock.patch.object(trip, "codex_remote_control_status", return_value={"desktop_running": False, "websocket_conflict_409": False, "slot_owner": "cli-daemon", "mobile_paired": True}),
            mock.patch.object(trip, "account_statuses", return_value=[]),
        ):
            doc = trip.run_doctor()

        by_name = {c["name"]: c for c in doc["checks"]}
        for check_name, expected_path in (
            ("Claude CLI", missing_claude),
            ("Codex CLI", missing_codex),
            ("Antigravity CLI", missing_agy),
            ("iTerm2 installed", "/Applications/iTerm.app"),
        ):
            chk = by_name[check_name]
            self.assertFalse(chk["ok"], msg=f"{check_name} should be ok=False when missing")
            self.assertIn("not installed", chk["detail"].lower(), msg=f"{check_name} detail must say 'not installed': {chk!r}")
            self.assertIn(expected_path, chk["detail"], msg=f"{check_name} detail should note looked-in path: {chk!r}")
            self.assertNotEqual(chk["detail"].strip(), expected_path, msg=f"{check_name} must not print bare missing path")

        # When installed, detail remains the actual path
        with (
            mock.patch.object(trip, "CLAUDE_BIN", present_claude),
            mock.patch.object(trip, "trip_status", return_value={"fleetd_up": True, "caffeinate_running": True, "tailscale_ip": None, "disk_free_gb": 100.0}),
            mock.patch.object(trip, "check_seat_keeper_status", return_value={"name": "Seat keeper (fleet-seats)", "ok": True, "detail": "ok"}),
            mock.patch.object(trip, "codex_remote_control_status", return_value={"desktop_running": False, "websocket_conflict_409": False, "slot_owner": "cli-daemon", "mobile_paired": True}),
            mock.patch.object(trip, "account_statuses", return_value=[]),
        ):
            doc_ok = trip.run_doctor()
        c_chk = next(c for c in doc_ok["checks"] if c["name"] == "Claude CLI")
        self.assertTrue(c_chk["ok"])
        self.assertEqual(c_chk["detail"], present_claude)


if __name__ == "__main__":
    unittest.main()
