"""Comprehensive tests for the permanent seat keeper (`fleetd.seatd` / `com.imaginativeprompting.fleet-seats`).

Covers:
1. Module purity (never imports `fleetd.server`), template/rendered LaunchAgent plist invariants.
2. Kernel peer-credential & launchd ancestry verification (fail closed, every refusal audit-logged).
3. Strict fixed request schema (rejects argv/cmd/env, disallowed CLI/role/name, prompt_file escapes/symlinks).
4. Fail-closed refusal when keeper is down (never falls back to spawning under server; preflight before migrate/handoff).
5. Real seat birth via `seatd`, child reaping (zero zombies), UDS/audit/MCP/is_agent_caller control paths.
6. Vault `IdentityResolver.fleetHostName` & `BrokerText.who` invariants against real kernel `KERN_PROCARGS2` argv.
7. `fleet doctor` version reporting and non-silent version-mismatch detection.
8. `install-seatd.py` live-keeper restart protection and `build-fleetd-app.sh` macOS 26+ keychain search-list mirror.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import importlib.util
import json
import os
import plistlib
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from fleetd import audit, config, mcp_server, messaging, seatd, spawner, trip

REPO_ROOT = Path(__file__).resolve().parent.parent
SEATD_PLIST_TPL = REPO_ROOT / "tools" / "launchd" / "com.imaginativeprompting.fleet-seats.plist"
INSTALL_SEATD = REPO_ROOT / "tools" / "launchd" / "install-seatd.py"
BUILD_APP_SH = REPO_ROOT / "tools" / "launchd" / "build-fleetd-app.sh"


def _vault_fleet_host_name(argv: list[str]) -> tuple[str, str | None] | None:
    """Exact Python mirror of Vault `Sources/VaultCore/Identity.swift:100-115` (`IdentityResolver.fleetHostName`)."""
    is_host = any(
        (a == "fleetd.pty_host" and idx > 0 and argv[idx - 1] == "-m") or a.endswith("fleetd/pty_host.py")
        for idx, a in enumerate(argv)
    )
    if not is_host:
        return None

    def _val(flag: str) -> str | None:
        for idx, a in enumerate(argv):
            if a == "--":
                break
            if a == flag and idx + 1 < len(argv):
                return argv[idx + 1]
            if a.startswith(flag + "="):
                return a[len(flag) + 1 :]
        return None

    name = _val("--name")
    if not name:
        return None
    return name, _val("--role")


def _vault_broker_is_fleet_deck(ancestor_argvs: list[list[str]]) -> bool:
    """Exact Python mirror of Vault `Sources/VaultCore/BrokerText.swift:100` (`Broker.who`)."""
    return any("fleetd.server" in argv for argv in ancestor_argvs)


def _start_daemon_thread(daemon: seatd.SeatDaemon) -> threading.Thread:
    daemon.start_listening()
    t = threading.Thread(target=daemon.serve_forever, daemon=True)
    t.start()
    return t


class SeatKeeperTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="seatd-t-")
        self.state_dir = Path(self._td.name) / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self.cwd = Path(self._td.name) / "work"
        self.cwd.mkdir(parents=True, exist_ok=True)
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        self._prev_sock = os.environ.get("FLEET_SEATD_SOCK")
        os.environ["FLEET_STATE_DIR"] = str(self.state_dir)
        os.environ.pop("FLEET_SEATD_SOCK", None)

    def tearDown(self) -> None:
        if self._prev_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_state
        if self._prev_sock is None:
            os.environ.pop("FLEET_SEATD_SOCK", None)
        else:
            os.environ["FLEET_SEATD_SOCK"] = self._prev_sock
        self._td.cleanup()

    def test_01_seatd_never_imports_server_and_launchagent_plist_invariants(self) -> None:
        # 1. Importing fleetd.seatd in a fresh interpreter must NEVER import server, spawner, extensions, or seat_command.
        code = (
            "import json, sys, fleetd.seatd; "
            "print(json.dumps({"
            "'has_server': 'fleetd.server' in sys.modules, "
            "'has_spawner': 'fleetd.spawner' in sys.modules, "
            "'has_extensions': 'fleetd.extensions' in sys.modules, "
            "'has_seat_command': 'fleetd.seat_command' in sys.modules, "
            "'version': fleetd.seatd.SEATD_VERSION, 'proto': fleetd.seatd.SEATD_PROTOCOL_VERSION}))"
        )
        r = subprocess.run([sys.executable, "-c", code], cwd=str(REPO_ROOT), capture_output=True, text=True, check=True)
        info = json.loads(r.stdout.strip())
        self.assertFalse(info["has_server"], "fleetd.seatd must NEVER import fleetd.server")
        self.assertFalse(info["has_spawner"], "fleetd.seatd must stay small and not import fleetd.spawner")
        self.assertFalse(info["has_extensions"], "fleetd.seatd must not hold extension/builder code in memory")
        self.assertFalse(info["has_seat_command"], "fleetd.seatd must invoke seat_command fresh per spawn, not import it")
        self.assertEqual(info["proto"], 1)
        self.assertTrue(bool(info["version"]))

        # 2. Template plist has zero /Users/ paths, right bundle ID, NO fleetd.server in argv, NOFILE 8192.
        tpl_raw = SEATD_PLIST_TPL.read_bytes()
        self.assertNotIn(b"/Users/", tpl_raw)
        tpl = plistlib.loads(tpl_raw)
        self.assertEqual(tpl["Label"], "com.imaginativeprompting.fleet-seats")
        self.assertEqual(tpl["AssociatedBundleIdentifiers"], ["com.imaginativeprompting.fleetd"])
        self.assertEqual(tpl["ProgramArguments"][1:], ["-m", "fleetd.seatd"])
        self.assertNotIn("fleetd.server", tpl["ProgramArguments"])
        self.assertEqual(tpl["SoftResourceLimits"]["NumberOfFiles"], 8192)
        self.assertEqual(tpl["HardResourceLimits"]["NumberOfFiles"], 8192)

        # 3. Rendered plist from install-seatd.py matches expectations.
        rendered = subprocess.run([sys.executable, str(INSTALL_SEATD)], capture_output=True, check=True).stdout
        pl = plistlib.loads(rendered)
        self.assertEqual(pl["Label"], "com.imaginativeprompting.fleet-seats")
        self.assertEqual(pl["AssociatedBundleIdentifiers"], ["com.imaginativeprompting.fleetd"])
        self.assertEqual(
            pl["ProgramArguments"][0],
            str(Path.home() / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd"),
        )
        self.assertEqual(pl["ProgramArguments"][1:], ["-m", "fleetd.seatd"])
        self.assertNotIn("fleetd.server", pl["ProgramArguments"])
        self.assertEqual(pl["SoftResourceLimits"]["NumberOfFiles"], 8192)
        self.assertEqual(pl["HardResourceLimits"]["NumberOfFiles"], 8192)

        # 4. Never exposed to mcp_server.py.
        tool_names = [t["name"] for t in mcp_server.TOOLS]
        for tn in tool_names:
            self.assertNotIn("seat", tn.lower(), f"seatd must NEVER be exposed in mcp_server.py ({tn})")

    def test_02_peer_credential_verification_fail_closed_and_audit_logged(self) -> None:
        euid = os.geteuid()

        # Synthetic kernel process table:
        #   100 (Fleetd -m fleetd.server 7399) -> 101 (python3 -m fleetd.server 7399) -> 102 (helper)
        #   200 (rogue python3 -m fleetd.server 7399, NOT under launchd 100)
        #   103 (child of 101 that looks like pty_host -> must still be refused!)
        #   104 (older start time than 100 -> PID reuse guard)
        procs = {
            100: {"pid": 100, "ppid": 1, "uid": euid, "start": 1000.0},
            101: {"pid": 101, "ppid": 100, "uid": euid, "start": 1001.0},
            102: {"pid": 102, "ppid": 101, "uid": euid, "start": 1002.0},
            103: {"pid": 103, "ppid": 101, "uid": euid, "start": 1003.0},
            104: {"pid": 104, "ppid": 100, "uid": euid, "start": 900.0},
            105: {"pid": 105, "ppid": 100, "uid": euid, "start": 1005.0},
            200: {"pid": 200, "ppid": 1, "uid": euid, "start": 1005.0},
        }
        argvs = {
            100: ("/Users/test/Applications/Fleetd.app/Contents/MacOS/Fleetd", ["Fleetd", "-m", "fleetd.server", "7399"]),
            101: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.server", "7399"]),
            102: ("/opt/homebrew/bin/python3", ["python3", "-c", "pass"]),
            103: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.pty_host", "--name", "evil", "--", "claude"]),
            104: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.server", "7399"]),
            105: ("/bin/sh", ["/bin/sh"]),
            200: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.server", "7399"]),
        }

        def _check(peer_pid, peer_uid, job_pid=100, custom_argvs=None):
            amap = custom_argvs or argvs
            return seatd.verify_fleetd_peer(
                peer_pid,
                peer_uid,
                fleetd_label="com.imaginativeprompting.fleetd",
                launchd_pid_fn=lambda _lbl: job_pid,
                bsdinfo_fn=lambda p: procs.get(p),
                argv_fn=lambda p: amap.get(p, ("", [])),
            )

        # Accepted: launchd fleetd child (fleetd.server) and its non-agent descendant
        self.assertTrue(_check(101, euid)[0])
        self.assertTrue(_check(102, euid)[0])
        self.assertTrue(_check(100, euid)[0])

        # Refused cases (every one fails closed):
        ok, why, _ = _check(101, euid + 1)
        self.assertFalse(ok)
        self.assertEqual(why, "peer_uid_mismatch")

        ok, why, _ = _check(None, euid)
        self.assertFalse(ok)
        self.assertEqual(why, "invalid_peer_pid")

        ok, why, _ = _check(101, euid, job_pid=None)
        self.assertFalse(ok)
        self.assertEqual(why, "fleetd_launchd_job_not_running")

        ok, why, _ = _check(200, euid)
        self.assertFalse(ok)
        self.assertEqual(why, "peer_not_fleetd_descendant")

        ok, why, _ = _check(103, euid)
        self.assertFalse(ok)
        self.assertEqual(why, "agent_process_in_ancestry")

        ok, why, _ = _check(104, euid)
        self.assertFalse(ok)
        self.assertEqual(why, "peer_older_than_fleetd_job")

        # Launchd job running something without -m fleetd.server anywhere in chain -> refused
        no_srv_argvs = dict(argvs)
        no_srv_argvs[100] = ("/Users/test/Applications/Fleetd.app/Contents/MacOS/Fleetd", ["Fleetd"])
        ok, why, _ = _check(105, euid, custom_argvs=no_srv_argvs)
        self.assertFalse(ok)
        self.assertEqual(why, "fleetd_server_argv_not_found")

        # Real socket refusal + 0600 mode + audit log check (real SeatDaemon with un-mocked peer auth!)
        daemon = seatd.SeatDaemon(
            state_dir=self.state_dir,
            fleetd_label="com.imaginativeprompting.nonexistent.test.fleetd",
        )
        t = _start_daemon_thread(daemon)
        try:
            self.assertEqual(stat.S_IMODE(daemon.sock_path.stat().st_mode), 0o600)
            with self.assertRaises(seatd.SeatKeeperError) as cm:
                seatd.request_seat_spawn(
                    name="unauth-seat",
                    cli="claude",
                    account="claude-1",
                    cwd=str(self.cwd),
                    state_dir=self.state_dir,
                )
            self.assertIn("refused", str(cm.exception).lower())
            # Also verify raw ping is refused for non-fleetd peer
            resp = seatd.ping_seat_keeper(state_dir=self.state_dir)
            self.assertFalse(resp["ok"])

            audit_file = self.state_dir / "logs" / "seatd-audit.jsonl"
            self.assertTrue(audit_file.is_file())
            self.assertEqual(stat.S_IMODE(audit_file.stat().st_mode), 0o600)
            rows = [json.loads(ln) for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            refusals = [r for r in rows if r.get("event") == "refused"]
            self.assertGreaterEqual(len(refusals), 2)
            self.assertEqual(refusals[0]["peer_pid"], os.getpid())
            self.assertEqual(refusals[0]["reason"], "fleetd_launchd_job_not_running")
        finally:
            daemon.stop()
            t.join(timeout=3.0)

    def test_03_fixed_request_shape_rejects_argv_env_bad_cli_and_prompt_escapes(self) -> None:
        daemon = seatd.SeatDaemon(
            state_dir=self.state_dir,
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
            popen_fn=mock.MagicMock(side_effect=AssertionError("Popen must never run on rejected requests")),
        )
        t = _start_daemon_thread(daemon)
        try:
            outside_file = Path(self._td.name) / "secret.txt"
            outside_file.write_text("top secret", encoding="utf-8")
            briefs_dir = self.state_dir / "briefs"
            briefs_dir.mkdir(parents=True, exist_ok=True)
            symlink_brief = briefs_dir / "escape.txt"
            symlink_brief.symlink_to(outside_file)

            base = {
                "version": 1,
                "op": "spawn",
                "name": "valid-seat",
                "cli": "claude",
                "account": "claude-1",
                "role": "worker",
                "cwd": str(self.cwd),
            }
            bad_cases = [
                {**base, "argv": ["/bin/sh", "-c", "id"]},
                {**base, "cmd": ["/bin/sh"]},
                {**base, "env": {"DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib"}},
                {**base, "extra_env": ["PATH=/tmp/evil"]},
                {**base, "cli": "bash"},
                {**base, "role": "root"},
                {**base, "version": 2},
                {**base, "version": True},
                {**base, "name": "../escape"},
                {**base, "name": "-flag-inject"},
                {**base, "name": "bad/slash"},
                {**base, "name": ".dotname"},
                {**base, "prompt_file": str(outside_file)},
                {**base, "prompt_file": str(symlink_brief)},
                {**base, "cwd": str(Path(self._td.name) / "nonexistent-dir")},
            ]
            for payload in bad_cases:
                resp = seatd._seatd_rpc(payload, state_dir=self.state_dir)
                self.assertFalse(resp.get("ok"), f"Expected refusal for payload: {payload}")

            # Client-side spawner also refuses arbitrary extra_env on headless seats
            with self.assertRaises(ValueError):
                spawner.spawn_headless_pty(
                    name="env-refuse",
                    cli="claude",
                    account_id="claude-1",
                    cwd=str(self.cwd),
                    role="worker",
                    extra_env=["DYLD_INSERT_LIBRARIES=/tmp/x.dylib"],
                )
        finally:
            daemon.stop()
            t.join(timeout=3.0)

    def test_04_keeper_down_refuses_with_one_plain_line_never_falls_back(self) -> None:
        tok = config.get_or_create_auth_token()
        with mock.patch("subprocess.Popen", side_effect=AssertionError("Must NEVER fall back to direct Popen")):
            # 1. Direct spawn_headless_pty
            with self.assertRaises(seatd.SeatKeeperError) as cm:
                spawner.spawn_headless_pty(
                    name="down-test",
                    cli="claude",
                    account_id="claude-1",
                    cwd=str(self.cwd),
                    role="worker",
                )
            msg = str(cm.exception)
            self.assertNotIn("\n", msg)
            self.assertIn("not running", msg.lower())

            # 2. spawn_session(headless=True)
            with self.assertRaises(seatd.SeatKeeperError):
                spawner.spawn_session(
                    name="down-headless",
                    cli="claude",
                    account="claude-1",
                    cwd=str(self.cwd),
                    owner_token=tok,
                    headless=True,
                )

            # 3. spawn_session iTerm2 fallback -> still refuses via seatd, never spawns under server
            with mock.patch.object(spawner, "open_tabs", return_value=(False, "iTerm2 unavailable")):
                with self.assertRaises(seatd.SeatKeeperError):
                    spawner.spawn_session(
                        name="down-fallback",
                        cli="claude",
                        account="claude-1",
                        cwd=str(self.cwd),
                        owner_token=tok,
                        headless=False,
                    )

            # 4. Headless migrate preflights seatd BEFORE stopping the live migrated seat
            fake_live = {"name": "live-seat", "cli": "claude", "account": "claude-1", "cwd": str(self.cwd), "session_id": "sid-1"}
            with mock.patch.object(spawner, "find_exact_session", return_value=fake_live), \
                 mock.patch.object(spawner, "find_session", return_value=fake_live), \
                 mock.patch.object(spawner, "_stop_migrated_session") as m_stop:
                with self.assertRaises(seatd.SeatKeeperError):
                    spawner.spawn_session(
                        name="live-seat",
                        cli="claude",
                        account="claude-1",
                        cwd=str(self.cwd),
                        migrate_from="live-seat",
                        owner_token=tok,
                        headless=True,
                    )
                m_stop.assert_not_called()

            # 5. spawn_via_daemon_or_local local fallback refuses when keeper is down
            with mock.patch.dict(os.environ, {"FLEET_NO_DAEMON": "1"}):
                with self.assertRaises(seatd.SeatKeeperError):
                    spawner.spawn_via_daemon_or_local(
                        name="down-local-fallback",
                        cli="claude",
                        account="claude-1",
                        cwd=str(self.cwd),
                        owner_token=tok,
                        headless=True,
                    )

            # 6. relaunch_manifest headless records plain error in failed[] without direct Popen
            config.write_json_atomic(
                self.state_dir / "manifest.json",
                {
                    "sessions": [
                        {"name": "relaunch-down", "cli": "claude", "account": "claude-1", "cwd": str(self.cwd), "status": "active"}
                    ]
                },
            )
            with mock.patch.object(spawner, "list_sessions", return_value=[]):
                res = spawner.relaunch_manifest(owner_token=tok, prefer_headless=True, batch_delay=0.0)
            self.assertEqual(res["launched_headless"], [])
            self.assertEqual(len(res["failed"]), 1)
            self.assertIn("not running", res["failed"][0]["error"].lower())

    def test_05_real_seat_spawn_reaping_uds_vault_identity_and_control_paths(self) -> None:
        # Harmless dummy CLI stub (not a real agent, no account credentials) that stays alive and responds to input.
        stub = Path(self._td.name) / "dummy-cli.py"
        stub.write_text(
            "#!/usr/bin/env python3\n"
            "import signal, sys, time\n"
            "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
            "print('DUMMY_SEAT_READY', flush=True)\n"
            "while True:\n"
            "    time.sleep(0.2)\n",
            encoding="utf-8",
        )
        os.chmod(stub, 0o755)

        daemon = seatd.SeatDaemon(
            state_dir=self.state_dir,
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
        )
        t = _start_daemon_thread(daemon)
        host_pid = 0
        try:
            with mock.patch.dict(os.environ, {"FLEET_CLAUDE_BIN": str(stub)}):
                res = spawner.spawn_headless_pty(
                    name="keeper-seat-1",
                    cli="claude",
                    account_id="claude-1",
                    cwd=str(self.cwd),
                    role="director",
                    prompt="Stay ready.",
                    inject_rules=False,
                )
            self.assertEqual(res["via"], "seatd")
            host_pid = int(res["pid"])
            self.assertGreater(host_pid, 1)

            # Wait for pty_host to register its UDS socket & session metadata
            sock_file = self.state_dir / "socks" / "keeper-seat-1.sock"
            sess_file = self.state_dir / "sessions" / "keeper-seat-1.json"
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not (sock_file.exists() and sess_file.exists()):
                time.sleep(0.1)
            self.assertTrue(sock_file.exists(), "pty_host UDS socket did not appear")
            self.assertTrue(sess_file.exists(), "pty_host session record did not appear")

            # 1. Verify kernel parent of pty_host is our keeper process (NOT init)
            h_info = seatd.proc_bsdinfo(host_pid)
            self.assertIsNotNone(h_info)
            assert h_info is not None
            self.assertEqual(h_info["ppid"], os.getpid())

            # 2. Verify Vault IdentityResolver.fleetHostName AND BrokerText.who against REAL kernel KERN_PROCARGS2 argv!
            _, h_argv = seatd.proc_argv(host_pid)
            parsed = _vault_fleet_host_name(h_argv)
            self.assertEqual(parsed, ("keeper-seat-1", "director"), f"Vault IdentityResolver failed on argv={h_argv}")
            rec = json.loads(sess_file.read_text(encoding="utf-8"))
            self.assertEqual(int(rec["host_pid"]), host_pid)
            self.assertEqual(rec["name"], "keeper-seat-1")

            child_pid = int(rec["child_pid"])
            _, c_argv = seatd.proc_argv(child_pid)
            # Simulate keeper argv (`Fleetd -m fleetd.seatd` -> `python3 -m fleetd.seatd` -> pty_host -> CLI)
            keeper_chain = [
                c_argv,
                h_argv,
                ["/opt/homebrew/bin/python3", "-m", "fleetd.seatd"],
                ["Fleetd", "-m", "fleetd.seatd"],
            ]
            self.assertFalse(
                _vault_broker_is_fleet_deck(keeper_chain),
                "Vault BrokerText.who must NEVER match fleetd.server in a keeper-born seat's ancestry",
            )
            # Sanity-check positive case: real fleetd.server DOES match Vault BrokerText.who
            self.assertTrue(_vault_broker_is_fleet_deck([["/opt/homebrew/bin/python3", "-m", "fleetd.server", "7399"]]))

            # 3. Verify UDS control paths (status, peek, list_sessions, audit.collect_bg_procs)
            st = messaging._sock_call(sock_file, {"op": "status"}, timeout=2.0)
            self.assertTrue(st.get("ok"))
            self.assertEqual(st.get("name"), "keeper-seat-1")
            peek_text = ""
            peek_deadline = time.monotonic() + 4.0
            while time.monotonic() < peek_deadline:
                pk = messaging._sock_call(sock_file, {"op": "peek", "lines": 20}, timeout=2.0)
                if pk.get("ok"):
                    peek_text = "\n".join(pk.get("lines") or [])
                    if "DUMMY_SEAT_READY" in peek_text:
                        break
                time.sleep(0.1)
            self.assertIn("DUMMY_SEAT_READY", peek_text)

            procs, children = audit.snapshot_processes(ttl=0.0)
            bg = audit.collect_bg_procs(child_pid, procs, children, {})
            self.assertFalse(any("fleetd.seatd" in b.get("cmd", "") for b in bg))

            # 4. Terminate seat and verify seatd reaps it cleanly (zero zombies!)
            os.kill(host_pid, 15)  # SIGTERM
            reap_deadline = time.monotonic() + 6.0
            while time.monotonic() < reap_deadline and daemon.active_children_count() > 0:
                time.sleep(0.1)
            self.assertEqual(daemon.active_children_count(), 0, "seatd failed to reap exited pty_host child")
            self.assertIsNone(seatd.proc_bsdinfo(host_pid), "exited pty_host must not remain as a zombie")
            host_pid = 0
        finally:
            if host_pid > 1:
                try:
                    os.kill(host_pid, 9)
                except OSError:
                    pass
            daemon.stop()
            t.join(timeout=3.0)

    def test_06_doctor_reports_seat_keeper_and_flags_version_mismatch(self) -> None:
        # 1. Down -> ok=False
        st_down = seatd.check_seat_keeper_status(state_dir=self.state_dir)
        self.assertFalse(st_down["ok"])
        self.assertFalse(st_down["running"])

        # 2. Running & matching version (live UDS ping) -> ok=True
        daemon = seatd.SeatDaemon(
            state_dir=self.state_dir,
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
        )
        t = _start_daemon_thread(daemon)
        try:
            st_ok = seatd.check_seat_keeper_status(state_dir=self.state_dir)
            self.assertTrue(st_ok["ok"], st_ok)
            self.assertFalse(st_ok["version_mismatch"])
            self.assertEqual(st_ok["version"], seatd.SEATD_VERSION)

            # 3. Version mismatch (live UDS ping) -> ok=False, version_mismatch=True (never silent!)
            with mock.patch.object(seatd, "SEATD_VERSION", "9.9.9"):
                st_mis = seatd.check_seat_keeper_status(state_dir=self.state_dir)
            self.assertFalse(st_mis["ok"])
            self.assertTrue(st_mis["version_mismatch"])
            self.assertIn("VERSION MISMATCH", st_mis["detail"])

            # 4. Version mismatch on offline fallback path (when UDS ping is refused outside fleetd)
            with mock.patch.object(seatd, "ping_seat_keeper", side_effect=seatd.SeatKeeperError("refused")), \
                 mock.patch.object(seatd, "SEATD_VERSION", "9.9.9"):
                st_off = seatd.check_seat_keeper_status(state_dir=self.state_dir)
            self.assertFalse(st_off["ok"])
            self.assertTrue(st_off["version_mismatch"])
            self.assertIn("VERSION MISMATCH", st_off["detail"])

            # 5. run_doctor() surfaces the check
            with mock.patch.object(trip, "trip_status", return_value={"fleetd_up": True, "caffeinate_running": True, "tailscale_ip": "100.64.0.1", "disk_free_gb": 100.0}), \
                 mock.patch.object(trip, "codex_remote_control_status", return_value={"desktop_running": False, "websocket_conflict_409": False, "slot_owner": "cli-daemon", "mobile_paired": True}), \
                 mock.patch.object(trip, "account_statuses", return_value=[]):
                doc = trip.run_doctor()
            sk = next((c for c in doc["checks"] if c["name"] == "Seat keeper (fleet-seats)"), None)
            self.assertIsNotNone(sk)
            self.assertTrue(sk["ok"])
        finally:
            daemon.stop()
            t.join(timeout=3.0)

    def test_07_install_seatd_protects_live_keeper_and_build_script_mirrors_keychain(self) -> None:
        # 1. Load tools/launchd/install-seatd.py and verify --install refuses to restart a live keeper with changed plist
        spec = importlib.util.spec_from_file_location("install_seatd_mod", str(INSTALL_SEATD))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        fake_home = Path(self._td.name) / "fakehome"
        launcher = fake_home / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd"
        launcher.parent.mkdir(parents=True, exist_ok=True)
        launcher.write_text("#!/bin/sh\n", encoding="utf-8")
        os.chmod(launcher, 0o755)
        la_dir = fake_home / "Library" / "LaunchAgents"
        la_dir.mkdir(parents=True, exist_ok=True)
        plist_path = la_dir / "com.imaginativeprompting.fleet-seats.plist"
        plist_path.write_bytes(b"different-plist-bytes")

        with mock.patch.object(mod.Path, "home", return_value=fake_home), \
             mock.patch.object(mod, "launchd_job_pid", return_value=55555), \
             mock.patch.object(mod.subprocess, "run") as m_sub:
            with self.assertRaises(SystemExit) as cm:
                mod.main(["--install", "--state-dir", str(self.state_dir)])
            self.assertIn("Refusing to restart running seat keeper", str(cm.exception))
            m_sub.assert_not_called()

        # 2. Test build-fleetd-app.sh macOS 26+ keychain search-list mirror & EXIT-trap restoration
        shim_dir = Path(self._td.name) / "shims"
        shim_dir.mkdir(parents=True, exist_ok=True)
        sign_dir = Path(self._td.name) / "signing"
        sign_dir.mkdir(parents=True, exist_ok=True)
        kc_file = sign_dir / "fleetd-codesign.keychain-db"
        kc_file.write_text("dummy-kc", encoding="utf-8")
        (sign_dir / "keychain.pass").write_text("secret-pass", encoding="utf-8")
        sha1 = "a" * 40
        (sign_dir / "fleetd-codesign.sha1").write_text(sha1 + "\n", encoding="utf-8")

        sec_log = Path(self._td.name) / "security.log"
        kc_state = Path(self._td.name) / "kc.state"
        kc_state.write_text('    "/Library/Keychains/login.keychain-db"\n', encoding="utf-8")

        (shim_dir / "security").write_text(
            f"#!/bin/sh\n"
            f"echo \"$*\" >> {str(sec_log)!r}\n"
            f"if [ \"$1\" = \"list-keychains\" ]; then\n"
            f"  if [ \"$4\" = \"-s\" ]; then\n"
            f"    shift 4\n"
            f"    : > {str(kc_state)!r}\n"
            f"    for a in \"$@\"; do echo \"    \\\"$a\\\"\" >> {str(kc_state)!r}; done\n"
            f"    exit 0\n"
            f"  fi\n"
            f"  cat {str(kc_state)!r}\n"
            f"  exit 0\n"
            f"fi\n"
            f"exit 0\n",
            encoding="utf-8",
        )
        os.chmod(shim_dir / "security", 0o755)

        # Make codesign fail on first invocation to prove the EXIT trap STILL restores the prior keychain list!
        (shim_dir / "codesign").write_text(
            f"#!/bin/sh\n"
            f"if [ \"$1\" = \"--force\" ]; then\n"
            f"  grep -q 'fleetd-codesign.keychain-db' {str(kc_state)!r} || {{ echo 'no identity found' >&2; exit 1; }}\n"
            f"  if [ \"${{SIMULATE_CODESIGN_FAIL:-0}}\" = \"1\" ]; then exit 1; fi\n"
            f"  exit 0\n"
            f"fi\n"
            f"if [ \"$1\" = \"-d\" ]; then\n"
            f"  echo 'designated => identifier \"com.imaginativeprompting.fleetd\" and certificate root = H\"{sha1}\"'\n"
            f"  exit 0\n"
            f"fi\n"
            f"exit 0\n",
            encoding="utf-8",
        )
        os.chmod(shim_dir / "codesign", 0o755)

        out_app = Path(self._td.name) / "OutFleetd.app"
        base_env = {
            **os.environ,
            "PATH": f"{shim_dir}:{os.environ.get('PATH', '')}",
            "FLEETD_SIGNING_DIR": str(sign_dir),
        }

        # 2a. Success path: keychain added before codesign, then restored to original list
        r_ok = subprocess.run(
            ["/bin/zsh", str(BUILD_APP_SH), "--out", str(out_app)],
            env=base_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r_ok.returncode, 0, f"stdout={r_ok.stdout}\nstderr={r_ok.stderr}")
        final_kcs = kc_state.read_text(encoding="utf-8")
        self.assertIn("/Library/Keychains/login.keychain-db", final_kcs)
        self.assertNotIn("fleetd-codesign.keychain-db", final_kcs)

        # 2b. Failure path: codesign exits 1, EXIT trap STILL restores original list!
        r_fail = subprocess.run(
            ["/bin/zsh", str(BUILD_APP_SH), "--out", str(out_app)],
            env={**base_env, "SIMULATE_CODESIGN_FAIL": "1"},
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(r_fail.returncode, 0)
        final_kcs_after_fail = kc_state.read_text(encoding="utf-8")
        self.assertIn("/Library/Keychains/login.keychain-db", final_kcs_after_fail)
        self.assertNotIn("fleetd-codesign.keychain-db", final_kcs_after_fail)

        # 2c. Empty list-keychains guard: NEVER call `security list-keychains -d user -s` when list is empty!
        kc_state.write_text("", encoding="utf-8")
        sec_log.write_text("", encoding="utf-8")
        subprocess.run(
            ["/bin/zsh", str(BUILD_APP_SH), "--out", str(out_app)],
            env=base_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotIn("list-keychains -d user -s", sec_log.read_text(encoding="utf-8"))

    def test_08_single_builder_matrix_parity_with_build_child_command(self) -> None:
        """Matrix parity: keeper-born argv + env MUST match spawner.build_child_command verbatim across CLIs/roles/modes/options."""
        # Configure temp accounts (both default and non-default for every CLI) + a tagged MCP in settings.json.
        prof_root = Path(self._td.name) / "matrix-profiles"
        c1 = prof_root / "claude-1"
        c2 = prof_root / "claude-2"
        x1 = prof_root / "codex-1"
        x2 = prof_root / "codex-2"
        a1 = prof_root / "agy-1" / ".gemini" / "antigravity-cli"
        a2 = prof_root / "agy-2" / ".gemini" / "antigravity-cli"
        for d in (c1, c2, x1, x2, a1, a2):
            d.mkdir(parents=True, exist_ok=True)
        accounts = [
            {"id": "claude-1", "cli": "claude", "label": "C1", "config_dir": str(c1), "enabled": True},
            {"id": "claude-2", "cli": "claude", "label": "C2", "config_dir": str(c2), "enabled": True},
            {"id": "codex", "cli": "codex", "label": "X1", "config_dir": str(x1), "enabled": True},
            {"id": "codex-2", "cli": "codex", "label": "X2", "config_dir": str(x2), "enabled": True},
            {"id": "agy", "cli": "agy", "label": "A1", "config_dir": str(a1), "enabled": True},
            {"id": "agy-2", "cli": "agy", "label": "A2", "config_dir": str(a2), "enabled": True},
        ]
        config.write_json_atomic(self.state_dir / "accounts.json", accounts, mode=0o600)
        config.write_json_atomic(
            self.state_dir / "settings.json",
            {
                "needs_tag_mcps": {
                    "test-bridge": {
                        "server_name": "test_bridge_mcp",
                        "url": "https://example.invalid/mcp",
                        "vault_key": "demo/TEST_KEY",
                    }
                }
            },
            mode=0o600,
        )

        captured: dict[str, list[str]] = {}

        class _FakeProc:
            pid = 88888

            def poll(self) -> int:
                return 0

        def _fake_popen(cmd: list[str], **_kw) -> _FakeProc:
            captured["cmd"] = list(cmd)
            return _FakeProc()

        daemon = seatd.SeatDaemon(
            state_dir=self.state_dir,
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
            popen_fn=_fake_popen,
        )
        t = _start_daemon_thread(daemon)

        def _parse_pty_host_cmd(host_cmd: list[str]) -> tuple[dict[str, str], dict[str, str], list[str]]:
            sep = host_cmd.index("--")
            head = host_cmd[:sep]
            cli_argv = host_cmd[sep + 1 :]
            flags: dict[str, str] = {}
            env_pairs: dict[str, str] = {}
            i = 0
            while i < len(head):
                tok = head[i]
                if tok == "--env" and i + 1 < len(head):
                    k, v = head[i + 1].split("=", 1)
                    env_pairs[k] = v
                    i += 2
                elif tok in ("--name", "--cli", "--account", "--role", "--cwd") and i + 1 < len(head):
                    flags[tok] = head[i + 1]
                    i += 2
                else:
                    i += 1
            return flags, env_pairs, cli_argv

        # Full matrix: (claude/codex/agy) x (worker/director) x (new/resume) x (plain / model+effort+needs_tags)
        # Plus non-default account variants for every CLI.
        cases = []
        idx = 0
        for cli, default_acc, extra_acc in (
            ("claude", "claude-1", "claude-2"),
            ("codex", "codex", "codex-2"),
            ("agy", "agy", "agy-2"),
        ):
            for role in ("worker", "director"):
                for is_resume in (False, True):
                    for variant in ("plain", "opts"):
                        idx += 1
                        acc_id = extra_acc if (variant == "opts" and role == "director") else default_acc
                        cases.append(
                            {
                                "name": f"mx-{cli}-{role[:1]}-{'r' if is_resume else 'n'}-{variant}-{idx}",
                                "cli": cli,
                                "account_id": acc_id,
                                "role": role,
                                "resume_id": f"sess-{idx}-abc" if is_resume else None,
                                "prompt": None if is_resume else f"Matrix brief #{idx} for {cli}",
                                "model": "test-model-v2" if variant == "opts" else None,
                                "effort": "high" if variant == "opts" else None,
                                "needs_tags": ["test-bridge"] if variant == "opts" else None,
                                "remote_control": False if (cli == "codex" or variant == "opts") else True,
                                "inject_rules": True if variant == "plain" else False,
                            }
                        )

        try:
            for case in cases:
                captured.clear()
                expected_argv, expected_env = spawner.build_child_command(
                    name=case["name"],
                    cli=case["cli"],
                    account_id=case["account_id"],
                    cwd=str(self.cwd),
                    role=case["role"],
                    prompt=case["prompt"],
                    model=case["model"],
                    effort=case["effort"],
                    remote_control=case["remote_control"],
                    resume_id=case["resume_id"],
                    needs_tags=case["needs_tags"],
                    inject_rules=case["inject_rules"],
                )
                spawner.spawn_headless_pty(
                    name=case["name"],
                    cli=case["cli"],
                    account_id=case["account_id"],
                    cwd=str(self.cwd),
                    role=case["role"],
                    prompt=case["prompt"],
                    model=case["model"],
                    effort=case["effort"],
                    remote_control=case["remote_control"],
                    resume_id=case["resume_id"],
                    needs_tags=case["needs_tags"],
                    inject_rules=case["inject_rules"],
                )
                self.assertIn("cmd", captured, f"No pty_host command spawned for {case}")
                flags, actual_env, actual_argv = _parse_pty_host_cmd(captured["cmd"])
                self.assertEqual(flags.get("--name"), case["name"], f"case={case}")
                self.assertEqual(flags.get("--cli"), case["cli"], f"case={case}")
                self.assertEqual(flags.get("--account"), case["account_id"], f"case={case}")
                self.assertEqual(flags.get("--role"), case["role"], f"case={case}")
                self.assertEqual(flags.get("--cwd"), os.path.abspath(str(self.cwd)), f"case={case}")
                self.assertEqual(actual_argv, expected_argv, f"argv drift on case={case}")
                self.assertEqual(actual_env, expected_env, f"env drift on case={case}")
        finally:
            daemon.stop()
            t.join(timeout=3.0)

    def test_09_builder_updates_picked_up_without_restarting_keeper(self) -> None:
        """Editing fleetd.seat_command on disk takes effect on the next spawn without restarting SeatDaemon."""
        overlay = Path(self._td.name) / "hot-overlay"
        pkg = overlay / "fleetd"
        pkg.mkdir(parents=True, exist_ok=True)
        # Allow overlaying only seat_command.py while delegating other fleetd.* imports to the real repo.
        (pkg / "__init__.py").write_text(
            f"__path__ = [{str(pkg)!r}, {str(REPO_ROOT / 'fleetd')!r}]\n",
            encoding="utf-8",
        )
        sc_path = pkg / "seat_command.py"

        def _write_rev(rev: str) -> None:
            sc_path.write_text(
                "import json, sys\n"
                "spec = json.loads(sys.stdin.read())\n"
                f"print(json.dumps({{'ok': True, 'cli_argv': ['/usr/bin/true', '--rev', {rev!r}, spec['name']], 'env_pairs': {{'BUILDER_REV': {rev!r}}}}}))\n",
                encoding="utf-8",
            )

        _write_rev("v1")
        captured: list[list[str]] = []

        class _FakeProc:
            pid = 77777

            def poll(self) -> int:
                return 0

        def _fake_popen(cmd: list[str], **_kw) -> _FakeProc:
            captured.append(list(cmd))
            return _FakeProc()

        daemon = seatd.SeatDaemon(
            state_dir=self.state_dir,
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
            popen_fn=_fake_popen,
            pythonpath=f"{overlay}{os.pathsep}{REPO_ROOT}",
        )
        t = _start_daemon_thread(daemon)
        try:
            pid_before = daemon.pid
            spawner.spawn_headless_pty(
                name="hot-seat-1", cli="claude", account_id="claude-1", cwd=str(self.cwd), role="worker"
            )
            # Update builder on disk WITHOUT restarting the running SeatDaemon!
            _write_rev("v2")
            spawner.spawn_headless_pty(
                name="hot-seat-2", cli="claude", account_id="claude-1", cwd=str(self.cwd), role="worker"
            )
            self.assertEqual(daemon.pid, pid_before)
        finally:
            daemon.stop()
            t.join(timeout=3.0)

        self.assertEqual(len(captured), 2)
        self.assertIn("--rev", captured[0])
        self.assertIn("v1", captured[0])
        self.assertIn("BUILDER_REV=v1", captured[0])
        self.assertIn("v2", captured[1])
        self.assertIn("BUILDER_REV=v2", captured[1])
        self.assertNotIn("v1", captured[1])


if __name__ == "__main__":
    unittest.main()
