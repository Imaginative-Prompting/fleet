"""Failing-first tests for Item (1): orphan detection at startup & every minute, Deck "orphaned"
state (never `blocked:auth`), safe in-place auto-relaunch gates, and report-only for `no_auto_relaunch`.

Uses ONLY temp HOMEs, fake PIDs, and injected callbacks — NEVER invokes real `/bin/launchctl`.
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

from fleetd import config, launchd, pins, projects, server, trip, usage, watchdog  # noqa: E402


class OrphanDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-orphans-test-")
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.state = self.root / "state"
        self.home.mkdir(parents=True, exist_ok=True)
        self.state.mkdir(parents=True, exist_ok=True)
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "FLEET_STATE_DIR": str(self.state),
                "FLEET_ISOLATED": "1",
                "FLEET_NO_DAEMON": "1",
                "FLEET_TEST_ROOT": str(self.root),
            },
            clear=False,
        )
        self._env_patch.start()
        config.ensure_dirs()
        pins.reset_runtime_caches()
        self.cwd = str(self.root / "workspace")
        Path(self.cwd).mkdir(parents=True, exist_ok=True)
        self.sess_dir = self.state / "sessions"
        self.sess_dir.mkdir(parents=True, exist_ok=True)

        # Forbid ANY real `/bin/launchctl` invocation across all tests in this file!
        orig_run = subprocess.run

        def _guard_run(cmd, *args, **kwargs):
            argv0 = str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
            if "launchctl" in argv0:
                raise AssertionError(f"Real launchctl MUST NEVER be called in orphan tests: {cmd!r}")
            return orig_run(cmd, *args, **kwargs)

        self._run_patch = mock.patch.object(subprocess, "run", side_effect=_guard_run)
        self._run_patch.start()

    def tearDown(self) -> None:
        self._run_patch.stop()
        pins.reset_runtime_caches()
        self._env_patch.stop()
        self._tmp.cleanup()

    def _write_seat(
        self,
        name: str,
        *,
        host_pid: int,
        child_pid: int,
        state: str = "idle",
        queue_len: int = 0,
        input_empty: Any = True,
        human_typing: bool = False,
        role: str = "worker",
        cli: str = "codex",
        account: str = "codex",
        tty: str | None = None,
        no_auto_relaunch: bool | None = None,
    ) -> Path:
        meta: dict[str, Any] = {
            "name": name,
            "cli": cli,
            "account": account,
            "role": role,
            "cwd": self.cwd,
            "tty": tty,
            "host_pid": host_pid,
            "child_pid": child_pid,
            "state": state,
            "queue_len": queue_len,
            "human_typing": human_typing,
            "session_id": f"sid-{name}",
        }
        if input_empty is not None:
            meta["input_empty"] = input_empty
        if isinstance(no_auto_relaunch, bool):
            meta["no_auto_relaunch"] = no_auto_relaunch
        p = self.sess_dir / f"{name}.json"
        p.write_text(json.dumps(meta), encoding="utf-8")
        return p

    def test_01_detects_all_three_orphan_causes_and_passes_healthy_launchers_and_iterm(self) -> None:
        from fleetd import orphans

        orphans.reset_runtime_caches()
        gui_start = 1797655500.0
        fleetd_launcher = 20001
        keeper_launcher = 20002
        iterm_pid = 20003
        other_app_pid = 20099

        # Healthy seats: (1) under live fleetd launcher, (2) under live keeper launcher, (3) under live iTerm2
        self._write_seat("healthy-fleetd", host_pid=30100, child_pid=30101)
        self._write_seat("healthy-keeper", host_pid=30200, child_pid=30201)
        self._write_seat("healthy-iterm", host_pid=30300, child_pid=30301, tty="/dev/ttys005")

        # Orphaned seats:
        # (a) CLI responsible pid is ITSELF
        self._write_seat("orphan-self", host_pid=31100, child_pid=31101)
        # (b) CLI responsible pid is NOT a live Fleet launcher or iTerm2 (unrelated process / dead old launcher)
        self._write_seat("orphan-other", host_pid=31200, child_pid=31201)
        self._write_seat("orphan-dead-resp", host_pid=31300, child_pid=31301)
        # (c) Seat started BEFORE current gui domain (even if responsible pid looks valid!)
        self._write_seat("orphan-pre-gui", host_pid=31400, child_pid=31401)

        bsd: dict[int, dict[str, Any]] = {
            fleetd_launcher: {"pid": fleetd_launcher, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Fleetd", "start": gui_start + 5},
            keeper_launcher: {"pid": keeper_launcher, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Fleetd", "start": gui_start + 6},
            iterm_pid: {"pid": iterm_pid, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "iTerm2", "start": gui_start + 7},
            other_app_pid: {"pid": other_app_pid, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Terminal", "start": gui_start + 8},
            # healthy seats (started after gui_start)
            30100: {"pid": 30100, "ppid": fleetd_launcher, "uid": os.getuid(), "status": 2, "comm": "Python", "start": gui_start + 10},
            30101: {"pid": 30101, "ppid": 30100, "uid": os.getuid(), "status": 2, "comm": "codex", "start": gui_start + 10},
            30200: {"pid": 30200, "ppid": keeper_launcher, "uid": os.getuid(), "status": 2, "comm": "Python", "start": gui_start + 11},
            30201: {"pid": 30201, "ppid": 30200, "uid": os.getuid(), "status": 2, "comm": "codex", "start": gui_start + 11},
            30300: {"pid": 30300, "ppid": iterm_pid, "uid": os.getuid(), "status": 2, "comm": "Python", "start": gui_start + 12},
            30301: {"pid": 30301, "ppid": 30300, "uid": os.getuid(), "status": 2, "comm": "codex", "start": gui_start + 12},
            # orphans
            31100: {"pid": 31100, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": gui_start + 15},
            31101: {"pid": 31101, "ppid": 31100, "uid": os.getuid(), "status": 2, "comm": "codex", "start": gui_start + 15},
            31200: {"pid": 31200, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": gui_start + 16},
            31201: {"pid": 31201, "ppid": 31200, "uid": os.getuid(), "status": 2, "comm": "codex", "start": gui_start + 16},
            31300: {"pid": 31300, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": gui_start + 17},
            31301: {"pid": 31301, "ppid": 31300, "uid": os.getuid(), "status": 2, "comm": "codex", "start": gui_start + 17},
            # pre-gui seat started 300s BEFORE gui_start
            31400: {"pid": 31400, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": gui_start - 300},
            31401: {"pid": 31401, "ppid": 31400, "uid": os.getuid(), "status": 2, "comm": "codex", "start": gui_start - 300},
        }
        paths = {
            fleetd_launcher: str(self.home / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd"),
            keeper_launcher: str(self.home / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd"),
            iterm_pid: "/Applications/iTerm.app/Contents/MacOS/iTerm2",
            other_app_pid: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
        }
        resp_map = {
            30101: (fleetd_launcher, paths[fleetd_launcher]),
            30201: (keeper_launcher, paths[keeper_launcher]),
            30301: (iterm_pid, paths[iterm_pid]),
            31101: (31101, "/opt/homebrew/bin/codex"),
            31201: (other_app_pid, paths[other_app_pid]),
            31301: (99999, str(self.home / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd")),
            31401: (keeper_launcher, paths[keeper_launcher]),
        }

        res = orphans.sweep_orphaned_seats(
            state_dir=self.state,
            auto_relaunch=False,
            list_pids_fn=lambda: list(bsd.keys()),
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda p: (paths.get(p), 0) if p in paths else (None, 3),
            argv_fn=lambda _p: ("", []),
            responsible_fn=lambda p: resp_map.get(p, (-1, None)),
            live_launcher_pids={fleetd_launcher, keeper_launcher},
            gui_domain_start_ts=gui_start,
            gpu_holders_fn=lambda: (set(), True),
        )
        self.assertEqual(
            set(res["orphan_seats"]),
            {"orphan-self", "orphan-other", "orphan-dead-resp", "orphan-pre-gui"},
        )
        by_seat = {o["seat"]: o for o in res["orphans"]}
        self.assertEqual(by_seat["orphan-self"]["reason"], "responsible_self")
        self.assertEqual(by_seat["orphan-other"]["reason"], "responsible_not_live_launcher")
        self.assertEqual(by_seat["orphan-dead-resp"]["reason"], "responsible_not_live_launcher")
        self.assertEqual(by_seat["orphan-pre-gui"]["reason"], "started_before_gui_domain")

        # Doctor check FAILS naming orphaned seats
        chk = orphans.check_orphaned_seats_status(state_dir=self.state)
        self.assertEqual(chk["name"], "Orphaned seats")
        self.assertFalse(chk["ok"])
        self.assertIn("orphan-self", chk["detail"])

    def test_02_deck_keeps_live_state_clears_orphan_caused_auth_only_and_never_folds_quiet(self) -> None:
        from fleetd import orphans

        orphans.reset_runtime_caches()
        self._write_seat("orph-working", host_pid=32000, child_pid=32001, state="working")
        self._write_seat("orph-auth", host_pid=32100, child_pid=32101, state="idle")
        self._write_seat("orph-real-logout", host_pid=32200, child_pid=32201, state="idle", account="claude-2")
        bsd = {
            32000: {"pid": 32000, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            32001: {"pid": 32001, "ppid": 32000, "uid": os.getuid(), "status": 2, "comm": "claude", "start": 1000.0},
            32100: {"pid": 32100, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            32101: {"pid": 32101, "ppid": 32100, "uid": os.getuid(), "status": 2, "comm": "claude", "start": 1000.0},
            32200: {"pid": 32200, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            32201: {"pid": 32201, "ppid": 32200, "uid": os.getuid(), "status": 2, "comm": "claude", "start": 1000.0},
        }
        orphans.sweep_orphaned_seats(
            state_dir=self.state,
            auto_relaunch=False,
            list_pids_fn=lambda: list(bsd.keys()),
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: (None, 3),
            argv_fn=lambda _p: ("", []),
            responsible_fn=lambda p: (p, "/opt/homebrew/bin/claude"),
            live_launcher_pids={20001},
            gui_domain_start_ts=900.0,
            gpu_holders_fn=lambda: (set(), True),
        )

        accounts = [
            {"id": "claude-1", "cli": "claude", "logged_in": True},
            {"id": "claude-2", "cli": "claude", "logged_in": False},
        ]
        sessions = [
            {
                "name": "orph-working",
                "cli": "claude",
                "account": "claude-1",
                "state": "working",
                "cwd": self.cwd,
                "last_active_at": 100.0,
            },
            {
                "name": "orph-auth",
                "cli": "claude",
                "account": "claude-1",
                "state": "idle",
                "blocked_dialog": "auth",
                "last_snippet": "Not logged in · Please run /login (401 OAuth token expired)",
                "cwd": self.cwd,
                "last_active_at": 100.0,
            },
            {
                "name": "orph-real-logout",
                "cli": "claude",
                "account": "claude-2",
                "state": "idle",
                "last_snippet": "Not logged in · Please run /login",
                "cwd": self.cwd,
                "last_active_at": 100.0,
            },
        ]
        orph_info = orphans.annotate_sessions_with_orphans(sessions, state_dir=self.state, accounts=accounts)
        watchdog.annotate_sessions_with_watchdog(sessions, [], accounts=accounts)
        projects.enrich_sessions_for_deck(sessions, [], accounts=accounts, now=99999.0)

        by_name = {s["name"]: s for s in sessions}
        # 1. Orphaned working seat KEEPS state="working" (never overwritten to "orphaned")!
        self.assertEqual(by_name["orph-working"]["state"], "working")
        self.assertTrue(by_name["orph-working"]["orphaned"])
        self.assertFalse(by_name["orph-working"]["blocked_auth"])

        # 2. Orphaned seat on a logged-in account clears false orphan-induced blocked_auth, keeps state="idle" & not quiet!
        self.assertEqual(by_name["orph-auth"]["state"], "idle")
        self.assertTrue(by_name["orph-auth"]["orphaned"])
        self.assertFalse(by_name["orph-auth"]["blocked_auth"])
        self.assertIsNone(by_name["orph-auth"].get("blocked_dialog"))
        self.assertFalse(by_name["orph-auth"]["is_quiet"], "Orphaned seat must never disappear into Quiet fold")

        # 3. Orphaned seat whose account IS genuinely logged_in=False keeps blocked_auth=True!
        self.assertTrue(by_name["orph-real-logout"]["orphaned"])
        self.assertTrue(by_name["orph-real-logout"]["blocked_auth"])
        self.assertEqual(by_name["orph-real-logout"]["state"], "blocked:auth")

        # Deck sanitization keeps state untouched + orphaned + orphan summary cleanly with zero host paths or PIDs!
        san = server.sanitize_deck_state_payload({"sessions": sessions, "orphans": orph_info})
        san_by_name = {s["name"]: s for s in san["sessions"]}
        self.assertEqual(san_by_name["orph-working"]["state"], "working")
        self.assertTrue(san_by_name["orph-working"]["orphaned"])
        self.assertEqual(san_by_name["orph-auth"]["state"], "idle")
        self.assertTrue(san_by_name["orph-auth"]["orphaned"])
        self.assertFalse(san_by_name["orph-auth"]["blocked_auth"])
        self.assertIsInstance(san_by_name["orph-auth"]["orphan"], dict)
        self.assertNotIn("child_pid", san_by_name["orph-auth"]["orphan"])
        self.assertNotIn("host_pid", san_by_name["orph-auth"]["orphan"])
        self.assertNotIn("cwd", san_by_name["orph-auth"])
        self.assertEqual(san["orphans"]["orphan_count"], 3)
        self.assertEqual(set(san["orphans"]["orphan_seats"]), {"orph-working", "orph-auth", "orph-real-logout"})

        # _compute_state_sig ignores orphans.updated_at / elapsed_ms (no SSE churn)
        sig1 = server._compute_state_sig({"sessions": [], "orphans": {"ok": True, "orphan_count": 0, "orphan_seats": [], "updated_at": 100.0}})
        sig2 = server._compute_state_sig({"sessions": [], "orphans": {"ok": True, "orphan_count": 0, "orphan_seats": [], "updated_at": 200.0}})
        self.assertEqual(sig1, sig2)

        # Background run_watchdog_tick() ALSO never emits a blocked:auth alert when orphan is the cause!
        sent_wd: list[tuple[str, str]] = []
        raw_sessions = [
            {
                "name": "orph-auth",
                "cli": "claude",
                "account": "claude-1",
                "state": "idle",
                "last_snippet": "Not logged in · Please run /login (401 OAuth token expired)",
                "cwd": self.cwd,
                "last_active_at": 100.0,
            }
        ]
        watchdog.run_watchdog_tick(
            now=200.0,
            sessions=raw_sessions,
            briefs=[],
            accounts=accounts,
            enable_auto_probe=False,
            send_fn=lambda to, msg, **_kw: sent_wd.append((to, msg)) or {"ok": True},
        )
        self.assertEqual(sent_wd, [], f"Watchdog must not send blocked:auth alert for orphaned seat: {sent_wd}")
        self.assertEqual(raw_sessions[0]["state"], "idle")
        self.assertTrue(raw_sessions[0]["orphaned"])
        self.assertFalse(raw_sessions[0]["blocked_auth"])

        # trip.run_doctor() surfaces the "Orphaned seats" FAIL check
        with (
            mock.patch.object(trip, "trip_status", return_value={"fleetd_up": True, "caffeinate_running": True, "tailscale_ip": None, "disk_free_gb": 100.0}),
            mock.patch.object(trip, "check_seat_keeper_status", return_value={"name": "Seat keeper (fleet-seats)", "ok": True, "detail": "ok"}),
            mock.patch.object(trip, "check_program_pins_status", return_value={"name": "Program pins", "ok": True, "detail": "ok"}),
            mock.patch.object(trip, "codex_remote_control_status", return_value={"desktop_running": False, "websocket_conflict_409": False, "slot_owner": "cli-daemon", "mobile_paired": True}),
            mock.patch.object(trip, "account_statuses", return_value=[]),
        ):
            doc = trip.run_doctor()
        ochk = next((c for c in doc["checks"] if c["name"] == "Orphaned seats"), None)
        self.assertIsNotNone(ochk)
        self.assertFalse(ochk["ok"])
        self.assertIn("orph-auth", ochk["detail"])

    def test_03_auto_relaunch_gates_idle_empty_input_helpers_gpu_and_no_auto_relaunch(self) -> None:
        from fleetd import orphans

        orphans.reset_runtime_caches()
        # 1. Ready orphan -> MUST auto-relaunch in place!
        self._write_seat("ready-orphan", host_pid=33100, child_pid=33101, state="idle", input_empty=True)
        # 2. Busy orphan -> MUST hold!
        self._write_seat("busy-orphan", host_pid=33200, child_pid=33201, state="working", input_empty=True)
        # 3. Non-empty input box -> MUST hold!
        self._write_seat("draft-orphan", host_pid=33300, child_pid=33301, state="idle", input_empty=False)
        # 4. Non-helper child process -> MUST hold!
        self._write_seat("child-orphan", host_pid=33400, child_pid=33401, state="idle", input_empty=True)
        # 5. Active gpu.py ticket -> MUST hold!
        self._write_seat("gpu-orphan", host_pid=33500, child_pid=33501, state="idle", input_empty=True)
        # 6. chief-of-staff (default no_auto_relaunch) -> report-only, NEVER auto-relaunched!
        self._write_seat("chief-of-staff", host_pid=33600, child_pid=33601, state="idle", input_empty=True, role="director")
        # 7. Explicit no_auto_relaunch=True -> report-only, NEVER auto-relaunched!
        self._write_seat("optout-orphan", host_pid=33700, child_pid=33701, state="idle", input_empty=True, no_auto_relaunch=True)
        # 8. Missing input_empty (unknown input box state) -> fail closed, MUST hold!
        self._write_seat("unknown-input-orphan", host_pid=33800, child_pid=33801, state="idle", input_empty=None)

        bsd = {
            33100: {"pid": 33100, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            33101: {"pid": 33101, "ppid": 33100, "uid": os.getuid(), "status": 2, "comm": "codex", "start": 1000.0},
            33102: {"pid": 33102, "ppid": 33101, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},  # MCP helper -> OK
            33200: {"pid": 33200, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            33201: {"pid": 33201, "ppid": 33200, "uid": os.getuid(), "status": 2, "comm": "codex", "start": 1000.0},
            33300: {"pid": 33300, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            33301: {"pid": 33301, "ppid": 33300, "uid": os.getuid(), "status": 2, "comm": "codex", "start": 1000.0},
            33400: {"pid": 33400, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            33401: {"pid": 33401, "ppid": 33400, "uid": os.getuid(), "status": 2, "comm": "codex", "start": 1000.0},
            33402: {"pid": 33402, "ppid": 33401, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},  # build worker -> BLOCK
            33500: {"pid": 33500, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            33501: {"pid": 33501, "ppid": 33500, "uid": os.getuid(), "status": 2, "comm": "codex", "start": 1000.0},
            33600: {"pid": 33600, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            33601: {"pid": 33601, "ppid": 33600, "uid": os.getuid(), "status": 2, "comm": "claude", "start": 1000.0},
            33700: {"pid": 33700, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            33701: {"pid": 33701, "ppid": 33700, "uid": os.getuid(), "status": 2, "comm": "codex", "start": 1000.0},
            33800: {"pid": 33800, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            33801: {"pid": 33801, "ppid": 33800, "uid": os.getuid(), "status": 2, "comm": "codex", "start": 1000.0},
        }
        argv_map = {
            33102: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.mcp_server"]),
            33402: ("/opt/homebrew/bin/python3", ["python3", "render_scene.py"]),
        }
        gpu_status_text = (
            "GPU queue (Forge), 01:16:06  (order: fleet)\n"
            "  HOLDS  nobody\n"
            "  RUNNING (1):\n"
            "    gpu-orphan:unit-tests (cpu, shared) for 10 s, est 2.0 min\n"
            "  queue empty\n"
        )
        parsed_gpu = usage._parse_gpu_status(gpu_status_text)
        gpu_holders = projects.extract_gpu_ticket_holders(parsed_gpu)
        self.assertIn("gpu-orphan", gpu_holders)

        relaunches: list[dict] = []
        notices: list[tuple[str, str]] = []

        res = orphans.sweep_orphaned_seats(
            state_dir=self.state,
            auto_relaunch=True,
            list_pids_fn=lambda: list(bsd.keys()),
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: (None, 3),
            argv_fn=lambda p: argv_map.get(p, ("", [])),
            responsible_fn=lambda p: (p, "/opt/homebrew/bin/codex"),
            live_launcher_pids={20001},
            gui_domain_start_ts=900.0,
            gpu_holders_fn=lambda: (gpu_holders, True),
            relaunch_fn=lambda **kw: relaunches.append(dict(kw)) or {"ok": True},
            notify_fn=lambda to, m: notices.append((to, m)),
        )

        # ONLY `ready-orphan` is auto-relaunched!
        self.assertEqual([r["name"] for r in relaunches], ["ready-orphan"])
        self.assertEqual(res["relaunched_seats"], ["ready-orphan"])
        self.assertFalse(relaunches[0]["confirm_remote_restart"])

        # All other 7 stay reported as orphaned with clear protected/hold_reason
        remaining = {o["seat"]: o for o in res["orphans"]}
        self.assertEqual(
            set(remaining.keys()),
            {
                "busy-orphan",
                "draft-orphan",
                "child-orphan",
                "gpu-orphan",
                "chief-of-staff",
                "optout-orphan",
                "unknown-input-orphan",
            },
        )
        self.assertIn("input", remaining["unknown-input-orphan"]["hold_reason"].lower())
        self.assertTrue(remaining["chief-of-staff"]["protected"])
        self.assertFalse(remaining["chief-of-staff"]["can_restart"], "Supervisor seat must report orphan.can_restart=False")
        self.assertTrue(remaining["optout-orphan"]["protected"])
        self.assertTrue(remaining["optout-orphan"]["can_restart"], "Manually protected non-supervisor seat must report orphan.can_restart=True")
        self.assertTrue(remaining["busy-orphan"]["can_restart"], "Temporary busy hold must still report orphan.can_restart=True")

        # Even if chief-of-staff has no_auto_relaunch explicitly turned off, orphan.can_restart stays False!
        san_chk_sessions = [
            {"name": "chief-of-staff", "cli": "claude", "state": "idle"},
            {"name": "optout-orphan", "cli": "codex", "state": "idle"},
        ]
        orphans.annotate_sessions_with_orphans(san_chk_sessions, state_dir=self.state)
        san_out = server.sanitize_deck_state_payload({"sessions": san_chk_sessions})
        san_map = {s["name"]: s["orphan"] for s in san_out["sessions"]}
        self.assertFalse(san_map["chief-of-staff"]["can_restart"])
        self.assertTrue(san_map["optout-orphan"]["can_restart"])

        # Explicitly disabling no_auto_relaunch on chief-of-staff still keeps orphan.can_restart=False in sweep!
        self._write_seat("chief-of-staff", host_pid=33600, child_pid=33601, state="working", input_empty=True, role="director", no_auto_relaunch=False)
        res_chief_off = orphans.sweep_orphaned_seats(
            state_dir=self.state,
            auto_relaunch=False,
            list_pids_fn=lambda: [33600, 33601],
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: (None, 3),
            argv_fn=lambda _p: ("", []),
            responsible_fn=lambda p: (p, "/opt/homebrew/bin/claude"),
            live_launcher_pids={20001},
            gui_domain_start_ts=900.0,
            gpu_holders_fn=lambda: (set(), True),
        )
        chief_rec = next(o for o in res_chief_off["orphans"] if o["seat"] == "chief-of-staff")
        self.assertFalse(chief_rec["protected"])
        self.assertFalse(chief_rec["can_restart"])
        self.assertIn("idle", remaining["busy-orphan"]["hold_reason"].lower())
        self.assertIn("input", remaining["draft-orphan"]["hold_reason"].lower())
        self.assertIn("child", remaining["child-orphan"]["hold_reason"].lower())
        self.assertIn("gpu", remaining["gpu-orphan"]["hold_reason"].lower())

        # Chief notified once for protected/held seats
        chief_msgs = [m for to, m in notices if to == "chief-of-staff"]
        self.assertTrue(any("optout-orphan" in m for m in chief_msgs))
        self.assertTrue(any("gpu-orphan" in m for m in chief_msgs))

    def test_04_gui_domain_creator_parser_uses_safe_launchd_helper_only(self) -> None:
        from fleetd import orphans

        seen_argv: list[list[str]] = []

        def _fake_run(argv, **_kw):
            seen_argv.append(list(argv))
            return subprocess.CompletedProcess(
                argv,
                0,
                stdout="gui/501 = {\n\ttype = login\n\tcreator = loginwindow[20471]\n}\n",
                stderr="",
            )

        r = launchd.launchctl_print_gui_domain(uid=501, launchctl_bin="/bin/launchctl", run_fn=_fake_run)
        self.assertEqual(seen_argv, [["/bin/launchctl", "print", "gui/501"]])
        self.assertEqual(r.returncode, 0)

        ts = orphans.current_gui_domain_start_ts(
            bsdinfo_fn=lambda p: {"pid": 20471, "start": 1797655557.25} if p == 20471 else None,
            domain_print_fn=lambda: r.stdout,
            use_cache=False,
        )
        self.assertAlmostEqual(ts or 0.0, 1797655557.25, places=2)


if __name__ == "__main__":
    unittest.main()
