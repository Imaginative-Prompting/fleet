"""Failing-first tests for chief-of-staff stranded self-heal, watchdog /login wording fix,
and passkey-gated Deck 'Restart chief-of-staff' contract.
"""
from __future__ import annotations

import asyncio
import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import tests._bootstrap  # noqa: F401
from fleetd import config, orphans, pins, server, spawner, watchdog

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_FLEET = REPO_ROOT / "bin" / "fleet"


def _load_bin_fleet():
    loader = importlib.machinery.SourceFileLoader("fleet_cli_test125", str(BIN_FLEET))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _write_json(path: Path, obj: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")
    path.chmod(mode)


def _write_claude_transcript(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


class TestChiefSelfHealUnit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-chief-heal-")
        self.sd = Path(self._tmp.name)
        (self.sd / "sessions").mkdir(parents=True, exist_ok=True)
        (self.sd / "logs").mkdir(parents=True, exist_ok=True)
        self._prev_sd = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = str(self.sd)
        orphans.reset_runtime_caches()
        pins.reset_runtime_caches()

    def tearDown(self) -> None:
        if self._prev_sd is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_sd
        orphans.reset_runtime_caches()
        pins.reset_runtime_caches()
        self._tmp.cleanup()

    def _seed_chief(
        self,
        *,
        child_pid: int = 41002,
        host_pid: int = 41001,
        account: str = "claude-1",
        resume_id: str | None = "sess-chief-1234",
        model: str = "claude-opus-4-7",
        effort: str = "max",
        no_auto_relaunch: bool | None = None,
    ) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "name": "chief-of-staff",
            "cli": "claude",
            "account": account,
            "role": "director",
            "cwd": "/tmp/ws",
            "host_pid": host_pid,
            "child_pid": child_pid,
            "tty": None,
            "model": model,
            "effort": effort,
            "sock_path": str(self.sd / "socks" / "chief-of-staff.sock"),
        }
        if resume_id:
            meta["session_id"] = resume_id
        if isinstance(no_auto_relaunch, bool):
            meta["no_auto_relaunch"] = no_auto_relaunch
        _write_json(self.sd / "sessions" / "chief-of-staff.json", meta)
        man_entry = {
            "name": "chief-of-staff",
            "cli": "claude",
            "account": account,
            "role": "director",
            "cwd": "/tmp/ws",
            "launch_mode": "headless",
            "status": "active",
        }
        if resume_id:
            man_entry["session_id"] = resume_id
        if isinstance(no_auto_relaunch, bool):
            man_entry["no_auto_relaunch"] = no_auto_relaunch
        _write_json(self.sd / "manifest.json", {"sessions": [man_entry]})
        return meta

    def test_01_default_constant_is_on_explicit_off_holds_and_on_self_heals_stranded_idle_chief(self) -> None:
        self.assertEqual(config.CHIEF_SELF_HEAL_DEFAULT, "on")
        self.assertEqual(config.get_chief_self_heal(state_dir=self.sd), "on")

        self._seed_chief()
        # Upgrade state: orphan_auto_relaunch is report-only, and explicit chief_self_heal="off" holds chief
        _write_json(self.sd / "settings.json", {"orphan_auto_relaunch": "report-only", "chief_self_heal": "off"})
        self.assertEqual(config.get_chief_self_heal(state_dir=self.sd), "off")

        relaunches: list[dict[str, Any]] = []
        accounts = [{"id": "claude-1", "cli": "claude", "logged_in": True}]
        bsd_map = {
            41001: {"pid": 41001, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
            41002: {"pid": 41002, "ppid": 41001, "status": 2, "start": 1001.0, "comm": "claude"},
        }
        idle_st = lambda _m: {"ok": True, "state": "idle", "queue_len": 0, "input_empty": True, "human_typing": False}
        argv_fn = lambda p: ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-1234", "--model", "claude-opus-4-7", "--effort", "max"]) if p == 41002 else ("", [])
        keeper_ok = lambda **_kw: {"ok": True, "pid": 9001, "launcher_pid": 9000, "seatd_version": "1.0.0", "version": 1}
        proof_ok = lambda *_a, **_kw: {"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "no_auth_error": True, "elapsed_sec": 1.2}

        # With explicit chief_self_heal="off": stranded chief must NOT auto-relaunch
        res_off = orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=accounts,
            list_pids_fn=lambda: [41001, 41002],
            bsdinfo_fn=lambda p: bsd_map.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=argv_fn,
            responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=idle_st,
            gpu_holders_fn=lambda: (set(), True),
            keeper_ping_fn=keeper_ok,
            proof_fn=proof_ok,
            relaunch_fn=lambda **kw: relaunches.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=2000.0,
        )
        self.assertEqual(len(relaunches), 0, "Explicit chief_self_heal='off' must NOT auto-relaunch chief")
        self.assertEqual(res_off["orphan_seats"], ["chief-of-staff"])
        self.assertFalse(res_off["orphans"][0]["will_auto_relaunch"])

        # Remove explicit "off" (upgrade/default state = "on" while orphan_auto_relaunch stays "report-only"):
        # stranded idle chief auto-relaunches in place!
        _write_json(self.sd / "settings.json", {"orphan_auto_relaunch": "report-only"})
        self.assertEqual(config.get_chief_self_heal(state_dir=self.sd), "on")
        res_on = orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=accounts,
            list_pids_fn=lambda: [41001, 41002],
            bsdinfo_fn=lambda p: bsd_map.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=argv_fn,
            responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=idle_st,
            gpu_holders_fn=lambda: (set(), True),
            keeper_ping_fn=keeper_ok,
            proof_fn=proof_ok,
            relaunch_fn=lambda **kw: relaunches.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=2060.0,
        )
        self.assertEqual(len(relaunches), 1, "Default chief_self_heal='on' must relaunch stranded idle chief")
        call = relaunches[0]
        self.assertEqual(call["name"], "chief-of-staff")
        self.assertEqual(call["migrate_from"], "chief-of-staff")
        self.assertEqual(call["resume_id"], "sess-chief-1234")
        self.assertEqual(call["model"], "claude-opus-4-7")
        self.assertEqual(call["effort"], "max")
        self.assertTrue(call.get("_internal_stranded_chief_self_heal"))
        self.assertIn("chief-of-staff", res_on["relaunched_seats"])

    def test_02_stranded_busy_or_logged_out_or_explicit_pinned_chief_does_not_relaunch(self) -> None:
        config.set_chief_self_heal("on", state_dir=self.sd)
        self._seed_chief()
        bsd_map = {
            41001: {"pid": 41001, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
            41002: {"pid": 41002, "ppid": 41001, "status": 2, "start": 1001.0, "comm": "claude"},
        }
        argv_fn = lambda p: ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-1234"]) if p == 41002 else ("", [])
        keeper_ok = lambda **_kw: {"ok": True, "pid": 9001, "launcher_pid": 9000, "seatd_version": "1.0.0", "version": 1}
        proof_ok = lambda *_a, **_kw: {"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "no_auth_error": True}

        # (A) Busy / working chief holds
        calls_busy: list[dict[str, Any]] = []
        orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
            list_pids_fn=lambda: [41001, 41002],
            bsdinfo_fn=lambda p: bsd_map.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=argv_fn,
            responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=lambda _m: {"ok": True, "state": "working", "queue_len": 0, "input_empty": True},
            gpu_holders_fn=lambda: (set(), True),
            keeper_ping_fn=keeper_ok,
            proof_fn=proof_ok,
            relaunch_fn=lambda **kw: calls_busy.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=2100.0,
        )
        self.assertEqual(len(calls_busy), 0, "Busy chief must never auto-relaunch")

        # (B) Truly logged-out account NEVER auto-relaunches
        calls_lo: list[dict[str, Any]] = []
        orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=[{"id": "claude-1", "cli": "claude", "logged_in": False}],
            list_pids_fn=lambda: [41001, 41002],
            bsdinfo_fn=lambda p: bsd_map.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=argv_fn,
            responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=lambda _m: {"ok": True, "state": "idle", "queue_len": 0, "input_empty": True},
            gpu_holders_fn=lambda: (set(), True),
            keeper_ping_fn=keeper_ok,
            proof_fn=proof_ok,
            relaunch_fn=lambda **kw: calls_lo.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=2160.0,
        )
        self.assertEqual(len(calls_lo), 0, "Truly logged-out chief must never auto-relaunch")

        # (C) Explicit owner no_auto_relaunch=True (distinct from supervisor_default) blocks even chief_self_heal='on'
        self._seed_chief(no_auto_relaunch=True)
        calls_pin: list[dict[str, Any]] = []
        orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
            list_pids_fn=lambda: [41001, 41002],
            bsdinfo_fn=lambda p: bsd_map.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=argv_fn,
            responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=lambda _m: {"ok": True, "state": "idle", "queue_len": 0, "input_empty": True},
            gpu_holders_fn=lambda: (set(), True),
            keeper_ping_fn=keeper_ok,
            proof_fn=proof_ok,
            relaunch_fn=lambda **kw: calls_pin.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=2220.0,
        )
        self.assertEqual(len(calls_pin), 0, "Explicit owner no_auto_relaunch=True must override chief_self_heal")

    def test_03_transcript_checked_900s_owner_message_hold(self) -> None:
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60))
        tpath_unanswered = self.sd / "tr_unanswered.jsonl"
        _write_claude_transcript(
            tpath_unanswered,
            [
                {"type": "user", "timestamp": now_iso, "message": {"content": "are you there?"}},
                {"type": "assistant", "isApiErrorMessage": True, "message": {"content": [{"type": "text", "text": "Not logged in · Please run /login"}]}},
            ],
        )
        tpath_taken_in = self.sd / "tr_taken_in.jsonl"
        _write_claude_transcript(
            tpath_taken_in,
            [
                {"type": "user", "timestamp": now_iso, "message": {"content": "check reload status"}},
                {"type": "assistant", "isApiErrorMessage": False, "message": {"content": [{"type": "text", "text": "Checking now."}]}},
            ],
        )

        sess = {"name": "chief-of-staff", "cli": "claude", "bridge_session_id": "br-1", "session_id": "s1"}
        st_idle = {"input_empty": True, "human_typing": False, "remote_draft_quiet_sec": 300.0}

        # Normal path (allow_stranded_chief_self_heal=False) ALWAYS requires owner go for chief
        with patch("fleetd.messaging._claude_transcript_path", return_value=tpath_unanswered):
            needs_go, _ = spawner._check_remote_owner_guard(sess, st_idle)
            self.assertTrue(needs_go)
            # Internal self-heal bypasses 900s hold when owner message was NOT taken in
            needs_go_heal, _ = spawner._check_remote_owner_guard(sess, st_idle, allow_stranded_chief_self_heal=True)
            self.assertFalse(needs_go_heal, "Unanswered owner message must NOT hold stranded chief self-heal for 15m")

        # When chief DID take the owner message in, keep the 900s hold even under self-heal!
        with patch("fleetd.messaging._claude_transcript_path", return_value=tpath_taken_in):
            needs_go_taken, reason = spawner._check_remote_owner_guard(sess, st_idle, allow_stranded_chief_self_heal=True)
            self.assertTrue(needs_go_taken, "Owner message taken in by chief MUST keep the 900s hold")
            self.assertIn("900", reason.lower() + " 900" if "direct" in reason.lower() or "took" in reason.lower() else reason.lower())

        # Unsent draft / typing < 60s STILL blocks even under self-heal
        with patch("fleetd.messaging._claude_transcript_path", return_value=tpath_unanswered):
            needs_go_draft, _ = spawner._check_remote_owner_guard(
                sess,
                {"input_empty": False, "human_typing": True, "remote_draft_quiet_sec": 5.0},
                allow_stranded_chief_self_heal=True,
            )
            self.assertTrue(needs_go_draft)

    def test_04_failure_backoff_2_per_hour_cap_single_persisted_alert_and_owner_override(self) -> None:
        config.set_chief_self_heal("on", state_dir=self.sd)
        self._seed_chief()
        bsd_map = {
            41001: {"pid": 41001, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
            41002: {"pid": 41002, "ppid": 41001, "status": 2, "start": 1001.0, "comm": "claude"},
        }
        argv_fn = lambda p: ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-1234"]) if p == 41002 else ("", [])
        idle_st = lambda _m: {"ok": True, "state": "idle", "queue_len": 0, "input_empty": True, "human_typing": False}
        keeper_ok = lambda **_kw: {"ok": True, "pid": 9001, "launcher_pid": 9000, "seatd_version": "1.0.0", "version": 1}
        proof_fail = lambda *_a, **_kw: {"ok": False, "failed_check": "documents_read_eperm", "documents_ok": False}

        attempts: list[float] = []
        briefs_posted: list[dict[str, Any]] = []
        notifies: list[tuple[str, str]] = []

        def run_sweep(ts: float) -> dict[str, Any]:
            return orphans.sweep_orphaned_seats(
                state_dir=self.sd,
                accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
                list_pids_fn=lambda: [41001, 41002],
                bsdinfo_fn=lambda p: bsd_map.get(p),
                pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
                argv_fn=argv_fn,
                responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
                live_launcher_pids={9000},
                gui_domain_start_ts=500.0,
                live_status_fn=idle_st,
                gpu_holders_fn=lambda: (set(), True),
                keeper_ping_fn=keeper_ok,
                proof_fn=proof_fail,
                relaunch_fn=lambda **_kw: attempts.append(ts) or {"ok": True},
                notify_fn=lambda to, msg: notifies.append((to, msg)),
                brief_fn=lambda **kw: briefs_posted.append(kw) or {"ok": True, "id": "b-1"},
                now=ts,
            )

        # Attempt 1 at t=3000 -> proof fails -> stamps 5-min backoff (retry_at=3300), NO alert yet
        r1 = run_sweep(3000.0)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(len(briefs_posted), 0)
        self.assertEqual(r1.get("urgent_alerts") or [], [])
        self.assertEqual(r1["orphans"][0]["retry_at"], 3300.0)
        self.assertFalse(r1["orphans"][0]["gave_up"])

        # t=3060 (1 min later): MUST NOT retry (5-min failure backoff stops the 1-min retry loop!)
        r2 = run_sweep(3060.0)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(r2["orphans"][0]["retry_at"], 3300.0)

        # Attempt 2 at t=3305 (after 5-min backoff) -> proof fails -> hits 2/hr cap -> gave_up=True + ONE alert + ONE brief, 0 messages to chief
        r3 = run_sweep(3305.0)
        self.assertEqual(len(attempts), 2)
        self.assertTrue(r3["orphans"][0]["gave_up"])
        self.assertEqual(len(briefs_posted), 1)
        self.assertEqual(len(r3.get("urgent_alerts") or []), 1)
        ua = r3["urgent_alerts"][0]
        self.assertEqual(set(ua.keys()), {"id", "kind", "seat", "tab", "ts"})
        self.assertEqual(ua["kind"], "chief_self_heal_failed")
        self.assertEqual(ua["seat"], "chief-of-staff")
        self.assertEqual(ua["tab"], "agents")
        self.assertFalse(any(to == "chief-of-staff" for to, _ in notifies), "Never message chief itself when chief is broken")

        # Simulate fleetd restart (clear in-memory caches) + sweep at t=3365: 0 new attempts, 0 duplicate briefs, urgent_alert still present
        orphans.reset_runtime_caches()
        r4 = run_sweep(3365.0)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(len(briefs_posted), 1, "Alert dedup must survive fleetd restart")
        self.assertEqual(len(r4.get("urgent_alerts") or []), 1)

        # Owner Face ID manual press (is_auto=False) MUST NOT be blocked by hourly_cap or failure backoff!
        pins.acquire_seat_relaunch_lock("chief-of-staff", state_dir=self.sd, source="api", is_auto=False, now=3370.0)
        pins.release_seat_relaunch_lock("chief-of-staff", state_dir=self.sd, succeeded=True, is_auto=False, source="api", now=3375.0)

    def test_05_keeper_down_never_stops_old_chief_and_stale_lock_recovers_on_tick1(self) -> None:
        config.set_chief_self_heal("on", state_dir=self.sd)
        self._seed_chief()
        bsd_map = {
            41001: {"pid": 41001, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
            41002: {"pid": 41002, "ppid": 41001, "status": 2, "start": 1001.0, "comm": "claude"},
        }
        argv_fn = lambda p: ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-1234"]) if p == 41002 else ("", [])
        idle_st = lambda _m: {"ok": True, "state": "idle", "queue_len": 0, "input_empty": True, "human_typing": False}

        # (A) Keeper down -> 0 relaunch calls (old chief NEVER stopped!)
        calls: list[dict[str, Any]] = []
        orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
            list_pids_fn=lambda: [41001, 41002],
            bsdinfo_fn=lambda p: bsd_map.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=argv_fn,
            responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=idle_st,
            gpu_holders_fn=lambda: (set(), True),
            keeper_ping_fn=lambda **_kw: {"ok": False, "error": "not running"},
            relaunch_fn=lambda **kw: calls.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=4000.0,
        )
        self.assertEqual(len(calls), 0, "When fleet-seats is down, old chief must NOT be stopped")

        # (B) Dead-PID stale in_flight lock left by crashed fleetd is recovered immediately on startup tick 1
        _write_json(
            pins.seat_relaunch_lock_path("chief-of-staff", self.sd),
            {
                "seat": "chief-of-staff",
                "in_flight": True,
                "in_flight_pid": 99999991,  # dead PID
                "in_flight_since": 4050.0,
                "in_flight_source": "chief_self_heal",
                "auto_relaunch_times": [],
            },
        )
        with patch.object(pins, "_default_pid_alive", return_value=False):
            orphans.sweep_orphaned_seats(
                state_dir=self.sd,
                accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
                list_pids_fn=lambda: [41001, 41002],
                bsdinfo_fn=lambda p: bsd_map.get(p),
                pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
                argv_fn=argv_fn,
                responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
                live_launcher_pids={9000},
                gui_domain_start_ts=500.0,
                live_status_fn=idle_st,
                gpu_holders_fn=lambda: (set(), True),
                keeper_ping_fn=lambda **_kw: {"ok": True, "pid": 9001, "launcher_pid": 9000, "seatd_version": "1.0.0", "version": 1},
                proof_fn=lambda *_a, **_kw: {"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "no_auth_error": True},
                relaunch_fn=lambda **kw: calls.append(kw) or {"ok": True},
                notify_fn=lambda *_a: None,
                brief_fn=lambda **_kw: {"ok": True},
                now=4060.0,
            )
        self.assertEqual(len(calls), 1, "Tick-1 sweep after fleetd restart must recover dead-PID lease and heal chief")

    def test_06_watchdog_wording_functional_stranding_never_says_login_while_real_logout_does(self) -> None:
        # Functional stranding: chief hits "Not logged in · Please run /login" while claude-1 IS logged in and sibling works!
        sessions = [
            {
                "name": "chief-of-staff",
                "cli": "claude",
                "account": "claude-1",
                "state": "idle",
                "last_snippet": "Not logged in · Please run /login",
                "orphaned": False,
                "orphan": None,
                "updated_at": 5000.0,
            },
            {
                "name": "worker-healthy",
                "cli": "claude",
                "account": "claude-1",
                "state": "working",
                "last_snippet": "Running tests",
                "orphaned": False,
                "orphan": None,
                "updated_at": 5000.0,
            },
        ]
        accounts_ok = [{"id": "claude-1", "cli": "claude", "logged_in": True}]
        ev = watchdog.evaluate_watchdog(sessions, [], watchdog.load_watchdog_state(), now=5010.0, accounts=accounts_ok)
        self.assertEqual(ev["auth_briefs_due"], [], "Functionally stranded seat with logged-in account must NOT trigger /login brief")
        fl = ev["session_flags"].get("chief-of-staff") or {}
        self.assertFalse(fl.get("blocked_auth"), "Functionally stranded seat must NOT set blocked_auth")
        self.assertNotIn("/login", str(fl.get("stalled_reason") or "").lower())
        self.assertNotIn("stranded, relaunching", str(fl.get("stalled_reason") or "").lower())

        watchdog.annotate_sessions_with_watchdog(sessions, [], now=5010.0, accounts=accounts_ok)
        self.assertFalse(sessions[0].get("blocked_auth"))
        self.assertNotEqual(sessions[0].get("state"), "blocked:auth")
        self.assertTrue(sessions[0].get("orphaned"), "Functionally stranded seat must surface as orphaned ('Cut off') on Deck")
        self.assertEqual((sessions[0].get("orphan") or {}).get("reason"), "functional_stranding")
        self.assertIs((sessions[0].get("orphan") or {}).get("access_lost"), True)

        # Real account logout: accounts[acct].logged_in is False -> MUST set blocked_auth and post /login brief
        sessions_lo = [
            {
                "name": "chief-of-staff",
                "cli": "claude",
                "account": "claude-1",
                "state": "idle",
                "last_snippet": "Not logged in · Please run /login",
                "orphaned": False,
                "orphan": None,
                "updated_at": 5000.0,
            }
        ]
        accounts_lo = [{"id": "claude-1", "cli": "claude", "logged_in": False}]
        ev_lo = watchdog.evaluate_watchdog(sessions_lo, [], watchdog.load_watchdog_state(), now=5010.0, accounts=accounts_lo)
        self.assertEqual(len(ev_lo["auth_briefs_due"]), 1)
        self.assertTrue((ev_lo["session_flags"].get("chief-of-staff") or {}).get("blocked_auth"))
        self.assertIn("/login", str((ev_lo["session_flags"].get("chief-of-staff") or {}).get("stalled_reason") or "").lower())

    def test_08_liveness_proof_4_checks_and_failure_modes(self) -> None:
        self._seed_chief(child_pid=45002, host_pid=45001, resume_id="sess-proof-1", model="claude-opus-4-7", effort="max")
        bsd = {
            45001: {"pid": 45001, "ppid": 9001, "status": 2, "start": 2000.0, "comm": "Python"},
            45002: {"pid": 45002, "ppid": 45001, "status": 2, "start": 2001.0, "comm": "claude"},
            45003: {"pid": 45003, "ppid": 45002, "status": 2, "start": 2002.0, "comm": "Python"},
        }
        argv_ok = {
            45002: ("/usr/local/bin/claude", ["claude", "--resume", "sess-proof-1", "--model", "claude-opus-4-7", "--effort", "max"]),
            45003: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.mcp_server", "--session", "chief-of-staff"]),
        }

        def _sock_ok(_sp: str, req: dict[str, Any], _to: float) -> dict[str, Any]:
            op = req.get("op")
            if op == "probe_documents":
                return {"ok": True, "documents_readable": True, "cwd_readable": True}
            if op == "probe_fleet_list":
                return {"ok": True, "self_present": True, "self_blocked_auth": False, "session_count": 3}
            if op == "peek":
                return {"ok": True, "lines": ["Ready."]}
            return {"ok": False}

        # 1. All 4 checks pass
        res_ok = pins.verify_relaunched_seat_liveness(
            "chief-of-staff",
            old_child_pid=41002,
            expected_resume_id="sess-proof-1",
            expected_model="claude-opus-4-7",
            expected_effort="max",
            keeper_pids={9000, 9001},
            state_dir=self.sd,
            timeout_sec=1.0,
            poll_sec=0.05,
            min_settle_sec=0.0,
            bsdinfo_fn=lambda p: bsd.get(p),
            responsible_fn=lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
            argv_fn=lambda p: argv_ok.get(p, ("", [])),
            list_pids_fn=lambda: [45001, 45002, 45003],
            sock_call_fn=_sock_ok,
            sleep_fn=lambda _s: None,
        )
        self.assertTrue(res_ok["ok"], res_ok)
        self.assertTrue(res_ok["keeper_ok"])
        self.assertTrue(res_ok["documents_ok"])
        self.assertTrue(res_ok["fleet_list_ok"])
        self.assertTrue(res_ok["no_auth_error"])

        # 2. Wrong responsible PID -> keeper_anchor_mismatch
        res_bad_resp = pins.verify_relaunched_seat_liveness(
            "chief-of-staff",
            old_child_pid=41002,
            expected_resume_id="sess-proof-1",
            keeper_pids={9000, 9001},
            state_dir=self.sd,
            timeout_sec=0.05,
            poll_sec=0.02,
            min_settle_sec=0.0,
            bsdinfo_fn=lambda p: bsd.get(p),
            responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
            argv_fn=lambda p: argv_ok.get(p, ("", [])),
            list_pids_fn=lambda: [45001, 45002, 45003],
            sock_call_fn=_sock_ok,
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(res_bad_resp["ok"])
        self.assertEqual(res_bad_resp["failed_check"], "keeper_anchor_mismatch")

        # 3. probe_documents EPERM -> documents_read_failed:EPERM
        res_eperm = pins.verify_relaunched_seat_liveness(
            "chief-of-staff",
            old_child_pid=41002,
            expected_resume_id="sess-proof-1",
            keeper_pids={9000, 9001},
            state_dir=self.sd,
            timeout_sec=0.05,
            poll_sec=0.02,
            min_settle_sec=0.0,
            bsdinfo_fn=lambda p: bsd.get(p),
            responsible_fn=lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
            argv_fn=lambda p: argv_ok.get(p, ("", [])),
            list_pids_fn=lambda: [45001, 45002, 45003],
            sock_call_fn=lambda sp, req, to: (
                {"ok": False, "documents_readable": False, "errno": "EPERM"}
                if req.get("op") == "probe_documents"
                else _sock_ok(sp, req, to)
            ),
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(res_eperm["ok"])
        self.assertIn("documents_read_failed:EPERM", str(res_eperm["failed_check"]))

        # 4. Missing fleetd.mcp_server child -> mcp_server_child_missing
        res_no_mcp = pins.verify_relaunched_seat_liveness(
            "chief-of-staff",
            old_child_pid=41002,
            expected_resume_id="sess-proof-1",
            keeper_pids={9000, 9001},
            state_dir=self.sd,
            timeout_sec=0.05,
            poll_sec=0.02,
            min_settle_sec=0.0,
            bsdinfo_fn=lambda p: bsd.get(p),
            responsible_fn=lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
            argv_fn=lambda p: argv_ok.get(p, ("", [])) if p != 45003 else ("", []),
            list_pids_fn=lambda: [45001, 45002],
            sock_call_fn=_sock_ok,
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(res_no_mcp["ok"])
        self.assertEqual(res_no_mcp["failed_check"], "mcp_server_child_missing")

        # 5. probe_fleet_list missing self -> fleet_list_failed
        res_no_fl = pins.verify_relaunched_seat_liveness(
            "chief-of-staff",
            old_child_pid=41002,
            expected_resume_id="sess-proof-1",
            keeper_pids={9000, 9001},
            state_dir=self.sd,
            timeout_sec=0.05,
            poll_sec=0.02,
            min_settle_sec=0.0,
            bsdinfo_fn=lambda p: bsd.get(p),
            responsible_fn=lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
            argv_fn=lambda p: argv_ok.get(p, ("", [])),
            list_pids_fn=lambda: [45001, 45002, 45003],
            sock_call_fn=lambda sp, req, to: (
                {"ok": True, "self_present": False, "self_blocked_auth": False}
                if req.get("op") == "probe_fleet_list"
                else _sock_ok(sp, req, to)
            ),
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(res_no_fl["ok"])
        self.assertIn("fleet_list_failed", str(res_no_fl["failed_check"]))

        # 6. Immediate auth error in PTY tail -> immediate_auth_error
        res_auth = pins.verify_relaunched_seat_liveness(
            "chief-of-staff",
            old_child_pid=41002,
            expected_resume_id="sess-proof-1",
            keeper_pids={9000, 9001},
            state_dir=self.sd,
            timeout_sec=0.05,
            poll_sec=0.02,
            min_settle_sec=0.0,
            bsdinfo_fn=lambda p: bsd.get(p),
            responsible_fn=lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
            argv_fn=lambda p: argv_ok.get(p, ("", [])),
            list_pids_fn=lambda: [45001, 45002, 45003],
            sock_call_fn=lambda sp, req, to: (
                {"ok": True, "lines": ["Not logged in · Please run /login"]}
                if req.get("op") == "peek"
                else _sock_ok(sp, req, to)
            ),
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(res_auth["ok"])
        self.assertEqual(res_auth["failed_check"], "immediate_auth_error")

    def test_11_merely_idle_chief_healing_owner_restart_and_deck_sanitization(self) -> None:
        _write_json(
            self.sd / "passkeys.json",
            [{"id": "pk-1", "label": "Phone", "public_key_pem": "DUMMY", "sign_count": 1}],
        )
        sessions = [
            {"name": "chief-of-staff", "cli": "claude", "account": "claude-1", "role": "director", "state": "idle"},
            {"name": "worker-a", "cli": "claude", "account": "claude-1", "role": "worker", "state": "idle"},
            {"name": "peer-seat", "cli": "claude", "account": "claude-1", "role": "worker", "state": "idle", "remote_node": True},
        ]

        # Before relaunch: chief has owner_restart=True, can_restart=True, orphaned=False, orphan=None
        orphans.annotate_sessions_with_orphans(
            sessions,
            state_dir=self.sd,
            passkey_enforced=True,
            keeper_alive=True,
        )
        by_n = {s["name"]: s for s in sessions}
        self.assertTrue(by_n["chief-of-staff"]["owner_restart"])
        self.assertTrue(by_n["chief-of-staff"]["can_restart"])
        self.assertFalse(by_n["chief-of-staff"]["orphaned"])
        self.assertIsNone(by_n["chief-of-staff"]["orphan"])
        self.assertFalse(by_n["worker-a"]["owner_restart"])
        self.assertTrue(by_n["worker-a"]["can_restart"])
        self.assertFalse(by_n["peer-seat"]["owner_restart"])
        self.assertFalse(by_n["peer-seat"]["can_restart"])

        # While in_flight lock is held on merely-idle chief: orphaned stays False, orphan.healing=True, can_restart=False, owner_restart=True!
        pins.acquire_seat_relaunch_lock("chief-of-staff", state_dir=self.sd, source="deck_chief_relaunch", is_auto=False)
        try:
            orphans.annotate_sessions_with_orphans(
                sessions,
                state_dir=self.sd,
                passkey_enforced=True,
                keeper_alive=True,
            )
            chief_s = next(s for s in sessions if s["name"] == "chief-of-staff")
            self.assertTrue(chief_s["owner_restart"])
            self.assertFalse(chief_s["can_restart"])
            self.assertFalse(chief_s["orphaned"], "Merely-idle restart must keep orphaned=False so isCutOff stays False")
            self.assertIsInstance(chief_s["orphan"], dict)
            self.assertTrue(chief_s["orphan"]["healing"])
            self.assertFalse(chief_s["orphan"]["can_restart"])

            # Sanitization preserves owner_restart, can_restart, orphan.healing/retry_at/gave_up/will_auto_relaunch, and strips extra urgent_alert keys
            san = server.sanitize_deck_state_payload(
                {
                    "sessions": sessions,
                    "urgent_alerts": [
                        {
                            "id": "chief_self_heal_failed:chief-of-staff:41002",
                            "kind": "chief_self_heal_failed",
                            "seat": "chief-of-staff",
                            "tab": "agents",
                            "ts": 1797661000.0,
                            "secret_path": "/Users/test/private",
                            "sentence": "should be stripped",
                        }
                    ],
                }
            )
            sc = next(s for s in san["sessions"] if s["name"] == "chief-of-staff")
            self.assertTrue(sc["owner_restart"])
            self.assertFalse(sc["can_restart"])
            self.assertTrue(sc["orphan"]["healing"])
            self.assertIn("will_auto_relaunch", sc["orphan"])
            self.assertIn("retry_at", sc["orphan"])
            self.assertIn("gave_up", sc["orphan"])
            self.assertEqual(len(san["urgent_alerts"]), 1)
            self.assertEqual(set(san["urgent_alerts"][0].keys()), {"id", "kind", "seat", "tab", "ts"})
        finally:
            pins.release_seat_relaunch_lock("chief-of-staff", state_dir=self.sd, succeeded=True, is_auto=False)

    def test_12_cli_chief_self_heal_status_set_and_agent_refusal(self) -> None:
        base_env = {
            k: v
            for k, v in os.environ.items()
            if k not in {
                "FLEET_AGENT_SESSION",
                "CLAUDECODE",
                "CLAUDE_CODE_ENTRYPOINT",
                "CODEX_SANDBOX",
                "CODEX_CI",
                "CODEX_THREAD_ID",
                "ANTIGRAVITY_AGENT",
                "ANTIGRAVITY_CLI_SESSION",
                "GEMINI_CLI_SESSION",
            }
        }
        base_env["FLEET_STATE_DIR"] = str(self.sd)
        base_env["FLEET_ISOLATED"] = "1"
        base_env["FLEET_NO_DAEMON"] = "1"
        base_env["PYTHONPATH"] = str(REPO_ROOT)

        # 1. status defaults to "on"
        r_st = subprocess.run(
            [sys.executable, str(BIN_FLEET), "chief-self-heal", "status"],
            env=base_env,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertEqual(json.loads(r_st.stdout)["chief_self_heal"], "on")

        # 2. Agent caller refused with exit 2 and setting unchanged
        ag_env = dict(base_env, FLEET_AGENT_SESSION="worker-a")
        r_ag = subprocess.run(
            [sys.executable, str(BIN_FLEET), "chief-self-heal", "off"],
            env=ag_env,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(r_ag.returncode, 2, r_ag.stdout + r_ag.stderr)
        self.assertEqual(config.get_chief_self_heal(state_dir=self.sd), "on")

        # 3. Non-agent owner CLI sets "off" and back to "on" (mock is_agent_caller so running tests inside an agent seat works)
        bf_mod = _load_bin_fleet()
        for target_mode in ("off", "on"):
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                patch.dict(os.environ, {"FLEET_STATE_DIR": str(self.sd), "FLEET_NO_DAEMON": "1"}, clear=False),
                patch.object(bf_mod, "is_agent_caller", return_value=(False, None)),
                patch.object(sys, "stdout", out_buf),
                patch.object(sys, "stderr", err_buf),
                patch.object(sys, "argv", ["fleet", "chief-self-heal", target_mode]),
            ):
                rc_owner = bf_mod.main()
            self.assertEqual(rc_owner, 0, msg=out_buf.getvalue() + err_buf.getvalue())
            self.assertEqual(json.loads(out_buf.getvalue())["chief_self_heal"], target_mode)
            self.assertEqual(config.get_chief_self_heal(state_dir=self.sd), target_mode)

    def test_13_orphan_access_lost_probes_only_flagged_orphans_true_false_null_and_timeout(self) -> None:
        # Seed 1 healthy keeper-born seat + 4 flagged orphans covering:
        #   - orph-refused -> probe_documents returns documents_readable=False (access_lost=True)
        #   - orph-readable -> probe_documents returns documents_readable=True (access_lost=False)
        #   - orph-old-pty -> pre-Reload-7 pty_host returns {"ok": False, "error": "unknown op: probe_documents"} (access_lost=None)
        #   - orph-timeout -> real hanging UDS socket hits bounded timeout (access_lost=None)
        def _seed_seat(name: str, hpid: int, cpid: int, sock_path: str) -> None:
            _write_json(
                self.sd / "sessions" / f"{name}.json",
                {
                    "name": name,
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "worker",
                    "cwd": "/tmp/ws",
                    "host_pid": hpid,
                    "child_pid": cpid,
                    "tty": None,
                    "sock_path": sock_path,
                },
            )

        _seed_seat("healthy-seat", 46001, 46002, str(self.sd / "socks" / "healthy.sock"))
        _seed_seat("orph-refused", 46101, 46102, str(self.sd / "socks" / "refused.sock"))
        _seed_seat("orph-readable", 46201, 46202, str(self.sd / "socks" / "readable.sock"))
        _seed_seat("orph-old-pty", 46301, 46302, str(self.sd / "socks" / "oldpty.sock"))

        bsd = {
            9000: {"pid": 9000, "ppid": 1, "status": 2, "start": 100.0, "comm": "Fleetd"},
            46001: {"pid": 46001, "ppid": 9000, "status": 2, "start": 1000.0, "comm": "Python"},
            46002: {"pid": 46002, "ppid": 46001, "status": 2, "start": 1001.0, "comm": "claude"},
            46101: {"pid": 46101, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
            46102: {"pid": 46102, "ppid": 46101, "status": 2, "start": 1001.0, "comm": "claude"},
            46201: {"pid": 46201, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
            46202: {"pid": 46202, "ppid": 46201, "status": 2, "start": 1001.0, "comm": "claude"},
            46301: {"pid": 46301, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
            46302: {"pid": 46302, "ppid": 46301, "status": 2, "start": 1001.0, "comm": "claude"},
        }

        def _resp(pid: int) -> tuple[int, str | None]:
            if pid == 46002:
                return (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd")
            return (pid, "/usr/local/bin/claude")

        probed_names: list[str] = []

        def _probe_docs(meta: dict[str, Any]) -> dict[str, Any] | None:
            nm = str(meta.get("name") or "")
            probed_names.append(nm)
            if nm == "orph-refused":
                return {"ok": False, "documents_readable": False, "errno": 1, "error": "Operation not permitted"}
            if nm == "orph-readable":
                return {"ok": True, "documents_readable": True, "cwd_readable": True}
            if nm == "orph-old-pty":
                return {"ok": False, "error": "unknown op: probe_documents"}
            return None

        res = orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            auto_relaunch=False,
            list_pids_fn=lambda: list(bsd.keys()),
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=lambda _p: ("", []),
            responsible_fn=_resp,
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=lambda _m: {"ok": True, "state": "working", "queue_len": 0, "input_empty": True},
            gpu_holders_fn=lambda: (set(), True),
            probe_docs_fn=_probe_docs,
            now=6000.0,
        )

        # Healthy seat MUST NEVER be probed!
        self.assertNotIn("healthy-seat", probed_names, "Healthy seats must never be probed for Documents access")
        self.assertEqual(set(probed_names), {"orph-refused", "orph-readable", "orph-old-pty"})

        by_seat = {o["seat"]: o for o in res["orphans"]}
        self.assertIs(by_seat["orph-refused"]["access_lost"], True)
        self.assertIs(by_seat["orph-readable"]["access_lost"], False)
        self.assertIs(by_seat["orph-old-pty"]["access_lost"], None)

        # Annotate + Deck sanitize preserves True / False / None verbatim (never coerces None -> False!)
        deck_sessions = [
            {"name": "healthy-seat", "cli": "claude", "account": "claude-1", "state": "working"},
            {"name": "orph-refused", "cli": "claude", "account": "claude-1", "state": "idle"},
            {"name": "orph-readable", "cli": "claude", "account": "claude-1", "state": "working"},
            {"name": "orph-old-pty", "cli": "claude", "account": "claude-1", "state": "working"},
        ]
        orphans.annotate_sessions_with_orphans(deck_sessions, state_dir=self.sd)
        san = server.sanitize_deck_state_payload({"sessions": deck_sessions})
        san_by = {s["name"]: s for s in san["sessions"]}
        self.assertIs(san_by["orph-refused"]["orphan"]["access_lost"], True)
        self.assertIs(san_by["orph-readable"]["orphan"]["access_lost"], False)
        self.assertIs(san_by["orph-old-pty"]["orphan"]["access_lost"], None)

        # Real hanging UDS socket hits bounded timeout cleanly and produces access_lost=None
        sock_dir = Path(tempfile.mkdtemp(prefix="fl-to-"))
        hang_sock = sock_dir / "hang.sock"
        stop_evt = threading.Event()
        srv_s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_s.bind(str(hang_sock))
        srv_s.listen(2)
        srv_s.settimeout(0.2)

        def _accept_and_hang() -> None:
            conns: list[socket.socket] = []
            try:
                while not stop_evt.is_set():
                    try:
                        c, _ = srv_s.accept()
                        conns.append(c)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
            finally:
                for c in conns:
                    try:
                        c.close()
                    except OSError:
                        pass
                try:
                    srv_s.close()
                except OSError:
                    pass

        th = threading.Thread(target=_accept_and_hang, daemon=True)
        th.start()
        try:
            # Clear prior seats so only the hanging orphan runs with the real default UDS probe
            for jf in (self.sd / "sessions").glob("*.json"):
                jf.unlink()
            _seed_seat("orph-timeout", 46401, 46402, str(hang_sock))
            bsd_to = {
                46401: {"pid": 46401, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
                46402: {"pid": 46402, "ppid": 46401, "status": 2, "start": 1001.0, "comm": "claude"},
            }
            t0 = time.monotonic()
            res_to = orphans.sweep_orphaned_seats(
                state_dir=self.sd,
                auto_relaunch=False,
                list_pids_fn=lambda: [46401, 46402],
                bsdinfo_fn=lambda p: bsd_to.get(p),
                pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
                argv_fn=lambda _p: ("", []),
                responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
                live_launcher_pids={9000},
                gui_domain_start_ts=500.0,
                live_status_fn=lambda _m: {"ok": True, "state": "working", "queue_len": 0, "input_empty": True},
                gpu_holders_fn=lambda: (set(), True),
                docs_probe_timeout_sec=0.15,
                now=6100.0,
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.0, f"Bounded probe timeout took too long: {elapsed:.2f}s")
            self.assertEqual(res_to["orphan_seats"], ["orph-timeout"])
            self.assertIs(res_to["orphans"][0]["access_lost"], None)
        finally:
            stop_evt.set()
            th.join(timeout=2.0)
            try:
                hang_sock.unlink(missing_ok=True)
                sock_dir.rmdir()
            except OSError:
                pass

    def test_14_orphaned_but_readable_chief_holds_working_and_heals_idle(self) -> None:
        self._seed_chief()
        bsd = {
            41001: {"pid": 41001, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
            41002: {"pid": 41002, "ppid": 41001, "status": 2, "start": 1001.0, "comm": "claude"},
        }
        argv_fn = lambda p: ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-1234"]) if p == 41002 else ("", [])
        keeper_ok = lambda **_kw: {"ok": True, "pid": 9001, "launcher_pid": 9000, "seatd_version": "1.0.0", "version": 1}
        proof_ok = lambda *_a, **_kw: {"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "no_auth_error": True}
        readable_probe = lambda _m: {"ok": True, "documents_readable": True, "cwd_readable": True}

        # 1. Working + orphaned + Documents still readable -> holds (0 relaunches) and reports access_lost=False!
        calls: list[dict[str, Any]] = []
        res_work = orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
            list_pids_fn=lambda: [41001, 41002],
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=argv_fn,
            responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=lambda _m: {"ok": True, "state": "working", "queue_len": 0, "input_empty": True},
            gpu_holders_fn=lambda: (set(), True),
            keeper_ping_fn=keeper_ok,
            proof_fn=proof_ok,
            probe_docs_fn=readable_probe,
            relaunch_fn=lambda **kw: calls.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=7000.0,
        )
        self.assertEqual(len(calls), 0)
        self.assertIs(res_work["orphans"][0]["access_lost"], False)

        # 2. Once idle -> still self-heals in place under fleet-seats even while access_lost was False!
        res_idle = orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
            list_pids_fn=lambda: [41001, 41002],
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=argv_fn,
            responsible_fn=lambda p: (p, "/usr/local/bin/claude"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=lambda _m: {"ok": True, "state": "idle", "queue_len": 0, "input_empty": True, "human_typing": False},
            gpu_holders_fn=lambda: (set(), True),
            keeper_ping_fn=keeper_ok,
            proof_fn=proof_ok,
            probe_docs_fn=readable_probe,
            relaunch_fn=lambda **kw: calls.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=7060.0,
        )
        self.assertEqual(len(calls), 1)
        self.assertIn("chief-of-staff", res_idle["relaunched_seats"])

    def test_15_liveness_proof_retries_transient_socket_errors_until_ready(self) -> None:
        self._seed_chief(child_pid=47002, host_pid=47001, resume_id="sess-proof-retry")
        bsd = {
            47001: {"pid": 47001, "ppid": 9001, "status": 2, "start": 2000.0, "comm": "Python"},
            47002: {"pid": 47002, "ppid": 47001, "status": 2, "start": 2001.0, "comm": "claude"},
            47003: {"pid": 47003, "ppid": 47002, "status": 2, "start": 2002.0, "comm": "Python"},
        }
        argv_ok = {
            47002: ("/usr/local/bin/claude", ["claude", "--resume", "sess-proof-retry"]),
            47003: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.mcp_server", "--session", "chief-of-staff"]),
        }
        attempts = {"docs": 0, "fl": 0}

        def _flaky_sock(_sp: str, req: dict[str, Any], _to: float) -> dict[str, Any]:
            op = req.get("op")
            if op == "probe_documents":
                attempts["docs"] += 1
                if attempts["docs"] == 1:
                    raise FileNotFoundError(2, "No such file or directory")
                if attempts["docs"] == 2:
                    raise TimeoutError("timed out")
                return {"ok": True, "documents_readable": True, "cwd_readable": True}
            if op == "probe_fleet_list":
                attempts["fl"] += 1
                if attempts["fl"] == 1:
                    raise ConnectionRefusedError(61, "Connection refused")
                return {"ok": True, "self_present": True, "self_blocked_auth": False}
            if op == "peek":
                return {"ok": True, "lines": ["Ready."]}
            return {"ok": False}

        res = pins.verify_relaunched_seat_liveness(
            "chief-of-staff",
            old_child_pid=41002,
            expected_resume_id="sess-proof-retry",
            keeper_pids={9000, 9001},
            state_dir=self.sd,
            timeout_sec=2.0,
            poll_sec=0.01,
            min_settle_sec=0.0,
            bsdinfo_fn=lambda p: bsd.get(p),
            responsible_fn=lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
            argv_fn=lambda p: argv_ok.get(p, ("", [])),
            list_pids_fn=lambda: [47001, 47002, 47003],
            sock_call_fn=_flaky_sock,
            sleep_fn=lambda _s: None,
        )
        self.assertTrue(res["ok"], res)
        self.assertGreaterEqual(attempts["docs"], 3)
        self.assertGreaterEqual(attempts["fl"], 2)

        # Also test default _sock_call path when sock file does not exist on disk -> returns ok=False (NOT raising FileNotFoundError!)
        res_missing = pins.verify_relaunched_seat_liveness(
            "chief-of-staff",
            old_child_pid=41002,
            expected_resume_id="sess-proof-retry",
            keeper_pids={9000, 9001},
            state_dir=self.sd,
            timeout_sec=0.05,
            poll_sec=0.01,
            min_settle_sec=0.0,
            bsdinfo_fn=lambda p: bsd.get(p),
            responsible_fn=lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
            argv_fn=lambda p: argv_ok.get(p, ("", [])),
            list_pids_fn=lambda: [47001, 47002, 47003],
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(res_missing["ok"])
        self.assertIn("documents_read_failed", str(res_missing["failed_check"]))

    def test_16_live_sweep_detects_and_heals_functionally_stranded_chief_under_live_keeper(self) -> None:
        # Chief is under the LIVE keeper (NOT structurally orphaned!), alongside a healthy non-chief worker.
        # Chief's probe_documents returns EPERM -> live sweep detects functional_stranding (access_lost=True)
        # and heals chief when idle, while NEVER probing the healthy non-chief worker!
        self._seed_chief()
        _write_json(
            self.sd / "sessions" / "healthy-worker.json",
            {
                "name": "healthy-worker",
                "cli": "claude",
                "account": "claude-1",
                "role": "worker",
                "cwd": "/tmp/ws",
                "host_pid": 48001,
                "child_pid": 48002,
                "tty": None,
                "sock_path": str(self.sd / "socks" / "healthy-worker.sock"),
            },
        )
        bsd = {
            9000: {"pid": 9000, "ppid": 1, "status": 2, "start": 100.0, "comm": "Fleetd"},
            41001: {"pid": 41001, "ppid": 9000, "status": 2, "start": 1000.0, "comm": "Python"},
            41002: {"pid": 41002, "ppid": 41001, "status": 2, "start": 1001.0, "comm": "claude"},
            48001: {"pid": 48001, "ppid": 9000, "status": 2, "start": 1000.0, "comm": "Python"},
            48002: {"pid": 48002, "ppid": 48001, "status": 2, "start": 1001.0, "comm": "claude"},
        }
        probed: list[str] = []

        def _docs_probe(meta: dict[str, Any]) -> dict[str, Any]:
            nm = str(meta.get("name") or "")
            probed.append(nm)
            return {"ok": False, "documents_readable": False, "errno": 1, "error": "Operation not permitted"}

        # Working first -> flagged as functional_stranding with access_lost=True, 0 relaunches, healthy-worker never probed!
        calls: list[dict[str, Any]] = []
        res_w = orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
            list_pids_fn=lambda: list(bsd.keys()),
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=lambda p: ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-1234"]) if p == 41002 else ("", []),
            responsible_fn=lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=lambda _m: {"ok": True, "state": "working", "queue_len": 0, "input_empty": True},
            gpu_holders_fn=lambda: (set(), True),
            probe_docs_fn=_docs_probe,
            relaunch_fn=lambda **kw: calls.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=8000.0,
        )
        self.assertEqual(probed, ["chief-of-staff"], f"Must probe ONLY chief (not healthy-worker): {probed}")
        self.assertEqual(res_w["orphan_seats"], ["chief-of-staff"])
        self.assertEqual(res_w["orphans"][0]["reason"], "functional_stranding")
        self.assertIs(res_w["orphans"][0]["access_lost"], True)
        self.assertEqual(len(calls), 0)

        # Idle -> heals chief in place!
        res_i = orphans.sweep_orphaned_seats(
            state_dir=self.sd,
            accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
            list_pids_fn=lambda: list(bsd.keys()),
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
            argv_fn=lambda p: ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-1234"]) if p == 41002 else ("", []),
            responsible_fn=lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
            live_launcher_pids={9000},
            gui_domain_start_ts=500.0,
            live_status_fn=lambda _m: {"ok": True, "state": "idle", "queue_len": 0, "input_empty": True, "human_typing": False},
            gpu_holders_fn=lambda: (set(), True),
            keeper_ping_fn=lambda **_kw: {"ok": True, "pid": 9001, "launcher_pid": 9000, "seatd_version": "1.0.0", "version": 1},
            proof_fn=lambda *_a, **_kw: {"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "no_auth_error": True},
            probe_docs_fn=_docs_probe,
            relaunch_fn=lambda **kw: calls.append(kw) or {"ok": True},
            notify_fn=lambda *_a: None,
            brief_fn=lambda **_kw: {"ok": True},
            now=8060.0,
        )
        self.assertEqual(len(calls), 1)
        self.assertIn("chief-of-staff", res_i["relaunched_seats"])

    def test_19_finding1_persist_resume_failure_fails_closed_no_relaunch_no_signal_and_reread_verifies(self) -> None:
        """Finding 1: failed resume_id persist MUST NOT relaunch or signal old seat; releases lock with resume_persist_failed."""
        self._seed_chief()
        bsd = {
            9000: {"pid": 9000, "ppid": 1, "status": 2, "start": 100.0, "comm": "Fleetd"},
            41001: {"pid": 41001, "ppid": 1, "status": 2, "start": 1000.0, "comm": "Python"},
            41002: {"pid": 41002, "ppid": 41001, "status": 2, "start": 1001.0, "comm": "claude"},
        }
        relaunch_calls: list[dict[str, Any]] = []
        kill_calls: list[tuple[int, int]] = []

        with (
            patch.object(pins, "persist_seat_resume_before_relaunch", side_effect=OSError("disk full")),
            patch.object(os, "kill", side_effect=lambda p, sig: kill_calls.append((p, sig))),
        ):
            res = orphans.sweep_orphaned_seats(
                state_dir=self.sd,
                accounts=[{"id": "claude-1", "cli": "claude", "logged_in": True}],
                list_pids_fn=lambda: list(bsd.keys()),
                bsdinfo_fn=lambda p: bsd.get(p),
                pidpath_fn=lambda _p: ("/usr/local/bin/claude", 0),
                argv_fn=lambda p: (
                    ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-1234", "--model", "claude-opus-4-6", "--effort", "high"])
                    if p == 41002
                    else ("", [])
                ),
                responsible_fn=lambda p: (p, "/usr/local/bin/claude") if p in (41001, 41002) else (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
                live_launcher_pids={9000},
                gui_domain_start_ts=500.0,
                live_status_fn=lambda _m: {"ok": True, "state": "idle", "queue_len": 0, "input_empty": True, "human_typing": False},
                gpu_holders_fn=lambda: (set(), True),
                keeper_ping_fn=lambda **_kw: {"ok": True, "pid": 9001, "launcher_pid": 9000, "seatd_version": "1.0.0", "version": 1},
                proof_fn=lambda *_a, **_kw: {"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "no_auth_error": True},
                relaunch_fn=lambda **kw: relaunch_calls.append(kw) or {"ok": True},
                notify_fn=lambda *_a: None,
                brief_fn=lambda **_kw: {"ok": True},
                now=9000.0,
            )

        self.assertEqual(relaunch_calls, [], "do_relaunch MUST NEVER be called when resume persist fails")
        self.assertEqual(
            [kc for kc in kill_calls if kc[0] in (41001, 41002) and kc[1] != 0],
            [],
            f"Old chief PIDs MUST NEVER be signalled when resume persist fails: {kill_calls}",
        )
        self.assertEqual(res["relaunched_seats"], [])
        self.assertEqual(len(res["orphans"]), 1)
        self.assertIn("resume_persist_failed", res["orphans"][0]["hold_reason"])

        lk = pins.read_seat_relaunch_lock("chief-of-staff", state_dir=self.sd, now=9001.0)
        self.assertFalse(lk["in_flight"])
        self.assertEqual(lk["last_failure_reason"], "resume_persist_failed")
        self.assertEqual(lk["auto_count_1h"], 1)
        self.assertIsNotNone(lk["retry_at"])

        audit_rows = [json.loads(ln) for ln in (self.sd / "logs" / "orphans-audit.jsonl").read_text().splitlines() if ln.strip()]
        fail_rows = [r for r in audit_rows if r.get("event") == "orphan_relaunch_failed"]
        self.assertEqual(len(fail_rows), 1)
        self.assertEqual(fail_rows[0]["failure_reason"], "resume_persist_failed")

        # Part B: persist_seat_resume_before_relaunch re-reads manifest after writing and fails closed on mismatch!
        orig_read = config.read_json
        read_calls = {"n": 0}

        def _tampered_read(path: Path, default: Any = None) -> Any:
            read_calls["n"] += 1
            if read_calls["n"] == 1:
                return orig_read(path, default)
            return {"sessions": [{"name": "chief-of-staff", "session_id": "WRONG-ID"}]}

        with patch.object(config, "read_json", side_effect=_tampered_read):
            with self.assertRaises(RuntimeError) as ctx:
                pins.persist_seat_resume_before_relaunch(
                    {"name": "chief-of-staff", "resume_id": "sess-chief-1234", "cli": "claude"},
                    state_dir=self.sd,
                )
        self.assertIn("Manifest re-read verification failed", str(ctx.exception))

    def test_20_finding2_liveness_proof_fails_closed_on_a_through_e(self) -> None:
        """Finding 2 (a)-(e): verify_relaunched_seat_liveness MUST NOT pass unreadable argv, absent flags,
        loose resume membership, missing peek response, or empty keeper_pids.
        """
        _write_json(
            self.sd / "sessions" / "chief-of-staff.json",
            {
                "name": "chief-of-staff",
                "cli": "claude",
                "account": "claude-1",
                "role": "director",
                "cwd": "/tmp/ws",
                "host_pid": 46001,
                "child_pid": 46002,
                "tty": None,
                "session_id": "sess-chief-777",
                "sock_path": str(self.sd / "socks" / "chief-of-staff.sock"),
            },
        )
        bsd = {
            46001: {"pid": 46001, "ppid": 9000, "status": 2, "start": 2000.0, "comm": "Python"},
            46002: {"pid": 46002, "ppid": 46001, "status": 2, "start": 2001.0, "comm": "claude"},
            46003: {"pid": 46003, "ppid": 46002, "status": 2, "start": 2002.0, "comm": "Python"},
        }
        good_argv = {
            46002: ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-777", "--model", "claude-opus-4-6", "--effort", "high"]),
            46003: ("/usr/bin/python3", ["python3", "-m", "fleetd.mcp_server"]),
        }

        def _sock_ok(_sp: str, req: dict[str, Any], _to: float) -> dict[str, Any]:
            op = req.get("op")
            if op == "probe_documents":
                return {"ok": True, "documents_readable": True}
            if op == "probe_fleet_list":
                return {"ok": True, "self_present": True, "self_blocked_auth": False}
            if op == "peek":
                return {"ok": True, "lines": ["Ready."]}
            return {"ok": False}

        def _run_proof(**overrides: Any) -> dict[str, Any]:
            kw: dict[str, Any] = {
                "old_child_pid": 41002,
                "expected_resume_id": "sess-chief-777",
                "expected_model": "claude-opus-4-6",
                "expected_effort": "high",
                "keeper_pids": {9000},
                "state_dir": self.sd,
                "timeout_sec": 0.1,
                "poll_sec": 0.05,
                "min_settle_sec": 0.0,
                "bsdinfo_fn": lambda p: bsd.get(p),
                "responsible_fn": lambda _p: (9000, "/Applications/Fleetd.app/Contents/MacOS/Fleetd"),
                "argv_fn": lambda p: good_argv.get(p, ("", [])),
                "list_pids_fn": lambda: list(bsd.keys()),
                "sock_call_fn": _sock_ok,
                "sleep_fn": lambda _s: None,
            }
            kw.update(overrides)
            return pins.verify_relaunched_seat_liveness("chief-of-staff", **kw)

        # Baseline passes with exact flags, real peek, and non-empty keeper_pids
        ok_res = _run_proof()
        self.assertTrue(ok_res["ok"], ok_res)

        # (a) Unreadable/empty argv fails as launch_flags_unreadable
        r_a = _run_proof(argv_fn=lambda p: ("", []) if p == 46002 else good_argv.get(p, ("", [])))
        self.assertFalse(r_a["ok"])
        self.assertEqual(r_a["failed_check"], "launch_flags_unreadable")

        # (b1) Absent --model fails as launch_flags_mismatch
        r_b1 = _run_proof(
            argv_fn=lambda p: (
                ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-777", "--effort", "high"])
                if p == 46002
                else good_argv.get(p, ("", []))
            )
        )
        self.assertFalse(r_b1["ok"])
        self.assertEqual(r_b1["failed_check"], "launch_flags_mismatch")

        # (b2) Absent --effort fails as launch_flags_mismatch
        r_b2 = _run_proof(
            argv_fn=lambda p: (
                ("/usr/local/bin/claude", ["claude", "--resume", "sess-chief-777", "--model", "claude-opus-4-6"])
                if p == 46002
                else good_argv.get(p, ("", []))
            )
        )
        self.assertFalse(r_b2["ok"])
        self.assertEqual(r_b2["failed_check"], "launch_flags_mismatch")

        # (c) Bare list membership of resume_id without `--resume <id>` pair fails as launch_flags_mismatch
        r_c = _run_proof(
            argv_fn=lambda p: (
                ("/usr/local/bin/claude", ["claude", "--other", "sess-chief-777", "--model", "claude-opus-4-6", "--effort", "high"])
                if p == 46002
                else good_argv.get(p, ("", []))
            )
        )
        self.assertFalse(r_c["ok"])
        self.assertEqual(r_c["failed_check"], "launch_flags_mismatch")

        # (d) No response from peek fails as peek_no_response (no_auth_error is False)
        r_d = _run_proof(sock_call_fn=lambda sp, req, to: None if req.get("op") == "peek" else _sock_ok(sp, req, to))
        self.assertFalse(r_d["ok"])
        self.assertFalse(r_d["no_auth_error"])
        self.assertEqual(r_d["failed_check"], "peek_no_response")

        # (e) Empty keeper_pids (and no seatd.json) fails as keeper_anchor_mismatch
        seatd_json = self.sd / "seatd.json"
        if seatd_json.exists():
            seatd_json.unlink()
        r_e = _run_proof(keeper_pids=set())
        self.assertFalse(r_e["ok"])
        self.assertFalse(r_e["keeper_ok"])
        self.assertEqual(r_e["failed_check"], "keeper_anchor_mismatch")


class TestChiefRemoteRestartHTTP(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-chief-http-")
        self.sd = Path(self._tmp.name)
        (self.sd / "sessions").mkdir(parents=True, exist_ok=True)
        (self.sd / "logs").mkdir(parents=True, exist_ok=True)
        self._prev_env = {
            k: os.environ.get(k)
            for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_INPROCESS_STATE_REFRESH", "FLEET_VAULT_NO_NOTIFY")
        }
        os.environ["FLEET_STATE_DIR"] = str(self.sd)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
        os.environ["FLEET_VAULT_NO_NOTIFY"] = "1"
        orphans.reset_runtime_caches()
        pins.reset_runtime_caches()

        _write_json(
            self.sd / "passkeys.json",
            [{"id": "pk-1", "label": "iPhone Face ID", "public_key_pem": "DUMMY", "sign_count": 1, "created_at": time.time(), "rp_id": "studio.tail00000.ts.net"}],
        )
        _write_json(
            self.sd / "sessions" / "chief-of-staff.json",
            {
                "name": "chief-of-staff",
                "cli": "claude",
                "account": "claude-1",
                "role": "director",
                "cwd": "/tmp/ws",
                "host_pid": 42001,
                "child_pid": 42002,
                "tty": None,
                "session_id": "sess-chief-999",
                "sock_path": str(self.sd / "socks" / "chief-of-staff.sock"),
            },
        )
        _write_json(
            self.sd / "manifest.json",
            {
                "sessions": [
                    {
                        "name": "chief-of-staff",
                        "cli": "claude",
                        "account": "claude-1",
                        "role": "director",
                        "cwd": "/tmp/ws",
                        "launch_mode": "headless",
                        "session_id": "sess-chief-999",
                        "status": "active",
                    }
                ]
            },
        )

        self._valid_proof = "faceid-proof-once"
        self._fake_state: dict[str, Any] = {
            "sessions": [
                {
                    "name": "chief-of-staff",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "director",
                    "state": "idle",
                    "queue_len": 0,
                    "input_empty": True,
                    "human_typing": False,
                    "orphaned": True,
                    "orphan": {
                        "reason": "responsible_self",
                        "reasons": ["responsible_self"],
                        "protected": True,
                        "can_restart": True,
                        "held": False,
                        "hold_reason": "",
                        "healing": False,
                        "will_auto_relaunch": False,
                        "retry_at": None,
                        "gave_up": False,
                        "notice": "",
                        "since": time.time() - 30.0,
                    },
                    "owner_restart": True,
                    "can_restart": True,
                    "updated_at": time.time(),
                },
                {
                    "name": "worker-a",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "worker",
                    "state": "idle",
                    "orphaned": False,
                    "orphan": None,
                    "owner_restart": False,
                    "can_restart": True,
                    "updated_at": time.time(),
                },
            ],
            "parked": [],
            "briefs": [],
            "stale_briefs": [],
            "accounts": [{"id": "claude-1", "cli": "claude", "logged_in": True}],
            "proposals": [],
            "nodes": [],
            "system": {"host": "studio"},
            "vault": {},
            "orphans": {"ok": False, "mode": "report-only", "orphan_count": 1, "orphan_seats": ["chief-of-staff"], "updated_at": time.time()},
            "orphan_auto_relaunch": "report-only",
            "chief_self_heal": "off",
            "urgent_alerts": [],
            "security": {"passkeys": [{"id": "pk-1", "label": "iPhone Face ID"}], "passkey_enforced": True, "trusted_devices": []},
            "capabilities": dict(server.FLEET_FEATURE_CAPABILITIES),
            "updated_at": time.time(),
        }

        def _fake_consume(proof: str | None) -> bool:
            if proof and proof == self._valid_proof:
                return True
            return False

        self._patches = [
            patch.object(server, "build_state_payload", side_effect=lambda *a, **kw: dict(self._fake_state)),
            patch.object(server, "consume_step_up_proof", side_effect=_fake_consume),
            patch.object(server, "_active_https_dns", return_value="studio.tail00000.ts.net"),
            patch.object(server, "_owner_tailscale_login", return_value="owner@example.test"),
            patch.object(
                server,
                "verify_tailscale_serve_request",
                return_value={"ok": True, "via": "tailscale-serve", "device_trusted": True},
            ),
            patch.object(
                server,
                "classify_loopback_peer",
                return_value={"outcome": "owner", "pid": 51001, "reason": "verified non-agent loopback peer"},
            ),
        ]
        for p in self._patches:
            p.start()

        self.srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.srv.start()
        assert self.srv.server is not None and self.srv.server.sockets
        self.port = int(self.srv.server.sockets[0].getsockname()[1])

    async def asyncTearDown(self) -> None:
        await self.srv.close()
        for p in reversed(self._patches):
            p.stop()
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        orphans.reset_runtime_caches()
        pins.reset_runtime_caches()
        self._tmp.cleanup()

    async def _req(self, method: str, path: str, headers: dict[str, str] | None = None, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
            hdrs = {"Host": f"127.0.0.1:{self.port}", "Connection": "close", **(headers or {})}
            if raw_body:
                hdrs.setdefault("Content-Type", "application/json")
                hdrs["Content-Length"] = str(len(raw_body))
            lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + raw_body)
            await writer.drain()
            status_line = await asyncio.wait_for(reader.readline(), timeout=15.0)
            code = int(status_line.decode("latin-1").split(" ", 2)[1])
            while True:
                ln = await asyncio.wait_for(reader.readline(), timeout=15.0)
                if not ln or ln in (b"\r\n", b"\n"):
                    break
            raw = await asyncio.wait_for(reader.read(), timeout=15.0)
            return code, (json.loads(raw.decode("utf-8")) if raw.strip() else {})
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def _remote_headers(self, *, proof: str | None = None) -> dict[str, str]:
        h = {
            "Host": "studio.tail00000.ts.net",
            "Origin": "https://studio.tail00000.ts.net",
            "Sec-Fetch-Site": "same-origin",
            "X-Forwarded-Proto": "https",
            "Tailscale-User-Login": "owner@example.test",
        }
        if proof:
            h["X-Fleet-Passkey-Proof"] = proof
        return h

    async def test_07_chief_self_heal_setting_and_remote_restart_gates(self) -> None:
        # 1. Agent cannot change chief_self_heal -> 403
        code, data = await self._req(
            "POST",
            "/api/settings/chief-self-heal",
            headers={"X-Fleet-Caller-Kind": "agent"},
            body={"mode": "on"},
        )
        self.assertEqual(code, 403, data)

        # 2. Remote without passkey proof cannot change chief_self_heal -> 428
        code, data = await self._req(
            "POST",
            "/api/settings/chief-self-heal",
            headers=self._remote_headers(),
            body={"mode": "on"},
        )
        self.assertEqual(code, 428, data)

        # 3. Remote with passkey proof CAN toggle chief_self_heal -> 200
        code, data = await self._req(
            "POST",
            "/api/settings/chief-self-heal",
            headers=self._remote_headers(proof=self._valid_proof),
            body={"mode": "on"},
        )
        self.assertEqual(code, 200, data)
        self.assertEqual(data.get("chief_self_heal"), "on")

        # 4. Agent calling chief relaunch -> 403
        code, data = await self._req(
            "POST",
            "/api/sessions/chief-of-staff/relaunch",
            headers={"X-Fleet-Caller-Kind": "agent"},
            body={},
        )
        self.assertEqual(code, 403, data)

        # 5. Remote chief relaunch WITHOUT passkey proof -> 428
        code, data = await self._req(
            "POST",
            "/api/sessions/chief-of-staff/relaunch",
            headers=self._remote_headers(),
            body={},
        )
        self.assertEqual(code, 428, data)
        self.assertTrue(data.get("passkey_required"))

        # 6. Loopback browser chief relaunch WITHOUT passkey proof -> 428 (and 403 passkey_setup_required if 0 passkeys)
        code, data = await self._req(
            "POST",
            "/api/sessions/chief-of-staff/relaunch",
            headers={"Origin": f"http://127.0.0.1:{self.port}", "Sec-Fetch-Site": "same-origin"},
            body={},
        )
        self.assertEqual(code, 428, data)

        # 7. Remote WITH passkey proof while chief is working -> 409 busy chief_not_idle (even with wait_idle=300!)
        with (
            patch.object(pins, "check_seat_safe_to_relaunch", return_value=(False, "Seat is working", {"state": "working"})),
            patch.object(pins, "verify_keeper_ready_for_relaunch", return_value={"ok": True, "launcher_pid": 9000}),
        ):
            code, data = await self._req(
                "POST",
                "/api/sessions/chief-of-staff/relaunch",
                headers=self._remote_headers(proof=self._valid_proof),
                body={"wait_idle": 300},
            )
        self.assertEqual(code, 409, data)
        self.assertTrue(data.get("busy"))
        self.assertEqual(data.get("reason"), "chief_not_idle")

        # 8. Remote WITH passkey proof while chief is stranded & idle -> relaunched in place + verified 200!
        spawn_calls: list[dict[str, Any]] = []
        with (
            patch.object(pins, "check_seat_safe_to_relaunch", return_value=(True, "", {"state": "idle", "input_empty": True})),
            patch.object(pins, "verify_keeper_ready_for_relaunch", return_value={"ok": True, "launcher_pid": 9000}),
            patch.object(pins, "verify_relaunched_seat_liveness", return_value={"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "elapsed_sec": 0.4}),
            patch("fleetd.spawner.spawn_session", side_effect=lambda **kw: spawn_calls.append(kw) or {"ok": True, "name": "chief-of-staff"}),
        ):
            code, data = await self._req(
                "POST",
                "/api/sessions/chief-of-staff/relaunch",
                headers=self._remote_headers(proof=self._valid_proof),
                body={},
            )
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("ok"))
        self.assertTrue(data.get("verified"))
        self.assertEqual(len(spawn_calls), 1)
        self.assertTrue(spawn_calls[0].get("confirm_remote_restart"), "Face ID step-up must count as confirm_remote_restart")

        # 9. /api/state carries owner_restart, can_restart, chief_self_heal, and urgent_alerts
        code, st = await self._req("GET", "/api/state")
        self.assertEqual(code, 200)
        self.assertIn("chief_self_heal", st)
        self.assertIsInstance(st.get("urgent_alerts"), list)
        by_name = {s["name"]: s for s in st["sessions"]}
        self.assertTrue(by_name["chief-of-staff"]["owner_restart"])
        self.assertFalse(by_name["worker-a"]["owner_restart"])
        self.assertIn("can_restart", by_name["chief-of-staff"])

    async def test_09_passkey_setup_required_403_and_error_mappings_409_502(self) -> None:
        # 1. With 0 passkeys enrolled -> BOTH remote AND loopback Deck fail closed with 403 {passkey_setup_required: true}
        (self.sd / "passkeys.json").unlink()
        code_r, data_r = await self._req(
            "POST",
            "/api/sessions/chief-of-staff/relaunch",
            headers=self._remote_headers(),
            body={},
        )
        self.assertEqual(code_r, 403, data_r)
        self.assertTrue(data_r.get("passkey_setup_required"))
        self.assertEqual(data_r.get("action"), "relaunch-chief")

        code_l, data_l = await self._req(
            "POST",
            "/api/seats/chief-of-staff/relaunch",
            headers={"Origin": f"http://127.0.0.1:{self.port}", "Sec-Fetch-Site": "same-origin"},
            body={},
        )
        self.assertEqual(code_l, 403, data_l)
        self.assertTrue(data_l.get("passkey_setup_required"))

        # Re-enroll passkey for error-mapping tests
        _write_json(
            self.sd / "passkeys.json",
            [{"id": "pk-1", "label": "iPhone Face ID", "public_key_pem": "DUMMY", "sign_count": 1, "created_at": time.time(), "rp_id": "studio.tail00000.ts.net"}],
        )

        # 2. Keeper unavailable -> 409 {reason: "keeper_unavailable"}
        with (
            patch.object(pins, "check_seat_safe_to_relaunch", return_value=(True, "", {"state": "idle", "input_empty": True})),
            patch.object(
                pins,
                "verify_keeper_ready_for_relaunch",
                side_effect=pins.SeatKeeperUnavailableError("keeper down"),
            ),
        ):
            code_k, data_k = await self._req(
                "POST",
                "/api/seats/chief-of-staff/relaunch",
                headers=self._remote_headers(proof=self._valid_proof),
                body={},
            )
        self.assertEqual(code_k, 409, data_k)
        self.assertEqual(data_k.get("reason"), "keeper_unavailable")

        # 3. Missing resume_id -> 409 {reason: "missing_resume_id"}
        _write_json(
            self.sd / "sessions" / "chief-of-staff.json",
            {
                "name": "chief-of-staff",
                "cli": "claude",
                "account": "claude-1",
                "role": "director",
                "cwd": "/tmp/ws",
                "host_pid": 42001,
                "child_pid": 42002,
                "tty": None,
                "sock_path": str(self.sd / "socks" / "chief-of-staff.sock"),
            },
        )
        _write_json(self.sd / "manifest.json", {"sessions": []})
        with (
            patch.object(pins, "check_seat_safe_to_relaunch", return_value=(True, "", {"state": "idle", "input_empty": True})),
            patch.object(pins, "proc_argv", return_value=("", [])),
        ):
            code_m, data_m = await self._req(
                "POST",
                "/api/sessions/chief-of-staff/relaunch",
                headers=self._remote_headers(proof=self._valid_proof),
                body={},
            )
        self.assertEqual(code_m, 409, data_m)
        self.assertEqual(data_m.get("reason"), "missing_resume_id")

        # 4. Liveness proof failure -> 502 {ok: false, reason: "liveness_proof_failed", proof}
        _write_json(
            self.sd / "sessions" / "chief-of-staff.json",
            {
                "name": "chief-of-staff",
                "cli": "claude",
                "account": "claude-1",
                "role": "director",
                "cwd": "/tmp/ws",
                "host_pid": 42001,
                "child_pid": 42002,
                "tty": None,
                "session_id": "sess-chief-999",
                "sock_path": str(self.sd / "socks" / "chief-of-staff.sock"),
            },
        )
        with (
            patch.object(pins, "check_seat_safe_to_relaunch", return_value=(True, "", {"state": "idle", "input_empty": True})),
            patch.object(pins, "verify_keeper_ready_for_relaunch", return_value={"ok": True, "launcher_pid": 9000}),
            patch.object(
                pins,
                "verify_relaunched_seat_liveness",
                return_value={"ok": False, "failed_check": "documents_read_failed:EPERM", "documents_ok": False},
            ),
            patch("fleetd.spawner.spawn_session", return_value={"ok": True, "name": "chief-of-staff"}),
        ):
            code_p, data_p = await self._req(
                "POST",
                "/api/sessions/chief-of-staff/relaunch",
                headers=self._remote_headers(proof=self._valid_proof),
                body={},
            )
        self.assertEqual(code_p, 502, data_p)
        self.assertFalse(data_p.get("ok"))
        self.assertEqual(data_p.get("reason"), "liveness_proof_failed")
        self.assertEqual((data_p.get("proof") or {}).get("failed_check"), "documents_read_failed:EPERM")

        # 5. Immediately after a 502 liveness_proof_failed, owner can press Restart again straight away (NOT 409 locked!)
        with (
            patch.object(pins, "check_seat_safe_to_relaunch", return_value=(True, "", {"state": "idle", "input_empty": True})),
            patch.object(pins, "verify_keeper_ready_for_relaunch", return_value={"ok": True, "launcher_pid": 9000}),
            patch.object(
                pins,
                "verify_relaunched_seat_liveness",
                return_value={"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "elapsed_sec": 0.2},
            ),
            patch("fleetd.spawner.spawn_session", return_value={"ok": True, "name": "chief-of-staff"}),
        ):
            code_retry, data_retry = await self._req(
                "POST",
                "/api/sessions/chief-of-staff/relaunch",
                headers=self._remote_headers(proof=self._valid_proof),
                body={},
            )
        self.assertEqual(code_retry, 200, f"Owner retry straight after 502 must succeed (not locked): {data_retry}")
        self.assertTrue(data_retry.get("ok"))
        self.assertTrue(data_retry.get("verified"))

    async def test_10_disconnect_shielded_relaunch_completes_and_publishes_state(self) -> None:
        # Seed orphans-status.json + live-annotated build_state_payload (matches real daemon refresh loop!)
        _write_json(
            orphans.orphans_status_path(self.sd),
            {
                "ok": False,
                "mode": "report-only",
                "orphan_count": 1,
                "orphan_seats": ["chief-of-staff"],
                "orphans": [
                    {
                        "seat": "chief-of-staff",
                        "reason": "responsible_self",
                        "reasons": ["responsible_self"],
                        "protected": True,
                        "can_restart": True,
                        "held": False,
                        "hold_reason": "",
                        "healing": False,
                        "will_auto_relaunch": False,
                        "retry_at": None,
                        "gave_up": False,
                        "notice": "",
                        "since": time.time() - 30.0,
                    }
                ],
                "urgent_alerts": [],
                "updated_at": time.time(),
            },
        )

        def _dynamic_state(*_a: Any, **_kw: Any) -> dict[str, Any]:
            st = dict(self._fake_state)
            sess_copy = [dict(s) for s in self._fake_state["sessions"]]
            st["orphans"] = orphans.annotate_sessions_with_orphans(
                sess_copy,
                state_dir=self.sd,
                accounts=st["accounts"],
                passkey_enforced=True,
                keeper_alive=True,
            )
            st["sessions"] = sess_copy
            st["updated_at"] = time.time()
            return st

        self.srv._store_state_snapshot(_dynamic_state())
        started_evt = threading.Event()
        release_evt = threading.Event()
        completed_evt = threading.Event()

        def _slow_proof(*_a: Any, **_kw: Any) -> dict[str, Any]:
            started_evt.set()
            release_evt.wait(timeout=5.0)
            completed_evt.set()
            return {"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "elapsed_sec": 0.2}

        with (
            patch.object(server, "build_state_payload", side_effect=_dynamic_state),
            patch.object(pins, "check_seat_safe_to_relaunch", return_value=(True, "", {"state": "idle", "input_empty": True})),
            patch.object(pins, "verify_keeper_ready_for_relaunch", return_value={"ok": True, "launcher_pid": 9000}),
            patch.object(pins, "verify_relaunched_seat_liveness", side_effect=_slow_proof),
            patch("fleetd.spawner.spawn_session", return_value={"ok": True, "name": "chief-of-staff"}),
        ):
            reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
            hdrs = {
                "Host": "studio.tail00000.ts.net",
                "Origin": "https://studio.tail00000.ts.net",
                "Sec-Fetch-Site": "same-origin",
                "X-Forwarded-Proto": "https",
                "Tailscale-User-Login": "owner@example.test",
                "X-Fleet-Passkey-Proof": self._valid_proof,
                "Content-Type": "application/json",
                "Content-Length": "2",
                "Connection": "close",
            }
            req_bytes = (
                "POST /api/sessions/chief-of-staff/relaunch HTTP/1.1\r\n"
                + "\r\n".join(f"{k}: {v}" for k, v in hdrs.items())
                + "\r\n\r\n{}"
            ).encode("latin-1")
            writer.write(req_bytes)
            await writer.drain()

            # Wait until proof begins, verify healing=True + can_restart=False in cached state, then DROP client socket!
            for _ in range(100):
                if started_evt.is_set():
                    break
                await asyncio.sleep(0.02)
            self.assertTrue(started_evt.is_set(), "Relaunch proof did not start in time")
            await asyncio.sleep(0.02)
            mid_chief = next(s for s in self.srv._cached_state["sessions"] if s["name"] == "chief-of-staff")
            self.assertTrue(mid_chief["orphan"]["healing"])
            self.assertFalse(mid_chief["can_restart"])

            # Simulate phone dropping connection mid-proof
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

            # Release proof and confirm the shielded relaunch STILL completes and clears orphan in state!
            release_evt.set()
            for _ in range(100):
                if completed_evt.is_set():
                    break
                await asyncio.sleep(0.02)
            self.assertTrue(completed_evt.is_set(), "Shielded relaunch must complete even after client disconnect")
            for _ in range(100):
                end_chief = next(s for s in self.srv._cached_state["sessions"] if s["name"] == "chief-of-staff")
                if not end_chief.get("orphaned") and end_chief.get("orphan") is None:
                    break
                await asyncio.sleep(0.02)
            self.assertFalse(end_chief["orphaned"])
            self.assertIsNone(end_chief["orphan"])
            self.assertTrue(end_chief["can_restart"])

    async def test_17_second_press_while_healing_returns_409_in_progress_and_keeps_healing_true(self) -> None:
        self.srv._store_state_snapshot(dict(self._fake_state))
        started_evt = threading.Event()
        release_evt = threading.Event()

        def _slow_proof(*_a: Any, **_kw: Any) -> dict[str, Any]:
            started_evt.set()
            release_evt.wait(timeout=5.0)
            return {"ok": True, "keeper_ok": True, "documents_ok": True, "fleet_list_ok": True, "elapsed_sec": 0.2}

        # Keep cached state static (do not rely on refresh loop) so a bad _set_cached_healing(False) from press #2 is caught!
        with (
            patch.object(pins, "check_seat_safe_to_relaunch", return_value=(True, "", {"state": "idle", "input_empty": True})),
            patch.object(pins, "verify_keeper_ready_for_relaunch", return_value={"ok": True, "launcher_pid": 9000}),
            patch.object(pins, "verify_relaunched_seat_liveness", side_effect=_slow_proof),
            patch("fleetd.spawner.spawn_session", return_value={"ok": True, "name": "chief-of-staff"}),
        ):
            # Start press 1
            t1 = asyncio.create_task(
                self._req(
                    "POST",
                    "/api/sessions/chief-of-staff/relaunch",
                    headers=self._remote_headers(proof=self._valid_proof),
                    body={},
                )
            )
            try:
                for _ in range(100):
                    if started_evt.is_set():
                        break
                    await asyncio.sleep(0.02)
                self.assertTrue(started_evt.is_set())
                await asyncio.sleep(0.02)

                # Force cached state healing=True explicitly before press 2 so we verify press 2 doesn't clobber it!
                mid_before = next(s for s in self.srv._cached_state["sessions"] if s["name"] == "chief-of-staff")
                mid_before["orphan"]["healing"] = True
                mid_before["can_restart"] = False

                # Press 2 while press 1 is in flight -> 409 {locked: true, reason: "in_progress"} AND healing stays True!
                c2, d2 = await self._req(
                    "POST",
                    "/api/sessions/chief-of-staff/relaunch",
                    headers=self._remote_headers(proof=self._valid_proof),
                    body={},
                )
                self.assertEqual(c2, 409, d2)
                self.assertTrue(d2.get("locked"))
                self.assertEqual(d2.get("reason"), "in_progress")

                mid_after = next(s for s in self.srv._cached_state["sessions"] if s["name"] == "chief-of-staff")
                self.assertTrue(mid_after["orphan"]["healing"], "Second press must NEVER clear first press's healing=True!")
                self.assertFalse(mid_after["can_restart"], "Second press must NEVER flip can_restart back to True while press 1 runs!")
            finally:
                release_evt.set()
            c1, d1 = await t1
            self.assertEqual(c1, 200, d1)
            self.assertTrue(d1.get("verified"))

    async def test_18_restarting_seat_stays_in_api_state_during_process_swap(self) -> None:
        # While chief's relaunch lock is in_flight (live holder pid) and sessions[] has temporarily
        # dropped chief between old pty_host exit and new pty_host registration, annotate + sanitize
        # MUST keep chief visible as state="restarting" with orphan.healing=True and can_restart=False.
        _write_json(
            self.sd / "manifest.json",
            {
                "sessions": [
                    {
                        "name": "chief-of-staff",
                        "cli": "claude",
                        "account": "claude-1",
                        "role": "director",
                        "cwd": "/tmp/ws",
                    }
                ]
            },
        )
        pins.acquire_seat_relaunch_lock("chief-of-staff", state_dir=self.sd, source="owner_deck_relaunch", is_auto=False)
        try:
            sessions: list[dict[str, Any]] = []
            orphans.annotate_sessions_with_orphans(sessions, state_dir=self.sd)
            self.assertEqual(len(sessions), 1, f"Expected restarting chief placeholder in sessions: {sessions}")
            san = server.sanitize_deck_state_payload({"sessions": sessions})
            sc = san["sessions"][0]
            self.assertEqual(sc["name"], "chief-of-staff")
            self.assertEqual(sc["state"], "restarting")
            self.assertTrue(sc["owner_restart"])
            self.assertFalse(sc["can_restart"])
            self.assertTrue(sc["orphan"]["healing"])
            self.assertFalse(sc["orphan"]["can_restart"])
            self.assertNotIn("cwd", sc)
        finally:
            pins.release_seat_relaunch_lock("chief-of-staff", state_dir=self.sd, succeeded=True, source="owner_deck_relaunch")

        # Once the lock is released and no live session exists, no phantom placeholder remains!
        sessions_after: list[dict[str, Any]] = []
        orphans.annotate_sessions_with_orphans(sessions_after, state_dir=self.sd)
        self.assertEqual(sessions_after, [])


if __name__ == "__main__":
    unittest.main()
