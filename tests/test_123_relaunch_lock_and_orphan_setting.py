"""Failing-first tests for post-Item-1 additions:
(a) Per-seat relaunch lock in fleetd (in-flight + 10-min cooldown across API, sweep, and
    `spawn --migrate-from`, returning 409 and logged by sweep) + 2/hour auto-relaunch cap
    switching to report-only + one line to chief-of-staff.
(b) Owner setting `orphan_auto_relaunch` (`report-only` | `on`), defaulting to `report-only`
    on upgrades where absent and `on` on fresh installs, behind remote passkey step-up and
    refusing all agent-origin writes (403 / CLI exit 2) while keeping status reads open.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import importlib.machinery
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_FLEET = REPO_ROOT / "bin" / "fleet"

from fleetd import config, orphans, pins, profiles, server, spawner  # noqa: E402


def _load_bin_fleet():
    loader = importlib.machinery.SourceFileLoader("bin_fleet_mod_123", str(BIN_FLEET))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _http_post(url: str, body: dict, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    raw = json.dumps(body).encode("utf-8")
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=raw, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            txt = exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()
        try:
            data = json.loads(txt)
        except Exception:
            data = {"raw": txt}
        return exc.code, data


class RelaunchLockAndOrphanSettingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-lock-setting-")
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
        orphans.reset_runtime_caches()
        self.cwd = str(self.root / "workspace")
        Path(self.cwd).mkdir(parents=True, exist_ok=True)
        self.sess_dir = self.state / "sessions"
        self.sess_dir.mkdir(parents=True, exist_ok=True)

        orig_run = subprocess.run

        def _guard_run(cmd, *args, **kwargs):
            argv0 = str(cmd[0]) if isinstance(cmd, (list, tuple)) and cmd else str(cmd)
            if "launchctl" in argv0:
                raise AssertionError(f"Real launchctl MUST NEVER run in tests: {cmd!r}")
            return orig_run(cmd, *args, **kwargs)

        self._run_patch = mock.patch.object(subprocess, "run", side_effect=_guard_run)
        self._run_patch.start()

    def tearDown(self) -> None:
        self._run_patch.stop()
        orphans.reset_runtime_caches()
        pins.reset_runtime_caches()
        self._env_patch.stop()
        self._tmp.cleanup()

    def _write_seat(self, name: str, *, host_pid: int = 71000, child_pid: int = 71001, **extra) -> Path:
        meta: dict[str, Any] = {
            "name": name,
            "cli": "codex",
            "account": "codex",
            "role": "worker",
            "cwd": self.cwd,
            "tty": None,
            "host_pid": host_pid,
            "child_pid": child_pid,
            "state": "idle",
            "queue_len": 0,
            "input_empty": True,
            "human_typing": False,
            "session_id": f"sid-{name}",
            **extra,
        }
        p = self.sess_dir / f"{name}.json"
        p.write_text(json.dumps(meta), encoding="utf-8")
        return p

    def test_01_in_flight_lock_refuses_concurrent_api_spawn_and_sweep(self) -> None:
        self._write_seat("race-seat", host_pid=72100, child_pid=72101)
        tok = config.get_or_create_auth_token()
        t0 = time.time()

        # Hold in-flight lock for race-seat (simulating another relauncher currently mid-flight)
        pins.acquire_seat_relaunch_lock("race-seat", state_dir=self.state, source="api", now=t0)
        try:
            # 1. Direct relaunch_seat_in_place raises SeatRelaunchLockedError (in_progress)
            with self.assertRaises(pins.SeatRelaunchLockedError) as ctx1:
                pins.relaunch_seat_in_place(
                    "race-seat",
                    owner_token=tok,
                    state_dir=self.state,
                    now=t0 + 5.0,
                    list_pids_fn=lambda: [],
                )
            self.assertEqual(ctx1.exception.kind, "in_progress")
            self.assertIn("in progress", str(ctx1.exception).lower())

            # 2. Direct spawn_session(migrate_from="race-seat") refuses with SeatRelaunchLockedError
            with mock.patch.object(spawner, "_preflight_target_account", return_value=None):
                with self.assertRaises(pins.SeatRelaunchLockedError) as ctx2:
                    spawner.spawn_session(
                        name="race-seat",
                        cli="codex",
                        account="codex",
                        cwd=self.cwd,
                        migrate_from="race-seat",
                        owner_token=tok,
                        skip_iterm=True,
                    )
            self.assertEqual(ctx2.exception.kind, "in_progress")

            # 3. Orphan sweep skips race-seat and logs orphan_relaunch_skipped_locked!
            bsd = {
                72100: {"pid": 72100, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": t0 - 10},
                72101: {"pid": 72101, "ppid": 72100, "uid": os.getuid(), "status": 2, "comm": "codex", "start": t0 - 10},
            }
            sweep_relaunches: list[dict] = []
            ores = orphans.sweep_orphaned_seats(
                state_dir=self.state,
                auto_relaunch=True,
                now=t0 + 5.0,
                list_pids_fn=lambda: [72100, 72101],
                bsdinfo_fn=lambda p: bsd.get(p),
                pidpath_fn=lambda _p: (None, 3),
                argv_fn=lambda _p: ("", []),
                responsible_fn=lambda p: (p, "/opt/homebrew/bin/codex"),
                live_launcher_pids={20001},
                gui_domain_start_ts=t0 - 100,
                gpu_holders_fn=lambda: (set(), True),
                relaunch_fn=lambda **kw: sweep_relaunches.append(kw) or {"ok": True},
                notify_fn=lambda _to, _m: None,
            )
            self.assertEqual(sweep_relaunches, [])
            self.assertIn("race-seat", ores["orphan_seats"])
            audit_rows = [
                json.loads(ln)
                for ln in orphans.orphans_audit_path(self.state).read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            self.assertTrue(
                any(r.get("event") == "orphan_relaunch_skipped_locked" and r.get("seat") == "race-seat" for r in audit_rows),
                f"Expected orphan_relaunch_skipped_locked in audit log: {audit_rows}",
            )

            # 4. HTTP POST /api/seats/race-seat/relaunch AND POST /api/sessions/spawn --migrate-from -> BOTH 409!
            async def _run_http() -> None:
                with (
                    mock.patch.object(server, "build_state_payload", return_value={"sessions": [], "briefs": [], "system": {}, "accounts": []}),
                    mock.patch.object(pins, "list_all_pids", return_value=[]),
                    mock.patch.object(spawner, "_preflight_target_account", return_value=None),
                ):
                    srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                    await srv.start()
                    port = srv.server.sockets[0].getsockname()[1]
                    base = f"http://127.0.0.1:{port}"
                    hdrs = {"Authorization": f"Bearer {tok}"}
                    try:
                        st1, b1 = await asyncio.to_thread(_http_post, f"{base}/api/seats/race-seat/relaunch", {}, hdrs)
                        self.assertEqual(st1, 409, msg=b1)
                        self.assertTrue(b1.get("locked"))

                        st2, b2 = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/sessions/spawn",
                            {"name": "race-seat", "cli": "codex", "cwd": self.cwd, "migrate_from": "race-seat"},
                            hdrs,
                        )
                        self.assertEqual(st2, 409, msg=b2)
                        self.assertTrue(b2.get("locked"))
                    finally:
                        await srv.close()

            asyncio.run(_run_http())
        finally:
            pins.release_seat_relaunch_lock("race-seat", state_dir=self.state, succeeded=False, now=t0 + 6.0)

    def test_02_ten_minute_cooldown_and_expiry_and_dead_pid_recovery(self) -> None:
        self._write_seat("cool-seat", host_pid=72200, child_pid=72201)
        tok = config.get_or_create_auth_token()
        t0 = 1797661000.0
        calls: list[dict] = []

        # First relaunch at t0 succeeds and starts the 10-minute cooldown
        r1 = pins.relaunch_seat_in_place(
            "cool-seat",
            owner_token=tok,
            state_dir=self.state,
            now=t0,
            list_pids_fn=lambda: [],
            relaunch_fn=lambda **kw: calls.append(kw) or {"ok": True},
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(len(calls), 1)

        # At t0 + 30s and t0 + 599s: refused with just_relaunched!
        for dt in (30.0, 599.0):
            with self.assertRaises(pins.SeatRelaunchLockedError) as ctx:
                pins.relaunch_seat_in_place(
                    "cool-seat",
                    owner_token=tok,
                    state_dir=self.state,
                    now=t0 + dt,
                    list_pids_fn=lambda: [],
                    relaunch_fn=lambda **kw: calls.append(kw) or {"ok": True},
                )
            self.assertEqual(ctx.exception.kind, "just_relaunched")
            self.assertIn("just relaunched", str(ctx.exception).lower())
        self.assertEqual(len(calls), 1)

        # At t0 + 601s (past 10 min): allowed again!
        r2 = pins.relaunch_seat_in_place(
            "cool-seat",
            owner_token=tok,
            state_dir=self.state,
            now=t0 + 601.0,
            list_pids_fn=lambda: [],
            relaunch_fn=lambda **kw: calls.append(kw) or {"ok": True},
        )
        self.assertTrue(r2["ok"])
        self.assertEqual(len(calls), 2)

        # Also verify spawn_session(migrate_from=...) respects the 10-min cooldown after a relaunch
        self._write_seat("cool-spawn-seat", host_pid=72250, child_pid=72251)
        now_live = time.time()
        pins.relaunch_seat_in_place(
            "cool-spawn-seat",
            owner_token=tok,
            state_dir=self.state,
            now=now_live,
            list_pids_fn=lambda: [],
            relaunch_fn=lambda **kw: {"ok": True},
        )
        with mock.patch.object(spawner, "_preflight_target_account", return_value=None):
            with self.assertRaises(pins.SeatRelaunchLockedError) as ctx_sp:
                spawner.spawn_session(
                    name="cool-spawn-seat",
                    cli="codex",
                    account="codex",
                    cwd=self.cwd,
                    migrate_from="cool-spawn-seat",
                    owner_token=tok,
                    skip_iterm=True,
                )
        self.assertEqual(ctx_sp.exception.kind, "just_relaunched")

        # Dead-PID stale in_flight lock is recovered cleanly
        lock_file = pins.seat_relaunch_lock_path("dead-lock-seat", self.state)
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        config.write_json_atomic(
            lock_file,
            {"seat": "dead-lock-seat", "in_flight": True, "in_flight_pid": 999998, "in_flight_since": t0, "in_flight_source": "api"},
            mode=0o600,
        )
        pins.acquire_seat_relaunch_lock(
            "dead-lock-seat",
            state_dir=self.state,
            source="api",
            now=t0 + 10.0,
            pid_alive_fn=lambda _p: False,
        )
        pins.release_seat_relaunch_lock("dead-lock-seat", state_dir=self.state, succeeded=False, now=t0 + 11.0)

    def test_03_auto_relaunch_cap_two_per_hour_switches_to_report_only_with_one_chief_line(self) -> None:
        self._write_seat("loop-seat", host_pid=73100, child_pid=73101)
        t0 = 1797662000.0
        bsd = {
            73100: {"pid": 73100, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": t0 - 10},
            73101: {"pid": 73101, "ppid": 73100, "uid": os.getuid(), "status": 2, "comm": "codex", "start": t0 - 10},
        }
        relaunches: list[dict] = []
        notices: list[tuple[str, str]] = []

        def _sweep(at_ts: float) -> dict[str, Any]:
            return orphans.sweep_orphaned_seats(
                state_dir=self.state,
                auto_relaunch=True,
                now=at_ts,
                list_pids_fn=lambda: [73100, 73101],
                bsdinfo_fn=lambda p: bsd.get(p),
                pidpath_fn=lambda _p: (None, 3),
                argv_fn=lambda _p: ("", []),
                responsible_fn=lambda p: (p, "/opt/homebrew/bin/codex"),
                live_launcher_pids={20001},
                gui_domain_start_ts=t0 - 100,
                gpu_holders_fn=lambda: (set(), True),
                relaunch_fn=lambda **kw: relaunches.append(kw) or {"ok": True},
                notify_fn=lambda to, m: notices.append((to, m)),
            )

        # Auto-relaunch #1 at t0 -> succeeds
        r1 = _sweep(t0)
        self.assertEqual(r1["relaunched_seats"], ["loop-seat"])
        self.assertEqual(len(relaunches), 1)

        # Auto-relaunch #2 at t0 + 610s (past 10-min cooldown) -> succeeds
        r2 = _sweep(t0 + 610.0)
        self.assertEqual(r2["relaunched_seats"], ["loop-seat"])
        self.assertEqual(len(relaunches), 2)

        # 3rd orphan at t0 + 1220s (past 10-min cooldown, STILL within 1 hour) -> CAPPED!
        r3 = _sweep(t0 + 1220.0)
        self.assertEqual(r3["relaunched_seats"], [])
        self.assertEqual(len(relaunches), 2, "Must cap at 2 auto-relaunches per seat per hour")
        self.assertEqual(r3["orphan_seats"], ["loop-seat"])
        o3 = r3["orphans"][0]
        self.assertTrue(o3["protected"], "Capped seat must switch to report-only")
        self.assertIn("2/hour", o3["hold_reason"].lower())

        # Exactly ONE line to chief-of-staff (even if swept again at t0 + 1290s!)
        chief_cap_msgs = [m for to, m in notices if to == "chief-of-staff" and "loop-seat" in m and "cap" in m.lower()]
        self.assertEqual(len(chief_cap_msgs), 1, f"Expected 1 chief cap line, got {notices}")
        _sweep(t0 + 1290.0)
        chief_cap_msgs_after = [m for to, m in notices if to == "chief-of-staff" and "loop-seat" in m and "cap" in m.lower()]
        self.assertEqual(len(chief_cap_msgs_after), 1, "Must not spam chief-of-staff on subsequent sweeps")

        # Audit log records orphan_auto_relaunch_capped
        audit_rows = [
            json.loads(ln)
            for ln in orphans.orphans_audit_path(self.state).read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertTrue(any(r.get("event") == "orphan_auto_relaunch_capped" for r in audit_rows))

        # After rolling 1-hour window clears (t0 + 3700s): allowed again!
        r4 = _sweep(t0 + 3700.0)
        self.assertEqual(r4["relaunched_seats"], ["loop-seat"])
        self.assertEqual(len(relaunches), 3)

    def test_04_orphan_auto_relaunch_defaults_report_only_on_upgrade_and_on_for_fresh_install(self) -> None:
        # 1. Brand-new empty state dir (fresh install) -> defaults "on"
        fresh_state = self.root / "fresh-state"
        fresh_state.mkdir(parents=True, exist_ok=True)
        self.assertEqual(config.get_orphan_auto_relaunch(state_dir=fresh_state), "on")

        # 2. Fresh init_profiles() seeds settings.json["orphan_auto_relaunch"] = "on" (0600)
        fresh2 = self.root / "fresh-init"
        fresh2.mkdir(parents=True, exist_ok=True)
        with mock.patch.dict(os.environ, {"FLEET_STATE_DIR": str(fresh2)}, clear=False):
            with (
                mock.patch.object(profiles, "_install_bin_symlink", return_value=None),
                mock.patch.object(profiles, "_merge_claude_settings", return_value=None),
                mock.patch.object(profiles, "_symlink_shared_claude_entries", return_value=None),
                mock.patch.object(profiles, "ensure_claude_workspace_trust", return_value=None),
            ):
                profiles.init_profiles(install_shell=False, install_mcp=False)
            self.assertEqual(config.get_orphan_auto_relaunch(), "on")
            sdata = config.read_json(fresh2 / "settings.json", {})
            self.assertEqual(sdata.get("orphan_auto_relaunch"), "on")
            self.assertEqual(stat.S_IMODE(os.stat(fresh2 / "settings.json").st_mode), 0o600)

        # 3. Upgrade scenario A: existing settings.json WITHOUT orphan_auto_relaunch -> defaults "report-only"!
        upg1 = self.root / "upgrade-settings"
        upg1.mkdir(parents=True, exist_ok=True)
        config.write_json_atomic(upg1 / "settings.json", {"auto_relaunch_on_boot": False}, mode=0o600)
        self.assertEqual(config.get_orphan_auto_relaunch(state_dir=upg1), "report-only")

        # Sweep with auto_relaunch=None obeys upgrade default ("report-only") -> ZERO relaunches!
        (upg1 / "sessions").mkdir(parents=True, exist_ok=True)
        (upg1 / "sessions" / "upg-seat.json").write_text(
            json.dumps(
                {
                    "name": "upg-seat",
                    "cli": "codex",
                    "account": "codex",
                    "role": "worker",
                    "cwd": self.cwd,
                    "tty": None,
                    "host_pid": 74100,
                    "child_pid": 74101,
                    "state": "idle",
                    "queue_len": 0,
                    "input_empty": True,
                }
            ),
            encoding="utf-8",
        )
        bsd = {
            74100: {"pid": 74100, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python", "start": 1000.0},
            74101: {"pid": 74101, "ppid": 74100, "uid": os.getuid(), "status": 2, "comm": "codex", "start": 1000.0},
        }
        relaunches: list[dict] = []
        ores_ro = orphans.sweep_orphaned_seats(
            state_dir=upg1,
            auto_relaunch=None,
            list_pids_fn=lambda: [74100, 74101],
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: (None, 3),
            argv_fn=lambda _p: ("", []),
            responsible_fn=lambda p: (p, "/opt/homebrew/bin/codex"),
            live_launcher_pids={20001},
            gui_domain_start_ts=900.0,
            gpu_holders_fn=lambda: (set(), True),
            relaunch_fn=lambda **kw: relaunches.append(kw) or {"ok": True},
            notify_fn=lambda _to, _m: None,
        )
        self.assertEqual(relaunches, [], "Upgrade default report-only must NOT auto-relaunch")
        self.assertEqual(ores_ro["mode"], "report-only")
        self.assertEqual(ores_ro["orphan_seats"], ["upg-seat"])

        # Flip setting to "on" -> next sweep with auto_relaunch=None auto-relaunches!
        config.set_orphan_auto_relaunch("on", state_dir=upg1)
        ores_on = orphans.sweep_orphaned_seats(
            state_dir=upg1,
            auto_relaunch=None,
            list_pids_fn=lambda: [74100, 74101],
            bsdinfo_fn=lambda p: bsd.get(p),
            pidpath_fn=lambda _p: (None, 3),
            argv_fn=lambda _p: ("", []),
            responsible_fn=lambda p: (p, "/opt/homebrew/bin/codex"),
            live_launcher_pids={20001},
            gui_domain_start_ts=900.0,
            gpu_holders_fn=lambda: (set(), True),
            relaunch_fn=lambda **kw: relaunches.append(kw) or {"ok": True},
            notify_fn=lambda _to, _m: None,
        )
        self.assertEqual(ores_on["mode"], "on")
        self.assertEqual(ores_on["relaunched_seats"], ["upg-seat"])

        # 4. Upgrade scenario B: existing accounts.json without settings.json -> "report-only", and init_profiles keeps it!
        upg2 = self.root / "upgrade-accounts"
        upg2.mkdir(parents=True, exist_ok=True)
        config.write_json_atomic(upg2 / "accounts.json", {"accounts": []}, mode=0o600)
        self.assertEqual(config.get_orphan_auto_relaunch(state_dir=upg2), "report-only")
        self.assertFalse(config.seed_fresh_install_settings(state_dir=upg2))
        self.assertEqual(config.get_orphan_auto_relaunch(state_dir=upg2), "report-only")

    def test_05_orphan_auto_relaunch_api_cli_passkey_stepup_and_agent_refusal(self) -> None:
        # Simulate upgrade install starting at report-only
        config.write_json_atomic(self.state / "settings.json", {}, mode=0o600)
        self.assertEqual(config.get_orphan_auto_relaunch(state_dir=self.state), "report-only")
        san = server.sanitize_deck_state_payload({"sessions": [], "orphan_auto_relaunch": "report-only"})
        self.assertEqual(san.get("orphan_auto_relaunch"), "report-only")
        tailnet_host = "studio.tail00000.ts.net"
        origin = f"https://{tailnet_host}"

        async def _run() -> None:
            with mock.patch.object(
                server,
                "build_state_payload",
                return_value={
                    "sessions": [],
                    "briefs": [],
                    "system": {},
                    "accounts": [],
                    "orphan_auto_relaunch": config.get_orphan_auto_relaunch(state_dir=self.state),
                },
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()
                base = f"http://127.0.0.1:{port}"
                hdrs = {"Authorization": f"Bearer {tok}"}
                try:
                    # 1. Agent-origin writes (header, body, kernel peer even with spoofed Origin) -> 403, nothing changed!
                    for body, h in (
                        ({"mode": "on"}, {**hdrs, "X-Fleet-Caller-Kind": "agent"}),
                        ({"mode": "report-only"}, {**hdrs, "X-Fleet-Caller-Kind": "agent"}),
                        ({"mode": "on", "caller_kind": "agent"}, hdrs),
                    ):
                        st_ag, b_ag = await asyncio.to_thread(
                            _http_post, f"{base}/api/settings/orphan-auto-relaunch", body, h
                        )
                        self.assertEqual(st_ag, 403, msg=b_ag)
                        self.assertEqual(config.get_orphan_auto_relaunch(state_dir=self.state), "report-only")

                    with mock.patch.object(
                        server,
                        "classify_loopback_peer",
                        return_value={"outcome": "agent", "kind": "unmanaged_cli", "label": "unmanaged claude session, project x, pid 8800", "reason": "peer process tree matches 'claude'"},
                    ):
                        st_k, b_k = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/settings/orphan-auto-relaunch",
                            {"mode": "on"},
                            {"Origin": f"http://127.0.0.1:{port}", "Sec-Fetch-Site": "same-origin"},
                        )
                        self.assertEqual(st_k, 403, msg=b_k)
                        self.assertEqual(config.get_orphan_auto_relaunch(state_dir=self.state), "report-only")

                    # 2. Remote Tailscale caller without passkey step-up -> 428
                    with (
                        mock.patch.object(server, "_active_https_dns", return_value=tailnet_host),
                        mock.patch.object(server, "is_tailscale_serve_process", return_value=(True, 1111, "/Applications/Tailscale.app")),
                        mock.patch.object(
                            server,
                            "verify_tailscale_serve_request",
                            return_value={"ok": True, "status": 200, "login": "owner@example.com", "device": {"stable_id": "nPHONE1"}},
                        ),
                        mock.patch.object(server, "has_registered_passkeys", return_value=True),
                        mock.patch.object(server, "check_passkey_rp_match", return_value={"matched": True, "has_keys": True}),
                    ):
                        st_r, b_r = await asyncio.to_thread(
                            _http_post,
                            f"{base}/api/settings/orphan-auto-relaunch",
                            {"mode": "on"},
                            {
                                "Host": tailnet_host,
                                "Origin": origin,
                                "Sec-Fetch-Site": "same-origin",
                                "Tailscale-User-Login": "owner@example.com",
                                "X-Forwarded-For": "100.65.1.20",
                                "X-Forwarded-Proto": "https",
                            },
                        )
                        self.assertEqual(st_r, 428, msg=b_r)
                        self.assertEqual(b_r.get("action"), "orphan-auto-relaunch-setting")

                    # 3. Invalid mode -> 400
                    st_bad, _ = await asyncio.to_thread(
                        _http_post, f"{base}/api/settings/orphan-auto-relaunch", {"mode": "invalid"}, hdrs
                    )
                    self.assertEqual(st_bad, 400)

                    # 4. Owner write -> 200 and persisted
                    st_ok, b_ok = await asyncio.to_thread(
                        _http_post, f"{base}/api/settings/orphan-auto-relaunch", {"mode": "on"}, hdrs
                    )
                    self.assertEqual(st_ok, 200, msg=b_ok)
                    self.assertEqual(b_ok["orphan_auto_relaunch"], "on")
                    self.assertEqual(config.get_orphan_auto_relaunch(state_dir=self.state), "on")

                    # 5. CLI: agent status read stays OPEN (exit 0), agent writes REFUSED (exit 2), owner write succeeds!
                    agent_env = dict(os.environ)
                    agent_env["PYTHONPATH"] = str(REPO_ROOT)
                    agent_env["FLEET_NO_DAEMON"] = ""
                    agent_env["FLEET_PORT"] = str(port)
                    agent_env["FLEET_OWNER_TOKEN"] = tok
                    agent_env["CLAUDECODE"] = "1"

                    r_st = await asyncio.to_thread(
                        subprocess.run,
                        [sys.executable, str(BIN_FLEET), "orphan-auto-relaunch", "status"],
                        capture_output=True,
                        text=True,
                        env=agent_env,
                        timeout=15,
                    )
                    self.assertEqual(r_st.returncode, 0, msg=r_st.stdout + r_st.stderr)
                    self.assertEqual(json.loads(r_st.stdout)["orphan_auto_relaunch"], "on")

                    for mode in ("report-only", "on"):
                        r_ag = await asyncio.to_thread(
                            subprocess.run,
                            [sys.executable, str(BIN_FLEET), "orphan-auto-relaunch", mode],
                            capture_output=True,
                            text=True,
                            env=agent_env,
                            timeout=15,
                        )
                        self.assertEqual(r_ag.returncode, 2, msg=r_ag.stdout + r_ag.stderr)
                    self.assertEqual(config.get_orphan_auto_relaunch(state_dir=self.state), "on")

                    bf_mod = _load_bin_fleet()
                    out_buf = io.StringIO()
                    err_buf = io.StringIO()
                    with (
                        mock.patch.dict(
                            os.environ,
                            {"FLEET_NO_DAEMON": "", "FLEET_PORT": str(port), "FLEET_OWNER_TOKEN": tok},
                            clear=False,
                        ),
                        mock.patch.object(bf_mod, "is_agent_caller", return_value=(False, None)),
                        mock.patch.object(sys, "stdout", out_buf),
                        mock.patch.object(sys, "stderr", err_buf),
                        mock.patch.object(sys, "argv", ["fleet", "orphan-auto-relaunch", "report-only"]),
                    ):
                        rc_owner = await asyncio.to_thread(bf_mod.main)
                    self.assertEqual(rc_owner, 0, msg=out_buf.getvalue() + err_buf.getvalue())
                    self.assertEqual(json.loads(out_buf.getvalue())["orphan_auto_relaunch"], "report-only")
                    self.assertEqual(config.get_orphan_auto_relaunch(state_dir=self.state), "report-only")
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_06_relaunch_clears_orphan_record_immediately_and_remote_restart_returns_409_fields(self) -> None:
        self._write_seat("cut-off-seat", host_pid=75100, child_pid=75101)
        self._write_seat("chief-of-staff", host_pid=75200, child_pid=75201, role="director")
        # Seed orphans-status.json with cut-off-seat marked orphaned
        config.write_json_atomic(
            orphans.orphans_status_path(self.state),
            {
                "ok": False,
                "mode": "report-only",
                "orphan_count": 1,
                "orphan_seats": ["cut-off-seat"],
                "orphans": [
                    {
                        "seat": "cut-off-seat",
                        "reason": "responsible_self",
                        "reasons": ["responsible_self"],
                        "protected": False,
                        "held": True,
                        "hold_reason": "orphan_auto_relaunch is report-only",
                        "notice": "Seat is its own responsible process",
                        "since": 1797660000.0,
                    }
                ],
                "updated_at": 1797660000.0,
            },
            mode=0o600,
        )

        def _fake_spawn(**kw):
            if kw.get("name") == "chief-of-staff" and not kw.get("confirm_remote_restart"):
                raise spawner.RemoteRestartConfirmationRequiredError(
                    "Refusing to restart chief-of-staff without explicit owner go",
                    guard_reason="supervisor_session",
                )
            return {"ok": True, "name": kw["name"]}

        async def _run() -> None:
            def _fake_build_state(_force: bool = False) -> dict[str, Any]:
                orph = orphans.read_orphans_status(self.state) or {}
                oseats = list(orph.get("orphan_seats") or [])
                is_orph = "cut-off-seat" in oseats
                return {
                    "sessions": [
                        {
                            "name": "cut-off-seat",
                            "cli": "codex",
                            "state": "idle",
                            "orphaned": is_orph,
                            "orphan": ({"reason": "responsible_self", "protected": False} if is_orph else None),
                        }
                    ],
                    "orphans": {
                        "ok": bool(orph.get("ok", not is_orph)),
                        "mode": str(orph.get("mode") or "report-only"),
                        "orphan_count": int(orph.get("orphan_count", len(oseats))),
                        "orphan_seats": oseats,
                    },
                    "briefs": [],
                    "system": {},
                    "accounts": [],
                }

            with (
                mock.patch.object(server, "build_state_payload", side_effect=_fake_build_state),
                mock.patch.object(pins, "list_all_pids", return_value=[]),
                mock.patch("fleetd.spawner.spawn_session", side_effect=_fake_spawn),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                srv._store_state_snapshot(_fake_build_state())
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()
                base = f"http://127.0.0.1:{port}"
                hdrs = {"Authorization": f"Bearer {tok}"}
                try:
                    # 1. Relaunching cut-off-seat immediately clears it from BOTH orphans-status.json AND cached state!
                    st1, b1 = await asyncio.to_thread(_http_post, f"{base}/api/seats/cut-off-seat/relaunch", {}, hdrs)
                    self.assertEqual(st1, 200, msg=b1)
                    disk_orph = orphans.read_orphans_status(self.state) or {}
                    self.assertEqual(disk_orph.get("orphan_seats"), [])
                    self.assertEqual(disk_orph.get("orphan_count"), 0)
                    self.assertTrue(disk_orph.get("ok"))
                    cached_s = next(s for s in srv._cached_state["sessions"] if s["name"] == "cut-off-seat")
                    self.assertFalse(cached_s["orphaned"])
                    self.assertIsNone(cached_s["orphan"])
                    self.assertEqual(srv._cached_state["orphans"]["orphan_count"], 0)

                    # 2. Supervisor / Remote Control guard returns structured 409 {confirm_required: true, reason: "remote_restart"}
                    st2, b2 = await asyncio.to_thread(
                        _http_post, f"{base}/api/seats/chief-of-staff/relaunch", {}, hdrs
                    )
                    self.assertEqual(st2, 409, msg=b2)
                    self.assertTrue(b2.get("confirm_required"))
                    self.assertEqual(b2.get("reason"), "remote_restart")
                    self.assertEqual((b2.get("detail") or {}).get("guard"), "supervisor_session")
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_07_stale_worker_snapshot_started_before_relaunch_cannot_restore_orphaned_flag(self) -> None:
        self._write_seat("cut-off-seat", host_pid=75100, child_pid=75101)
        config.write_json_atomic(
            orphans.orphans_status_path(self.state),
            {
                "ok": False,
                "mode": "report-only",
                "orphan_count": 1,
                "orphan_seats": ["cut-off-seat"],
                "orphans": [
                    {
                        "seat": "cut-off-seat",
                        "reason": "responsible_self",
                        "reasons": ["responsible_self"],
                        "protected": False,
                        "held": True,
                        "hold_reason": "orphan_auto_relaunch is report-only",
                        "notice": "Seat is its own responsible process",
                        "since": 1797660000.0,
                    }
                ],
                "updated_at": 1797660000.0,
            },
            mode=0o600,
        )

        async def _run() -> None:
            initial_state = {
                "sessions": [
                    {
                        "name": "cut-off-seat",
                        "cli": "codex",
                        "state": "idle",
                        "orphaned": True,
                        "orphan": {"reason": "responsible_self", "protected": False},
                    }
                ],
                "orphans": {"ok": False, "mode": "report-only", "orphan_count": 1, "orphan_seats": ["cut-off-seat"]},
                "orphan_auto_relaunch": "report-only",
                "briefs": [],
                "system": {},
                "accounts": [],
            }
            with (
                mock.patch.object(server, "build_state_payload", return_value=initial_state),
                mock.patch.object(pins, "list_all_pids", return_value=[]),
                mock.patch("fleetd.spawner.spawn_session", return_value={"ok": True, "name": "cut-off-seat"}),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                if srv._state_task is not None:
                    srv._state_task.cancel()
                    try:
                        await srv._state_task
                    except asyncio.CancelledError:
                        pass
                srv._use_external_worker = True
                srv._store_state_snapshot(initial_state)
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()
                base = f"http://127.0.0.1:{port}"
                hdrs = {"Authorization": f"Bearer {tok}"}
                try:
                    t_worker_started = time.time() - 0.5
                    st1, b1 = await asyncio.to_thread(_http_post, f"{base}/api/seats/cut-off-seat/relaunch", {}, hdrs)
                    self.assertEqual(st1, 200, msg=b1)
                    self.assertGreater(
                        srv._last_patch_at,
                        t_worker_started,
                        "Relaunch cache patch must record _last_patch_at so stale worker snapshots are rejected",
                    )

                    # Simulate a state_worker snapshot that started BEFORE relaunch finishing AFTER relaunch.
                    snap_path = self.state / "state-snapshot.json"
                    stale_snap = {
                        **initial_state,
                        "built_started_at": t_worker_started,
                        "updated_at": time.time(),
                    }
                    config.write_json_atomic(snap_path, stale_snap, mode=0o600)
                    loaded_stale = srv._load_snapshot_from_disk()
                    self.assertFalse(loaded_stale, "Stale state_worker snapshot started before relaunch must be skipped")
                    cached_s = next(s for s in srv._cached_state["sessions"] if s["name"] == "cut-off-seat")
                    self.assertFalse(cached_s["orphaned"], "Stale worker snapshot must not flash orphaned=True back")
                    self.assertIsNone(cached_s["orphan"])

                    # A fresh snapshot started AFTER the relaunch patch IS accepted.
                    fresh_snap = {
                        "sessions": [
                            {
                                "name": "cut-off-seat",
                                "cli": "codex",
                                "state": "idle",
                                "orphaned": False,
                                "orphan": None,
                            }
                        ],
                        "orphans": {"ok": True, "mode": "report-only", "orphan_count": 0, "orphan_seats": []},
                        "orphan_auto_relaunch": "report-only",
                        "briefs": [],
                        "system": {},
                        "accounts": [],
                        "built_started_at": srv._last_patch_at + 0.5,
                        "updated_at": srv._last_patch_at + 0.6,
                    }
                    # Advance mtime_ns so _load_snapshot_from_disk sees a new file even on coarse filesystems.
                    config.write_json_atomic(snap_path, fresh_snap, mode=0o600)
                    st_now = snap_path.stat()
                    os.utime(snap_path, ns=(st_now.st_atime_ns, st_now.st_mtime_ns + 1_000_000))
                    loaded_fresh = srv._load_snapshot_from_disk()
                    self.assertTrue(loaded_fresh, "Fresh worker snapshot started after relaunch must be accepted")
                    cached_s2 = next(s for s in srv._cached_state["sessions"] if s["name"] == "cut-off-seat")
                    self.assertFalse(cached_s2["orphaned"])

                    # Inline settings patch (/api/settings/orphan-auto-relaunch) must also advance _last_patch_at.
                    t_before_setting = time.time() - 0.5
                    st2, b2 = await asyncio.to_thread(
                        _http_post,
                        f"{base}/api/settings/orphan-auto-relaunch",
                        {"mode": "on"},
                        hdrs,
                    )
                    self.assertEqual(st2, 200, msg=b2)
                    self.assertGreater(srv._last_patch_at, t_before_setting)
                    stale_setting_snap = {
                        **fresh_snap,
                        "orphan_auto_relaunch": "report-only",
                        "built_started_at": t_before_setting,
                        "updated_at": time.time(),
                    }
                    config.write_json_atomic(snap_path, stale_setting_snap, mode=0o600)
                    st_now2 = snap_path.stat()
                    os.utime(snap_path, ns=(st_now2.st_atime_ns, st_now2.st_mtime_ns + 2_000_000))
                    self.assertFalse(srv._load_snapshot_from_disk())
                    self.assertEqual(srv._cached_state.get("orphan_auto_relaunch"), "on")
                finally:
                    await srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
