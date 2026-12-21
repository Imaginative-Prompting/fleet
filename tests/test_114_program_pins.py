"""Failing-first tests for Fleet Program Pins (`fleetd/pins.py`), ghost backstop, and `fleet doctor` check.

Verifies every measured macOS kernel rule from the Program Pins brief:
1. Pin & unpin by inode via `os.scandir` (`entry.inode()`) ONLY — NEVER `stat`/`lstat`/`open`/`exists`/`realpath`
   any path inside `pins.noindex` (enforced by hostile monkeypatch on every lookup primitive).
2. Folder name MUST end with `.noindex` and have mode `0700`.
3. `Fleetd` launcher (`~/Applications/Fleetd.app/Contents/MacOS/Fleetd`) excluded by BOTH path AND inode.
4. Post-link verification catches a swapped file (both `proc_pidpath` change and in-between file replacement)
   and unlinks the newly created pin immediately.
5. Sealed system volume paths (`/usr/bin`, `/System`, `/bin`, `/sbin`, `/usr/sbin`, `/usr/libexec`) skipped
   silently without warning; `EXDEV` and `EPERM` logged ONCE per program path, never pinned, and named with
   their reason in `fleet doctor`.
6. GC unlinks a pin ONLY once zero live processes run that inode (two procs sharing an inode keep the pin
   until both exit).
7. Ghost backstop:
   - idle ghost seat -> relaunched immediately with preserved cli/account/cwd/role/model/effort/resume_id and
     `confirm_remote_restart=False`, audit-logged;
   - busy ghost seat (working OR non-helper child process running) -> NOT relaunched, `chief-of-staff` notified
     once with seat + program, `ghost` surfaced on Deck state payload (sanitized, no host paths), doctor FAIL
     naming the seat; then relaunched automatically at its first idle moment;
   - non-seat ghost (child / MCP server) -> NEVER killed, both owning seat & `chief-of-staff` notified once,
     audit-logged, doctor FAIL.
8. Real-process end-to-end test: copy an executable onto the same volume, ad-hoc sign, run it, pin it via
   `fleetd.pins`, delete the original -> `proc_pidpath` resolves through `pins.noindex/<inode>-<name>`,
   `os.stat(orig)` raises `FileNotFoundError`, process exits -> GC removes the pin.
9. Sweep performance is bounded (single-digit ms) and `_compute_state_sig` ignores `program_pins.updated_at`
   so SSE does not churn on periodic sweeps.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import builtins
import errno
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from fleetd import config, pins, server, trip


def _make_runnable_sleeper(dst: Path) -> Path:
    """Copy `/bin/sleep` onto the test temp volume and ad-hoc sign it so macOS AMFI executes it cleanly."""
    shutil.copyfile("/bin/sleep", dst)
    os.chmod(dst, 0o755)
    subprocess.run(
        ["codesign", "--force", "-s", "-", str(dst)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return dst


class TestProgramPins(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-pins-test-")
        self.root = Path(self._td.name)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        self._prev_real_home = os.environ.get("FLEET_REAL_HOME")
        os.environ["FLEET_STATE_DIR"] = str(self.state_dir)
        os.environ["FLEET_REAL_HOME"] = str(self.root)
        pins.reset_runtime_caches()

    def tearDown(self) -> None:
        pins.reset_runtime_caches()
        if self._prev_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_state
        if self._prev_real_home is None:
            os.environ.pop("FLEET_REAL_HOME", None)
        else:
            os.environ["FLEET_REAL_HOME"] = self._prev_real_home
        self._td.cleanup()

    def _allowlisted_cli_path(self, suffix: str) -> Path:
        """Create parent dir and return an allowlisted seat-CLI path (`<temp_home>/.local/bin/agy-<suffix>`)."""
        dst = self.root / ".local" / "bin" / f"agy-{suffix}"
        dst.parent.mkdir(parents=True, exist_ok=True)
        return dst

    def _forbid_pin_name_lookups(self, pdir: Path):
        """Return a context manager stack that raises if ANY lookup by name touches `pins.noindex`."""
        pdir_str = str(pdir)
        pdir_real = os.path.realpath(pdir_str)
        prefixes = (pdir_str + os.sep, pdir_real + os.sep)

        def _check(path_arg: Any, op: str) -> None:
            if isinstance(path_arg, (str, bytes, os.PathLike)):
                s = os.fsdecode(path_arg)
                if s.startswith(prefixes):
                    raise AssertionError(f"FORBIDDEN pin name lookup via {op}({s!r}) inside pins.noindex!")

        orig_stat = os.stat
        orig_lstat = os.lstat
        orig_open = builtins.open
        orig_os_open = os.open
        orig_exists = os.path.exists
        orig_lexists = os.path.lexists
        orig_isfile = os.path.isfile
        orig_realpath = os.path.realpath
        orig_access = os.access
        orig_path_stat = Path.stat
        orig_path_exists = Path.exists
        orig_path_resolve = Path.resolve

        def _guarded_stat(path: Any, *a: Any, **kw: Any):
            _check(path, "os.stat")
            return orig_stat(path, *a, **kw)

        def _guarded_lstat(path: Any, *a: Any, **kw: Any):
            _check(path, "os.lstat")
            return orig_lstat(path, *a, **kw)

        def _guarded_open(file: Any, *a: Any, **kw: Any):
            _check(file, "open")
            return orig_open(file, *a, **kw)

        def _guarded_os_open(path: Any, *a: Any, **kw: Any):
            _check(path, "os.open")
            return orig_os_open(path, *a, **kw)

        def _guarded_exists(path: Any):
            _check(path, "os.path.exists")
            return orig_exists(path)

        def _guarded_lexists(path: Any):
            _check(path, "os.path.lexists")
            return orig_lexists(path)

        def _guarded_isfile(path: Any):
            _check(path, "os.path.isfile")
            return orig_isfile(path)

        def _guarded_realpath(path: Any, *a: Any, **kw: Any):
            _check(path, "os.path.realpath")
            return orig_realpath(path, *a, **kw)

        def _guarded_access(path: Any, *a: Any, **kw: Any):
            _check(path, "os.access")
            return orig_access(path, *a, **kw)

        def _guarded_path_stat(self_p: Path, *a: Any, **kw: Any):
            _check(self_p, "Path.stat")
            return orig_path_stat(self_p, *a, **kw)

        def _guarded_path_exists(self_p: Path, *a: Any, **kw: Any):
            _check(self_p, "Path.exists")
            return orig_path_exists(self_p, *a, **kw)

        def _guarded_path_resolve(self_p: Path, *a: Any, **kw: Any):
            _check(self_p, "Path.resolve")
            return orig_path_resolve(self_p, *a, **kw)

        from contextlib import ExitStack

        stack = ExitStack()
        stack.enter_context(mock.patch.object(os, "stat", side_effect=_guarded_stat))
        stack.enter_context(mock.patch.object(os, "lstat", side_effect=_guarded_lstat))
        stack.enter_context(mock.patch.object(builtins, "open", side_effect=_guarded_open))
        stack.enter_context(mock.patch.object(os, "open", side_effect=_guarded_os_open))
        stack.enter_context(mock.patch.object(os.path, "exists", side_effect=_guarded_exists))
        stack.enter_context(mock.patch.object(os.path, "lexists", side_effect=_guarded_lexists))
        stack.enter_context(mock.patch.object(os.path, "isfile", side_effect=_guarded_isfile))
        stack.enter_context(mock.patch.object(os.path, "realpath", side_effect=_guarded_realpath))
        stack.enter_context(mock.patch.object(os, "access", side_effect=_guarded_access))
        stack.enter_context(mock.patch.object(Path, "stat", autospec=True, side_effect=_guarded_path_stat))
        stack.enter_context(mock.patch.object(Path, "exists", autospec=True, side_effect=_guarded_path_exists))
        stack.enter_context(mock.patch.object(Path, "resolve", autospec=True, side_effect=_guarded_path_resolve))
        return stack

    def test_01_pin_and_unpin_scandir_only_zero_name_lookups_on_pins_folder(self) -> None:
        prog = self._allowlisted_cli_path("fake-agent-bin")
        prog.write_bytes(b"#!/bin/sh\necho hi\n")
        os.chmod(prog, 0o755)
        orig_ino = os.stat(prog).st_ino

        pdir = pins.ensure_pins_dir(self.state_dir)
        self.assertTrue(pdir.name.endswith(".noindex"))
        self.assertEqual(stat.S_IMODE(os.stat(pdir).st_mode), 0o700)

        fake_pid = 41001
        fake_coal = 990001
        state = {"alive": True, "path": str(prog)}

        def _list_pids() -> list[int]:
            return [fake_pid] if state["alive"] else []

        def _coal(pid: int) -> int | None:
            return fake_coal if pid == fake_pid and state["alive"] else None

        def _pidpath(pid: int) -> tuple[str | None, int]:
            if pid == fake_pid and state["alive"]:
                return state["path"], 0
            return None, errno.ESRCH

        with self._forbid_pin_name_lookups(pdir):
            # 1. Initial sweep creates the hard link pin with ZERO lookups inside pins.noindex.
            res1 = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=_list_pids,
                coalition_fn=_coal,
                pidpath_fn=_pidpath,
                handle_ghost_backstop=False,
            )
            self.assertEqual(res1["pinnable_count"], 1)
            self.assertEqual(res1["pinned_count"], 1)
            self.assertEqual(res1["ghost_count"], 0)
            entries = pins.scan_pins(pdir)
            self.assertIn(orig_ino, entries)
            pin_name, pin_path = entries[orig_ino][0]
            self.assertEqual(pin_name, f"{orig_ino}-agy-fake-agent-bin")

            # 2. Simulate deleting original so kernel now reports `proc_pidpath` inside pins.noindex!
            #    Sweep must recognise it via scandir ONLY (still zero os.stat/exists/realpath on pin!).
            os.unlink(prog)
            state["path"] = pin_path
            res2 = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=_list_pids,
                coalition_fn=_coal,
                pidpath_fn=_pidpath,
                handle_ghost_backstop=False,
            )
            self.assertEqual(res2["pinned_count"], 1)
            self.assertEqual(res2["ghost_count"], 0)
            self.assertIn(orig_ino, pins.scan_pins(pdir))

            # 3. Process exits -> GC unlinks pin via scandir entry with zero name lookups!
            state["alive"] = False
            res3 = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=_list_pids,
                coalition_fn=_coal,
                pidpath_fn=_pidpath,
                handle_ghost_backstop=False,
            )
            self.assertEqual(res3["gc_removed"], 1)
            self.assertEqual(pins.scan_pins(pdir), {})

    def test_02_noindex_suffix_enforced(self) -> None:
        pdir = pins.pins_dir(self.state_dir)
        self.assertEqual(pdir, self.state_dir / "pins.noindex")
        self.assertTrue(pdir.name.endswith(".noindex"))
        with self.assertRaises(ValueError):
            pins.ensure_pins_dir(self.state_dir, override_dir=self.state_dir / "pins_without_suffix")

    def test_03_fleetd_launcher_excluded_by_path_and_by_inode(self) -> None:
        launcher = self.root / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd"
        launcher.parent.mkdir(parents=True, exist_ok=True)
        launcher.write_bytes(b"fake-fleetd-launcher")
        os.chmod(launcher, 0o755)
        # Also create a second hard link at an ALLOWLISTED CLI path sharing the launcher's inode!
        alias = self._allowlisted_cli_path("launcher-alias")
        os.link(launcher, alias)

        pdir = pins.ensure_pins_dir(self.state_dir)
        with mock.patch.object(pins, "excluded_launcher_paths", return_value=(str(launcher), os.path.realpath(str(launcher)))):
            pins.reset_runtime_caches()
            r_path = pins.pin_process(
                42001,
                state_dir=self.state_dir,
                pidpath_fn=lambda _p: (str(launcher), 0),
            )
            self.assertEqual(r_path["status"], "excluded_launcher")
            r_inode = pins.pin_process(
                42002,
                state_dir=self.state_dir,
                pidpath_fn=lambda _p: (str(alias), 0),
            )
            self.assertEqual(r_inode["status"], "excluded_launcher")
            self.assertEqual(pins.scan_pins(pdir), {})

    def test_04_post_link_verification_catches_swapped_file_and_unlinks_immediately(self) -> None:
        prog = self._allowlisted_cli_path("swappable-cli")
        prog.write_bytes(b"v1-original")
        os.chmod(prog, 0o755)
        pdir = pins.ensure_pins_dir(self.state_dir)

        # Case A: proc_pidpath changes (or ENOENT) right after os.link
        calls = {"n": 0}

        def _pidpath_changes(_pid: int) -> tuple[str | None, int]:
            calls["n"] += 1
            if calls["n"] == 1:
                return str(prog), 0
            return None, errno.ENOENT

        r_a = pins.pin_process(43001, state_dir=self.state_dir, pidpath_fn=_pidpath_changes)
        self.assertEqual(r_a["status"], "race_retry")
        self.assertEqual(pins.scan_pins(pdir), {}, "Mismatched pin must be unlinked immediately")

        # Case B: file at `prog` is atomically replaced right before os.link runs!
        prog2 = self.root / "swappable-cli-v2"
        prog2.write_bytes(b"v2-replacement")
        os.chmod(prog2, 0o755)
        orig_link = os.link

        def _swap_before_link(src: str, dst: str) -> None:
            if src == str(prog) and prog2.exists():
                os.replace(prog2, prog)
            orig_link(src, dst)

        with mock.patch.object(os, "link", side_effect=_swap_before_link):
            r_b = pins.pin_process(43002, state_dir=self.state_dir, pidpath_fn=lambda _p: (str(prog), 0))
        self.assertEqual(r_b["status"], "race_retry")
        self.assertEqual(pins.scan_pins(pdir), {}, "Wrong-inode pin after atomic swap must be unlinked immediately")

        # Audit log recorded both mismatches
        audit_lines = [json.loads(ln) for ln in pins.pins_audit_path(self.state_dir).read_text().splitlines() if ln.strip()]
        self.assertTrue(any(ev.get("event") == "pin_postlink_mismatch" for ev in audit_lines))

        # Next attempt (no swap) succeeds cleanly!
        r_ok = pins.pin_process(43002, state_dir=self.state_dir, pidpath_fn=lambda _p: (str(prog), 0))
        self.assertEqual(r_ok["status"], "pinned")
        self.assertIn(os.stat(prog).st_ino, pins.scan_pins(pdir))

    def test_05_sealed_system_paths_skipped_and_exdev_eperm_logged_once_and_reported_by_doctor(self) -> None:
        exdev_prog = self._allowlisted_cli_path("other-vol-bin")
        eperm_prog = self._allowlisted_cli_path("protected-bin")
        ok_prog = self._allowlisted_cli_path("healthy-bin")
        for p in (exdev_prog, eperm_prog, ok_prog):
            p.write_bytes(b"bin")
            os.chmod(p, 0o755)

        fake_coal = 990005
        pid_map = {
            44001: "/usr/bin/caffeinate",
            44002: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            44003: str(ok_prog),
            44004: str(exdev_prog),
            44005: str(eperm_prog),
        }

        orig_link = os.link

        def _link_with_errs(src: str, dst: str) -> None:
            if src == str(exdev_prog):
                raise OSError(errno.EXDEV, "Cross-device link")
            if src == str(eperm_prog):
                raise OSError(errno.EPERM, "Operation not permitted")
            orig_link(src, dst)

        with mock.patch.object(os, "link", side_effect=_link_with_errs):
            res1 = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: list(pid_map.keys()),
                coalition_fn=lambda p: fake_coal if p in pid_map else None,
                pidpath_fn=lambda p: (pid_map[p], 0) if p in pid_map else (None, errno.ESRCH),
                handle_ghost_backstop=False,
            )
            # Run a second sweep — EXDEV & EPERM must be logged ONCE per program path, not duplicated!
            pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: list(pid_map.keys()),
                coalition_fn=lambda p: fake_coal if p in pid_map else None,
                pidpath_fn=lambda p: (pid_map[p], 0) if p in pid_map else (None, errno.ESRCH),
                handle_ghost_backstop=False,
            )

        self.assertEqual(res1["system_skipped"], 2)
        self.assertEqual(res1["pinned_count"], 1)
        self.assertEqual(len(res1["unpinnable"]), 2)
        unp_by_path = {u["path"]: u for u in res1["unpinnable"]}
        self.assertEqual(unp_by_path[str(exdev_prog)]["errno"], "EXDEV")
        self.assertEqual(unp_by_path[str(eperm_prog)]["errno"], "EPERM")
        # Sealed system paths MUST NOT be in unpinnable!
        self.assertNotIn("/usr/bin/caffeinate", unp_by_path)

        audit_lines = [json.loads(ln) for ln in pins.pins_audit_path(self.state_dir).read_text().splitlines() if ln.strip()]
        unp_events = [ev for ev in audit_lines if ev.get("event") == "pin_unpinnable"]
        self.assertEqual(len(unp_events), 2, f"Expected EXDEV/EPERM logged exactly once each, got {unp_events}")

        chk = pins.check_program_pins_status(state_dir=self.state_dir)
        self.assertEqual(chk["name"], "Program pins")
        self.assertFalse(chk["ok"])
        self.assertIn("EXDEV", chk["detail"])
        self.assertIn("EPERM", chk["detail"])
        self.assertIn("other-vol-bin", chk["detail"])
        self.assertIn("protected-bin", chk["detail"])

    def test_06_gc_keeps_pin_while_second_process_shares_inode(self) -> None:
        shared = self._allowlisted_cli_path("shared-cli")
        shared.write_bytes(b"cli")
        os.chmod(shared, 0o755)
        ino = os.stat(shared).st_ino
        pdir = pins.ensure_pins_dir(self.state_dir)
        fake_coal = 990006
        live = {45001, 45002}

        def _sweep() -> dict[str, Any]:
            return pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: sorted(live),
                coalition_fn=lambda p: fake_coal if p in live else None,
                pidpath_fn=lambda p: (str(shared), 0) if p in live else (None, errno.ESRCH),
                handle_ghost_backstop=False,
            )

        r1 = _sweep()
        self.assertEqual(r1["pinned_count"], 2)
        self.assertIn(ino, pins.scan_pins(pdir))

        live.remove(45001)
        r2 = _sweep()
        self.assertEqual(r2["gc_removed"], 0)
        self.assertIn(ino, pins.scan_pins(pdir), "Pin must stay while second process still runs inode")

        live.remove(45002)
        r3 = _sweep()
        self.assertEqual(r3["gc_removed"], 1)
        self.assertEqual(pins.scan_pins(pdir), {}, "Pin must be GC'd once zero live procs run inode")

    def test_07_ghost_backstop_relaunches_idle_reports_busy_and_non_seat_without_killing(self) -> None:
        sess_dir = self.state_dir / "sessions"
        sess_dir.mkdir(parents=True, exist_ok=True)
        # 1. Idle ghost seat
        (sess_dir / "idle-ghost.json").write_text(
            json.dumps(
                {
                    "name": "idle-ghost",
                    "cli": "agy",
                    "account": "agy",
                    "role": "worker",
                    "cwd": str(self.root),
                    "tty": None,
                    "host_pid": 46100,
                    "child_pid": 46101,
                    "state": "idle",
                    "queue_len": 0,
                    "session_id": "conv-idle-123",
                }
            ),
            encoding="utf-8",
        )
        # 2. Busy ghost seat (starts working, later becomes idle)
        busy_meta_path = sess_dir / "busy-ghost.json"
        busy_meta_path.write_text(
            json.dumps(
                {
                    "name": "busy-ghost",
                    "cli": "codex",
                    "account": "codex",
                    "role": "director",
                    "cwd": str(self.root),
                    "tty": None,
                    "host_pid": 46200,
                    "child_pid": 46201,
                    "state": "working",
                    "queue_len": 0,
                    "session_id": "codex-busy-456",
                }
            ),
            encoding="utf-8",
        )
        # 3. Healthy seat owning a non-seat ghost MCP server child
        (sess_dir / "owner-seat.json").write_text(
            json.dumps(
                {
                    "name": "owner-seat",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "worker",
                    "cwd": str(self.root),
                    "tty": None,
                    "host_pid": 46300,
                    "child_pid": 46301,
                    "state": "idle",
                    "queue_len": 0,
                }
            ),
            encoding="utf-8",
        )

        healthy_bin = self.root / "healthy-host"
        healthy_bin.write_bytes(b"ok")
        os.chmod(healthy_bin, 0o755)

        fake_coal = 990007
        ghost_pids = {46101, 46201, 46302}
        all_pids = [46100, 46101, 46200, 46201, 46300, 46301, 46302]
        bsd_map = {
            46100: {"pid": 46100, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python"},
            46101: {"pid": 46101, "ppid": 46100, "uid": os.getuid(), "status": 2, "comm": "agy"},
            46200: {"pid": 46200, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python"},
            46201: {"pid": 46201, "ppid": 46200, "uid": os.getuid(), "status": 2, "comm": "codex"},
            46300: {"pid": 46300, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python"},
            46301: {"pid": 46301, "ppid": 46300, "uid": os.getuid(), "status": 2, "comm": "claude"},
            46302: {"pid": 46302, "ppid": 46301, "uid": os.getuid(), "status": 2, "comm": "node-mcp"},
        }
        argv_map = {
            46100: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.pty_host", "--name", "idle-ghost"]),
            46101: ("", ["agy", "--resume", "conv-idle-123", "--model", "gemini-4-carbon-high"]),
            46200: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.pty_host", "--name", "busy-ghost"]),
            46201: ("", ["codex", "-m", "gpt-5.4", "-c", 'model_reasoning_effort="xhigh"', "resume", "codex-busy-456"]),
            46300: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.pty_host", "--name", "owner-seat"]),
            46301: ("", ["claude"]),
            46302: ("", ["node", "mcp-server.js"]),
        }

        relaunches: list[dict[str, Any]] = []
        notices: list[tuple[str, str]] = []
        killed: list[int] = []

        def _relaunch(**kw: Any) -> dict[str, Any]:
            relaunches.append(dict(kw))
            return {"ok": True, "name": kw["name"]}

        def _notify(to: str, msg: str) -> None:
            notices.append((to, msg))

        def _pidpath(pid: int) -> tuple[str | None, int]:
            if pid in ghost_pids:
                return None, errno.ENOENT
            return str(healthy_bin), 0

        with mock.patch.object(os, "kill", side_effect=lambda p, sig: killed.append(p) if sig != 0 else None):
            res1 = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: all_pids,
                coalition_fn=lambda p: fake_coal,
                pidpath_fn=_pidpath,
                bsdinfo_fn=lambda p: bsd_map.get(p),
                argv_fn=lambda p: argv_map.get(p, ("", [])),
                handle_ghost_backstop=True,
                relaunch_fn=_relaunch,
                notify_fn=_notify,
            )

        # Idle ghost relaunched immediately with exact flags & confirm_remote_restart=False!
        self.assertEqual(len(relaunches), 1)
        rl = relaunches[0]
        self.assertEqual(rl["name"], "idle-ghost")
        self.assertEqual(rl["migrate_from"], "idle-ghost")
        self.assertEqual(rl["cli"], "agy")
        self.assertEqual(rl["account"], "agy")
        self.assertEqual(rl["role"], "worker")
        self.assertEqual(rl["model"], "gemini-4-carbon-high")
        self.assertEqual(rl["resume_id"], "conv-idle-123")
        self.assertTrue(rl["headless"])
        self.assertFalse(rl["confirm_remote_restart"])

        # Busy ghost NOT relaunched yet; chief-of-staff notified naming seat + program!
        chief_msgs = [m for to, m in notices if to == "chief-of-staff"]
        self.assertTrue(any("busy-ghost" in m and "codex" in m for m in chief_msgs), f"Missing busy-ghost alert: {notices}")

        # Non-seat ghost NEVER killed; BOTH owning seat and chief-of-staff notified!
        self.assertEqual(killed, [], "Ghost backstop must NEVER kill processes it didn't start")
        owner_msgs = [m for to, m in notices if to == "owner-seat"]
        self.assertTrue(any("node-mcp" in m and "46302" in m for m in owner_msgs), f"Missing owner-seat alert: {notices}")
        self.assertTrue(any("node-mcp" in m and "owner-seat" in m for m in chief_msgs), f"Missing non-seat chief alert: {notices}")

        # Doctor check FAILS naming the ghost seat
        doc_chk = pins.check_program_pins_status(state_dir=self.state_dir)
        self.assertFalse(doc_chk["ok"])
        self.assertIn("busy-ghost", doc_chk["detail"])

        # Deck sanitization surfaces ghost cleanly without leaking host paths
        raw_state = {
            "sessions": [{"name": "busy-ghost", "cli": "codex", "cwd": "/Users/test/secret-proj", "state": "working"}],
            "program_pins": pins.read_pins_status(self.state_dir),
        }
        pins.annotate_sessions_with_ghosts(raw_state["sessions"], state_dir=self.state_dir)
        self.assertTrue(raw_state["sessions"][0].get("ghost"))
        san = server.sanitize_deck_state_payload(raw_state)
        self.assertTrue(san["sessions"][0].get("ghost"))
        self.assertNotIn("cwd", san["sessions"][0])
        self.assertIn("program_pins", san)
        self.assertGreaterEqual(san["program_pins"]["ghost_count"], 1)

        # Now `busy-ghost` becomes idle -> next sweep relaunches it at its first idle moment with exact codex flags!
        busy_meta = json.loads(busy_meta_path.read_text(encoding="utf-8"))
        busy_meta["state"] = "idle"
        busy_meta_path.write_text(json.dumps(busy_meta), encoding="utf-8")
        ghost_pids.discard(46101)  # idle-ghost was replaced

        with mock.patch.object(os, "kill", side_effect=lambda p, sig: None):
            pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: all_pids,
                coalition_fn=lambda p: fake_coal,
                pidpath_fn=_pidpath,
                bsdinfo_fn=lambda p: bsd_map.get(p),
                argv_fn=lambda p: argv_map.get(p, ("", [])),
                handle_ghost_backstop=True,
                relaunch_fn=_relaunch,
                notify_fn=_notify,
            )

        self.assertEqual(len(relaunches), 2, "busy-ghost should relaunch on first idle sweep")
        rl2 = relaunches[1]
        self.assertEqual(rl2["name"], "busy-ghost")
        self.assertEqual(rl2["cli"], "codex")
        self.assertEqual(rl2["role"], "director")
        self.assertEqual(rl2["model"], "gpt-5.4")
        self.assertEqual(rl2["effort"], "xhigh")
        self.assertEqual(rl2["resume_id"], "codex-busy-456")
        self.assertFalse(rl2["confirm_remote_restart"])

        # Audit log contains both ghost detections and relaunches
        audit_events = [json.loads(ln)["event"] for ln in pins.pins_audit_path(self.state_dir).read_text().splitlines() if ln.strip()]
        self.assertIn("ghost_detected", audit_events)
        self.assertIn("ghost_relaunch_ok", audit_events)

        # Idle-looking ghost seat with a non-helper child process (e.g. gpu.py) MUST be treated as BUSY!
        (sess_dir / "gpu-ghost.json").write_text(
            json.dumps(
                {
                    "name": "gpu-ghost",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "worker",
                    "cwd": str(self.root),
                    "tty": None,
                    "host_pid": 46400,
                    "child_pid": 46401,
                    "state": "idle",
                    "queue_len": 0,
                    "session_id": "cl-gpu-789",
                }
            ),
            encoding="utf-8",
        )
        bsd_gpu = {
            46400: {"pid": 46400, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python"},
            46401: {"pid": 46401, "ppid": 46400, "uid": os.getuid(), "status": 2, "comm": "claude"},
            46402: {"pid": 46402, "ppid": 46401, "uid": os.getuid(), "status": 2, "comm": "Python"},
        }
        argv_gpu = {
            46400: ("/opt/homebrew/bin/python3", ["python3", "-m", "fleetd.pty_host", "--name", "gpu-ghost"]),
            46401: ("", ["claude", "--resume", "cl-gpu-789"]),
            46402: ("/opt/homebrew/bin/python3", ["python3", "tools/gpu.py", "run", "--class", "cpu"]),
        }
        gpu_relaunches: list[dict[str, Any]] = []
        gpu_notices: list[tuple[str, str]] = []
        with mock.patch.object(os, "kill", side_effect=lambda p, sig: None):
            pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={990008},
                list_pids_fn=lambda: [46400, 46401, 46402],
                coalition_fn=lambda p: 990008,
                pidpath_fn=lambda p: (None, errno.ENOENT) if p == 46401 else (str(healthy_bin), 0),
                bsdinfo_fn=lambda p: bsd_gpu.get(p),
                argv_fn=lambda p: argv_gpu.get(p, ("", [])),
                handle_ghost_backstop=True,
                relaunch_fn=lambda **kw: gpu_relaunches.append(kw) or {"ok": True},
                notify_fn=lambda to, m: gpu_notices.append((to, m)),
            )
        self.assertEqual(gpu_relaunches, [], "Seat running non-helper child (gpu.py) must NOT be relaunched!")
        self.assertTrue(any(to == "chief-of-staff" and "gpu-ghost" in m for to, m in gpu_notices))

        # Verify `trip.run_doctor()` surfaces the `"Program pins"` check
        with (
            mock.patch.object(trip, "trip_status", return_value={"fleetd_up": True, "caffeinate_running": True, "tailscale_ip": None, "disk_free_gb": 100.0}),
            mock.patch.object(trip, "check_seat_keeper_status", return_value={"name": "Seat keeper (fleet-seats)", "ok": True, "detail": "ok"}),
            mock.patch.object(trip, "codex_remote_control_status", return_value={"desktop_running": False, "websocket_conflict_409": False, "slot_owner": "cli-daemon", "mobile_paired": True}),
            mock.patch.object(trip, "account_statuses", return_value=[]),
        ):
            doc = trip.run_doctor()
        pin_chk = next((c for c in doc["checks"] if c["name"] == "Program pins"), None)
        self.assertIsNotNone(pin_chk, "trip.run_doctor() must include 'Program pins' check")
        self.assertFalse(pin_chk["ok"])
        self.assertIn("gpu-ghost", pin_chk["detail"])

    def test_08_real_process_copy_pin_delete_original_pidpath_resolves_and_gc_cleans(self) -> None:
        exe = _make_runnable_sleeper(self._allowlisted_cli_path("real-test-sleeper"))
        # Warm-run once synchronously so macOS syspolicyd finishes its first-exec XProtect/Gatekeeper scan
        # on this ad-hoc copy BEFORE `os.unlink(exe)` runs (otherwise under load syspolicyd can hit ENOENT
        # during async scanning and SIGKILL the sleeper).
        subprocess.run(
            [str(exe), "0"],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        orig_ino = os.stat(exe).st_ino
        pdir = pins.ensure_pins_dir(self.state_dir)

        proc = subprocess.Popen([str(exe), "60"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            # Wait briefly for exec to finish
            deadline = time.monotonic() + 3.0
            before_path = None
            while time.monotonic() < deadline:
                before_path, _ = pins.proc_pidpath_with_errno(proc.pid)
                if before_path and before_path.endswith("real-test-sleeper"):
                    break
                time.sleep(0.05)
            self.assertIsNotNone(before_path)
            self.assertTrue(before_path.endswith("real-test-sleeper"))

            # Pin the live process through fleetd.pins
            with self._forbid_pin_name_lookups(pdir):
                res = pins.pin_process(proc.pid, state_dir=self.state_dir)
                self.assertEqual(res["status"], "pinned")
                self.assertIn(orig_ino, pins.scan_pins(pdir))

            # Delete the original binary while the process is running!
            os.unlink(exe)
            with self.assertRaises(FileNotFoundError):
                os.stat(exe)

            # macOS proc_pidpath STILL resolves through the surviving hard link inside pins.noindex!
            after_path, after_err = pins.proc_pidpath_with_errno(proc.pid)
            self.assertEqual(after_err, 0)
            self.assertIsNotNone(after_path)
            self.assertIn("pins.noindex", after_path)
            self.assertIn(f"{orig_ino}-agy-real-test-sleeper", after_path)

            # A sweep while running keeps the pin AND counts 0 ghosts (with zero pin name lookups!)
            with self._forbid_pin_name_lookups(pdir):
                s_live = pins.sweep_fleet_pins(
                    state_dir=self.state_dir,
                    target_coalitions=set(),
                    extra_pids={proc.pid},
                    handle_ghost_backstop=False,
                )
                self.assertEqual(s_live["pinned_count"], 1)
                self.assertEqual(s_live["ghost_count"], 0)
                self.assertIn(orig_ino, pins.scan_pins(pdir))
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        # Once the process exits, GC collects the pin cleanly!
        with self._forbid_pin_name_lookups(pdir):
            s_done = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions=set(),
                extra_pids=set(),
                handle_ghost_backstop=False,
            )
            self.assertEqual(s_done["gc_removed"], 1)
            self.assertEqual(pins.scan_pins(pdir), {})

    def test_09_sweep_performance_and_sse_state_sig_ignores_pins_updated_at(self) -> None:
        t0 = time.perf_counter()
        res = pins.sweep_fleet_pins(
            state_dir=self.state_dir,
            target_coalitions=set(),
            extra_pids={os.getpid()},
            handle_ghost_backstop=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 200.0, f"Sweep took too long: {elapsed_ms:.1f} ms")
        self.assertEqual(res["ghost_count"], 0)

        # _compute_state_sig must ignore program_pins.updated_at (no SSE churn on periodic sweeps!)
        p1 = {
            "sessions": [],
            "program_pins": {"ok": True, "pinnable_count": 5, "pinned_count": 5, "ghost_count": 0, "updated_at": 1000.0},
        }
        p2 = {
            "sessions": [],
            "program_pins": {"ok": True, "pinnable_count": 5, "pinned_count": 5, "ghost_count": 0, "updated_at": 2000.0},
        }
        self.assertEqual(server._compute_state_sig(p1), server._compute_state_sig(p2))

    def test_10_protected_seats_chief_and_no_auto_relaunch_never_auto_relaunched(self) -> None:
        sess_dir = self.state_dir / "sessions"
        sess_dir.mkdir(parents=True, exist_ok=True)
        # 1. Idle chief-of-staff (supervisor role) -> NEVER auto-relaunched!
        (sess_dir / "chief-of-staff.json").write_text(
            json.dumps(
                {
                    "name": "chief-of-staff",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "director",
                    "cwd": str(self.root),
                    "tty": None,
                    "host_pid": 47100,
                    "child_pid": 47101,
                    "state": "idle",
                    "queue_len": 0,
                    "session_id": "chief-sess-1",
                }
            ),
            encoding="utf-8",
        )
        # 2. Idle seat with explicit `no_auto_relaunch: true` -> NEVER auto-relaunched!
        (sess_dir / "pinned-optout.json").write_text(
            json.dumps(
                {
                    "name": "pinned-optout",
                    "cli": "codex",
                    "account": "codex",
                    "role": "worker",
                    "cwd": str(self.root),
                    "tty": None,
                    "host_pid": 47200,
                    "child_pid": 47201,
                    "state": "idle",
                    "queue_len": 0,
                    "no_auto_relaunch": True,
                    "session_id": "optout-sess-2",
                }
            ),
            encoding="utf-8",
        )

        healthy_bin = self.root / "healthy-host-10"
        healthy_bin.write_bytes(b"ok")
        os.chmod(healthy_bin, 0o755)
        ghost_pids = {47101, 47201}
        all_pids = [47100, 47101, 47200, 47201]
        bsd_map = {
            47100: {"pid": 47100, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python"},
            47101: {"pid": 47101, "ppid": 47100, "uid": os.getuid(), "status": 2, "comm": "claude"},
            47200: {"pid": 47200, "ppid": 1, "uid": os.getuid(), "status": 2, "comm": "Python"},
            47201: {"pid": 47201, "ppid": 47200, "uid": os.getuid(), "status": 2, "comm": "codex"},
        }
        relaunches: list[dict[str, Any]] = []
        notices: list[tuple[str, str]] = []

        with mock.patch.object(os, "kill", side_effect=lambda p, sig: None):
            res = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={990010},
                list_pids_fn=lambda: all_pids,
                coalition_fn=lambda _p: 990010,
                pidpath_fn=lambda p: (None, errno.ENOENT) if p in ghost_pids else (str(healthy_bin), 0),
                bsdinfo_fn=lambda p: bsd_map.get(p),
                argv_fn=lambda _p: ("", []),
                handle_ghost_backstop=True,
                relaunch_fn=lambda **kw: relaunches.append(kw) or {"ok": True},
                notify_fn=lambda to, m: notices.append((to, m)),
            )

        self.assertEqual(relaunches, [], "chief-of-staff and no_auto_relaunch seats MUST NEVER be auto-relaunched")
        self.assertEqual(set(res["ghost_seats"]), {"chief-of-staff", "pinned-optout"})
        # Both must be marked protected and surfaced on Deck with owner notice
        raw_sessions = [
            {"name": "chief-of-staff", "cli": "claude", "state": "idle"},
            {"name": "pinned-optout", "cli": "codex", "state": "idle"},
        ]
        pins.annotate_sessions_with_ghosts(raw_sessions, state_dir=self.state_dir)
        san = server.sanitize_deck_state_payload({"sessions": raw_sessions, "program_pins": res})
        for s in san["sessions"]:
            g = s.get("ghost") or {}
            self.assertTrue(g.get("protected"), f"Expected protected ghost notice on Deck for {s['name']}: {g}")
            self.assertIn("prevent", str(g.get("notice") or "").lower())

        # Chief-of-staff receives one concise alert for each, with accurate "prevents the next" wording
        chief_msgs = [m for to, m in notices if to == "chief-of-staff"]
        self.assertTrue(any("chief-of-staff" in m and "prevent" in m.lower() for m in chief_msgs), f"Missing chief alert: {notices}")
        self.assertTrue(any("pinned-optout" in m and "prevent" in m.lower() for m in chief_msgs), f"Missing optout alert: {notices}")
        for m in chief_msgs:
            self.assertNotIn("ends the current", m.lower())
            self.assertNotIn("end an ongoing", m.lower())

        # Audit log records seat_protected and doctor says relaunch prevents the next lockout
        audit_rows = [json.loads(ln) for ln in pins.pins_audit_path(self.state_dir).read_text().splitlines() if ln.strip()]
        prot_rows = [r for r in audit_rows if r.get("kind") == "seat_protected"]
        self.assertEqual(len(prot_rows), 2, f"Expected 2 seat_protected audit rows, got {prot_rows}")
        doc_chk = pins.check_program_pins_status(state_dir=self.state_dir)
        self.assertFalse(doc_chk["ok"])
        self.assertIn("prevents the next", doc_chk["detail"].lower())

    def test_11_pins_index_stats_original_once_per_scan_and_distinguishes_deleted_original(self) -> None:
        prog = self._allowlisted_cli_path("cli-v1")
        prog.write_bytes(b"v1-binary")
        os.chmod(prog, 0o755)
        orig_ino = os.stat(prog).st_ino
        pdir = pins.ensure_pins_dir(self.state_dir)
        fake_pid = 48001
        fake_coal = 990011
        cur_path = {"val": str(prog)}

        # Sweep 1: normal path -> creates pin AND records inode -> normal path in pins-index.json
        with self._forbid_pin_name_lookups(pdir):
            r1 = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: [fake_pid],
                coalition_fn=lambda _p: fake_coal,
                pidpath_fn=lambda _p: (cur_path["val"], 0),
                handle_ghost_backstop=False,
            )
        self.assertEqual(r1["pinned_count"], 1)
        self.assertEqual(r1["original_deleted_count"], 0)
        idx = pins.read_pins_index(self.state_dir)
        self.assertEqual(idx.get(str(orig_ino)), str(prog))
        pin_name, pin_path = pins.scan_pins(pdir)[orig_ino][0]

        # Sweep 2: BOTH names exist on disk, but kernel momentarily reports the PIN path!
        # Must: (a) stat the remembered ORIGINAL path once per scan to flip kernel back,
        #       (b) NEVER stat anything inside pins.noindex,
        #       (c) NOT classify original as deleted while os.stat(prog) matches orig_ino,
        #       (d) NEVER expose a pins.noindex path in doctor or Deck!
        cur_path["val"] = pin_path
        orig_stat_calls: list[str] = []
        real_stat = os.stat

        def _counting_stat(path_arg: Any, *a: Any, **kw: Any):
            if isinstance(path_arg, (str, bytes, os.PathLike)) and os.fsdecode(path_arg) == str(prog):
                orig_stat_calls.append(os.fsdecode(path_arg))
            return real_stat(path_arg, *a, **kw)

        with self._forbid_pin_name_lookups(pdir), mock.patch.object(os, "stat", side_effect=_counting_stat):
            r2 = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: [fake_pid],
                coalition_fn=lambda _p: fake_coal,
                pidpath_fn=lambda _p: (cur_path["val"], 0),
                handle_ghost_backstop=False,
            )
        self.assertEqual(len(orig_stat_calls), 1, f"Must stat original path once per pass to flip kernel back, got {orig_stat_calls}")
        self.assertEqual(r2["original_deleted_count"], 0, "Original still exists with same inode — must NOT report deleted")
        self.assertEqual(r2["ghost_count"], 0)
        self.assertTrue(r2["ok"])
        self.assertNotIn("pins.noindex", json.dumps(r2))
        doc_ok = pins.check_program_pins_status(state_dir=self.state_dir)
        self.assertTrue(doc_ok["ok"])
        self.assertNotIn("pins.noindex", doc_ok["detail"])

        # Sweep 3: Replace original path atomically with a NEW binary (different inode!) while proc runs old inode
        # -> os.stat(prog) now returns a DIFFERENT inode -> classified as `original_deleted_count == 1` (saved by pin!)
        prog_new = self.root / "webkit-helper-bin-v2"
        prog_new.write_bytes(b"v2-replacement")
        os.chmod(prog_new, 0o755)
        os.replace(prog_new, prog)
        with self._forbid_pin_name_lookups(pdir):
            r3 = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: [fake_pid],
                coalition_fn=lambda _p: fake_coal,
                pidpath_fn=lambda _p: (cur_path["val"], 0),
                handle_ghost_backstop=False,
            )
        self.assertEqual(r3["original_deleted_count"], 1, "Original replaced with new inode -> must detect original deleted")
        self.assertEqual(r3["ghost_count"], 0)
        self.assertTrue(r3["ok"])
        self.assertNotIn("pins.noindex", json.dumps(r3))
        san_deck = server.sanitize_deck_state_payload({"sessions": [], "program_pins": r3})
        self.assertNotIn("pins.noindex", json.dumps(san_deck))

        # Sweep 4: Delete original completely -> still original_deleted_count == 1, 0 ghosts, no pins.noindex path leaked
        os.unlink(prog)
        with self._forbid_pin_name_lookups(pdir):
            r4 = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: [fake_pid],
                coalition_fn=lambda _p: fake_coal,
                pidpath_fn=lambda _p: (cur_path["val"], 0),
                handle_ghost_backstop=False,
            )
        self.assertEqual(r4["original_deleted_count"], 1)
        self.assertEqual(r4["ghost_count"], 0)
        self.assertNotIn("pins.noindex", json.dumps(r4))

    def test_12_server_close_joins_all_background_writers_so_zero_post_close_writes_occur(self) -> None:
        import asyncio
        import threading

        td = tempfile.mkdtemp(prefix="fleet-close-drain-")
        state_dir = Path(td) / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(state_dir, 0o700)

        entered = threading.Event()
        finished = threading.Event()
        late_write_marker = state_dir / "usage" / "late-writer.json"

        def _slow_build_state(_force: bool = False) -> dict[str, Any]:
            entered.set()
            time.sleep(0.35)
            late_write_marker.parent.mkdir(parents=True, exist_ok=True)
            late_write_marker.write_text('{"written": true}\n', encoding="utf-8")
            finished.set()
            return {"sessions": [], "briefs": [], "accounts": [], "system": {}, "updated_at": time.time()}

        async def _exercise() -> None:
            prev_env = {
                k: os.environ.get(k)
                for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_INPROCESS_STATE_REFRESH")
            }
            os.environ["FLEET_STATE_DIR"] = str(state_dir)
            os.environ["FLEET_ISOLATED"] = "1"
            os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
            try:
                with mock.patch.object(server, "build_state_payload", side_effect=_slow_build_state):
                    srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                    await srv.start()
                    try:
                        # Wait until the background refresher thread is genuinely inside `_slow_build_state`
                        deadline = time.monotonic() + 5.0
                        while not entered.is_set() and time.monotonic() < deadline:
                            await asyncio.sleep(0.02)
                        self.assertTrue(entered.is_set(), "Background state refresher never entered build_state_payload")
                    finally:
                        await srv.close()
                # `close()` MUST NOT return until the in-flight worker thread has finished!
                self.assertTrue(
                    finished.is_set(),
                    "FleetHTTPServer.close() returned while background build_state_payload thread was still writing!",
                )
                self.assertEqual(len(srv._inflight_io), 0, "No in-flight executor calls may remain after clean close()")
                # Removing `state_dir` immediately after `close()` must succeed cleanly with zero post-close writes.
                shutil.rmtree(state_dir)
                await asyncio.sleep(0.45)
                self.assertFalse(state_dir.exists(), "A background writer recreated state_dir after close() returned!")
            finally:
                for k, v in prev_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
                shutil.rmtree(td, ignore_errors=True)

        asyncio.run(_exercise())

    def test_13_server_executor_pool_size_and_bounded_close_logs_stuck_call(self) -> None:
        import asyncio
        import io
        import threading

        expected_workers = min(32, (os.cpu_count() or 1) + 4)
        srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        self.assertEqual(
            srv._ensure_io_executor()._max_workers,
            expected_workers,
            f"Per-server pool must match asyncio default formula min(32, cpu_count+4)={expected_workers}",
        )
        self.assertEqual(getattr(srv, "_close_drain_timeout_sec", None), 10.0)

        entered = threading.Event()
        release = threading.Event()

        def stuck_blocking_read() -> None:
            entered.set()
            release.wait(timeout=15.0)

        async def _exercise_stuck() -> None:
            srv._close_drain_timeout_sec = 0.35
            bg_task = asyncio.create_task(srv._to_thread(stuck_blocking_read))
            deadline = time.monotonic() + 3.0
            while not entered.is_set() and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            self.assertTrue(entered.is_set(), "stuck_blocking_read did not start in executor")

            stderr_buf = io.StringIO()
            t0 = time.monotonic()
            with mock.patch.object(_sys, "stderr", stderr_buf):
                await asyncio.wait_for(srv.close(), timeout=1.5)
            elapsed = time.monotonic() - t0
            bg_task.cancel()
            try:
                await bg_task
            except (asyncio.CancelledError, Exception):
                pass
            release.set()
            # Ensure stuck thread finishes cleanly before test exits
            await asyncio.sleep(0.05)

            self.assertLessEqual(elapsed, 1.2, f"Bounded close() took too long: {elapsed:.2f}s")
            err_txt = stderr_buf.getvalue()
            self.assertIn(
                "stuck_blocking_read",
                err_txt,
                f"close() drain timeout must log still-running call by function name to stderr, got: {err_txt!r}",
            )

        try:
            asyncio.run(_exercise_stuck())
        finally:
            release.set()

    def test_14_race_retry_skips_gc_vanishing_pidpath_recovers_and_noindex_not_indexed(self) -> None:
        """Reproducer for the `race_retry` + same-sweep GC overlap race and foreign `.noindex` pin paths.

        Verifies:
        (a) When any process hits `race_retry` on a sweep, GC is skipped so our surviving pin is NEVER unlinked.
        (b) When `path1` vanishes between `proc_pidpath` and `os.stat(path1)` while our pin is the ONLY surviving
            link, `pin_process` immediately retries `proc_pidpath`, resolves through our `pins.noindex` link via
            `os.scandir` (zero pin name lookups!), and keeps the pin (`pinned_count == 1`, `gc_removed == 0`).
        (c) A foreign `.noindex` pin path (e.g. another guard's `pins.noindex` during overlap) is NEVER stored
            into `pins-index.json` or treated as a normal program path.
        """
        prog = self._allowlisted_cli_path("race-target-bin")
        prog.write_bytes(b"binary-bytes")
        os.chmod(prog, 0o755)
        orig_ino = os.stat(prog).st_ino
        pdir = pins.ensure_pins_dir(self.state_dir)
        fake_coal = 990014
        pid = 48101

        # 1. Initial sweep pins `prog` into our `pins.noindex` and indexes its real normal path.
        r0 = pins.sweep_fleet_pins(
            state_dir=self.state_dir,
            target_coalitions={fake_coal},
            list_pids_fn=lambda: [pid],
            coalition_fn=lambda _p: fake_coal,
            pidpath_fn=lambda _p: (str(prog), 0),
            handle_ghost_backstop=False,
        )
        self.assertEqual(r0["pinned_count"], 1)
        self.assertIn(orig_ino, pins.scan_pins(pdir))
        our_pin_path = str(pdir / f"{orig_ino}-agy-race-target-bin")

        # Delete the original binary so OUR pin in `pdir` is the ONLY surviving link!
        os.unlink(prog)
        with self.assertRaises(FileNotFoundError):
            os.stat(prog)

        # 2. Overlap reproducer (b): `proc_pidpath` returns the vanished path FIRST (simulating unlink in the
        #    sub-ms window between `proc_pidpath` and `os.stat`), then on immediate retry resolves to our pin!
        calls = {"n": 0}

        def _vanish_then_pin(_p: int) -> tuple[str | None, int]:
            calls["n"] += 1
            if calls["n"] == 1:
                return str(prog), 0
            return our_pin_path, 0

        with self._forbid_pin_name_lookups(pdir):
            r_rec = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: [pid],
                coalition_fn=lambda _p: fake_coal,
                pidpath_fn=_vanish_then_pin,
                handle_ghost_backstop=False,
            )
        self.assertEqual(r_rec["pinned_count"], 1, f"Immediate retry should recover via our surviving pin: {r_rec}")
        self.assertEqual(r_rec["gc_removed"], 0)
        self.assertIn(orig_ino, pins.scan_pins(pdir), "Our sole surviving pin MUST survive vanishing pidpath race")

        # 3. Pure `race_retry` reproducer (a): even when the retry ALSO sees a vanished path (`race_retry`),
        #    GC MUST skip that sweep so our surviving pin is NEVER unlinked!
        with self._forbid_pin_name_lookups(pdir):
            r_race = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: [pid],
                coalition_fn=lambda _p: fake_coal,
                pidpath_fn=lambda _p: (str(prog), 0),  # vanished before stat on both tries -> race_retry
                handle_ghost_backstop=False,
            )
        self.assertEqual(r_race.get("race_retry_count"), 1, f"Expected race_retry_count=1: {r_race}")
        self.assertEqual(r_race["gc_removed"], 0, f"GC MUST skip when any process hits race_retry: {r_race}")
        self.assertIn(orig_ino, pins.scan_pins(pdir), "Surviving pin MUST NOT be unlinked by GC during race_retry")

        # 4. Foreign `.noindex` pin path (c): if `proc_pidpath` reports another guard's `.noindex` pin,
        #    `sweep_fleet_pins` keeps `pinned_count == 1` and NEVER stores that `.noindex` path in `pins-index.json`.
        foreign_dir = self.root / "other-guard" / "pins.noindex"
        foreign_dir.mkdir(parents=True, exist_ok=True)
        foreign_pin = foreign_dir / f"{orig_ino}-agy-race-target-bin"
        os.link(our_pin_path, foreign_pin)
        # Clear pins-index.json first to prove sweep will NOT store the foreign `.noindex` path
        pins.pins_index_path(self.state_dir).write_text("{}", encoding="utf-8")

        with self._forbid_pin_name_lookups(pdir):
            r_for = pins.sweep_fleet_pins(
                state_dir=self.state_dir,
                target_coalitions={fake_coal},
                list_pids_fn=lambda: [pid],
                coalition_fn=lambda _p: fake_coal,
                pidpath_fn=lambda _p: (str(foreign_pin), 0),
                handle_ghost_backstop=False,
            )
        self.assertEqual(r_for["pinned_count"], 1)
        idx_after = pins.read_pins_index(self.state_dir)
        self.assertNotIn(str(orig_ino), idx_after, f"Foreign .noindex path must never enter pins-index.json: {idx_after}")
        # Even if manually written to pins-index.json, read_pins_index filters out any `.noindex/` path!
        pins.pins_index_path(self.state_dir).write_text(
            json.dumps({str(orig_ino): str(foreign_pin)}), encoding="utf-8"
        )
        self.assertEqual(pins.read_pins_index(self.state_dir), {})


if __name__ == "__main__":
    unittest.main()
