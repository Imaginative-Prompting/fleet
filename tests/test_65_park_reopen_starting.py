"""Test 65: park -> reopen SIGKILL grace escalation and stale `starting` marker auto-pruning."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import json
import os
import signal
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import fleetd.messaging as messaging
import fleetd.spawner as spawner


class TestParkReopenStartingFix(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self._old_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = self._td.name

    def tearDown(self) -> None:
        if self._old_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._old_state
        self._td.cleanup()

    def test_terminate_escalates_to_sigkill_and_clears_starting_marker(self) -> None:
        st_path = spawner._write_starting_marker(
            "demo-worker",
            cli="claude",
            account="claude-4",
            cwd="/tmp",
            role="director",
        )
        self.assertTrue(st_path.exists())

        sent_sigs: list[tuple[int, int]] = []
        alive_state = {55501: True, 55502: True}

        def fake_kill(pid: int, sig: int) -> None:
            sent_sigs.append((pid, sig))
            if sig == signal.SIGKILL:
                alive_state[pid] = False

        with mock.patch.object(spawner, "_pid_alive", side_effect=lambda p: alive_state.get(int(p), False)), \
             mock.patch.object(spawner.os, "kill", side_effect=fake_kill), \
             mock.patch.object(spawner, "close_tab_by_tty"):
            spawner._terminate_and_cleanup_session(
                {"host_pid": 55501, "child_pid": 55502, "tty": "/dev/ttys040"},
                "demo-worker",
                term_grace_sec=0.25,
                kill_wait_sec=0.3,
            )

        self.assertIn((55502, signal.SIGTERM), sent_sigs)
        self.assertIn((55501, signal.SIGTERM), sent_sigs)
        self.assertIn((55502, signal.SIGKILL), sent_sigs)
        self.assertIn((55501, signal.SIGKILL), sent_sigs)
        self.assertFalse(st_path.exists())

    def test_list_sessions_prunes_dead_pid_and_expired_starting_markers(self) -> None:
        st_dir = Path(self._td.name) / "starting"
        st_dir.mkdir(parents=True, exist_ok=True)

        # 1) Dead spawner PID marker -> pruned immediately
        dead_marker = st_dir / "dead-sess.json"
        dead_marker.write_text(
            json.dumps({
                "name": "dead-sess",
                "cli": "claude",
                "account": "claude-4",
                "cwd": "/tmp",
                "role": "director",
                "state": "starting",
                "started_at": time.time() - 5.0,
                "pid": 99999991,
            }),
            encoding="utf-8",
        )
        # 2) Expired (>90s) marker even with live PID -> pruned immediately
        old_marker = st_dir / "old-sess.json"
        old_marker.write_text(
            json.dumps({
                "name": "old-sess",
                "cli": "claude",
                "account": "claude-4",
                "cwd": "/tmp",
                "role": "director",
                "state": "starting",
                "started_at": time.time() - 120.0,
                "pid": os.getpid(),
            }),
            encoding="utf-8",
        )
        # 3) Fresh (<90s) marker with live PID -> kept
        fresh_marker = st_dir / "fresh-sess.json"
        fresh_marker.write_text(
            json.dumps({
                "name": "fresh-sess",
                "cli": "claude",
                "account": "claude-4",
                "cwd": "/tmp",
                "role": "director",
                "state": "starting",
                "started_at": time.time() - 5.0,
                "pid": os.getpid(),
            }),
            encoding="utf-8",
        )

        sessions = messaging.list_sessions()
        names = [s["name"] for s in sessions]
        self.assertNotIn("dead-sess", names)
        self.assertNotIn("old-sess", names)
        self.assertIn("fresh-sess", names)
        self.assertFalse(dead_marker.exists())
        self.assertFalse(old_marker.exists())
        self.assertTrue(fresh_marker.exists())


if __name__ == "__main__":
    unittest.main()
