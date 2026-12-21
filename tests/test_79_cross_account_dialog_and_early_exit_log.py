"""Tests for cross-account resume dialog detection, cursor-preserved Ink parsing, and headless early-exit logging."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fleetd.pty_host import PtyHost, strip_ansi_preserve_cursor_lines


class TestCrossAccountDialogAndEarlyExitLog(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_state_dir = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = self._tmp.name

    def tearDown(self) -> None:
        if self._old_state_dir is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._old_state_dir
        self._tmp.cleanup()

    def _make_host(self, name: str = "t-dialog") -> PtyHost:
        return PtyHost(
            name=name,
            cli="claude",
            account="claude-1",
            role="worker",
            cwd=self._tmp.name,
            cmd=["/bin/echo", "hi"],
        )

    def test_cross_account_ink_dialog_survives_cr_and_cursor_moves(self) -> None:
        host = self._make_host()
        # Simulate Ink redraw using CSI cursor moves + carriage returns that squash strip_ansi()
        chunk = (
            b"\x1b[2;1HThis session belongs to another account\r"
            b"\x1b[4;1HStarted as    claude4@example.com\r"
            b"\x1b[5;1HLogged in as  claude1@example.com\r"
            b"\x1b[7;1H> Exit Claude Code\r"
            b"\x1b[8;1H  Change login\r"
            b"\x1b[12;1HEnter to confirm \xc2\xb7 Esc to exit"
        )
        host._ingest_output(chunk)
        self.assertEqual(host.blocked_dialog, "Session belongs to another account")
        self.assertEqual(host.current_state(), "blocked:dialog")
        self.assertIn("This session belongs to another account", strip_ansi_preserve_cursor_lines(chunk.decode()))

    def test_generic_startup_confirm_dialog_only_fires_before_first_input(self) -> None:
        host = self._make_host("t-generic")
        # Even if only the footer survives a partial redraw, startup confirms block deferred prompt injection
        host._ingest_output(b"other text\rFilesnter to confirm \xc2\xb7 Esc to exit")
        self.assertIsNotNone(host.blocked_dialog)
        self.assertIn("Enter to confirm", host.blocked_dialog or "")

        # Simulate user input clearing dialog buffer and advancing last_input_at
        host.last_input_at = time.time() + 1.0
        with host.buf_lock:
            host._dialog_buf = ""
        host._ingest_output(b"Normal prompt ready\n")
        self.assertIsNone(host.blocked_dialog)

        # Post-input interactive menu with same footer must NOT false-positive
        host._ingest_output(b"Select option\rEnter to confirm \xc2\xb7 Esc to exit")
        self.assertIsNone(host.blocked_dialog)

    def test_headless_early_exit_writes_diagnostics_to_log(self) -> None:
        log_path = Path(self._tmp.name) / "pty-early-exit.log"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        env["FLEET_STATE_DIR"] = self._tmp.name
        cmd = [
            sys.executable,
            "-m",
            "fleetd.pty_host",
            "--name",
            "early-exit-test",
            "--cli",
            "claude",
            "--account",
            "claude-1",
            "--role",
            "worker",
            "--cwd",
            self._tmp.name,
            "--",
            sys.executable,
            "-c",
            "import sys; print('Resume this session with: claude --resume abc'); sys.exit(0)",
        ]
        with open(log_path, "wb") as lf:
            proc = subprocess.Popen(
                cmd,
                cwd=self._tmp.name,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=lf,
                stderr=lf,
                start_new_session=True,
            )
            rc = proc.wait(timeout=10)
        self.assertEqual(rc, 0)
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        self.assertIn("[fleetd.pty_host]", log_text)
        self.assertIn("headless exit name=early-exit-test", log_text)
        self.assertIn("exit_code=0", log_text)
        self.assertIn("Resume this session with: claude --resume abc", log_text)


if __name__ == "__main__":
    unittest.main()
