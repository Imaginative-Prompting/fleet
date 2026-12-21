"""The Agent Browser auto-hide switch (`fleet browser autohide on|off`), owner auto-hide toggle.

Over remote-desktop sessions the idle-timer hide and the drift re-hide kept taking the window away. With the switch
off, Fleet must never hide the window by itself; turning it back on restores both behaviors.
"""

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
import unittest
from pathlib import Path
from unittest import mock

from fleetd import agent_browser  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
PORT = 9333


class TestAutoHideSwitch(unittest.TestCase):
    """Triage (test bug / env leak): isolate FLEET_STATE_DIR in setUp/tearDown instead of at module import time."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-autohide-test-")
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = self._td.name
        agent_browser.set_auto_hide(True, port=PORT)
        agent_browser.set_auto_hide(True)

    def tearDown(self) -> None:
        if self._prev_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_state
        self._td.cleanup()

    def test_default_is_on(self) -> None:
        self.assertTrue(agent_browser.auto_hide_enabled(PORT))

    def test_off_skips_idle_timer_and_drift_guard_without_touching_the_window(self) -> None:
        with mock.patch.object(agent_browser, "_find_cft_pid_for_port", return_value=None):
            agent_browser.set_auto_hide(False, port=PORT, reason="test")
        self.assertFalse(agent_browser.auto_hide_enabled(PORT))
        # Visible window, visible mode, idle for ages: stays.
        agent_browser.write_json_atomic(
            agent_browser._agent_browser_state_path(PORT),
            {"mode": "visible", "shown_at": 1.0, "auto_hide_after_sec": 120.0},
            mode=0o600,
        )
        with mock.patch.object(agent_browser, "_jxa_cft_visibility") as jxa, mock.patch.object(
            agent_browser, "_find_cft_pid_for_port", return_value=4242
        ), mock.patch.object(agent_browser, "_is_pid_headless", return_value=False):
            r1 = agent_browser.maybe_auto_hide_agent_browser(port=PORT, now=10_000_000.0)
            r2 = agent_browser.enforce_hidden_if_needed(port=PORT)
        self.assertEqual(r1["action"], "auto_hide_off")
        self.assertEqual(r2["action"], "auto_hide_off")
        jxa.assert_not_called()

        # Hidden mode but the owner unhid it manually: only a status read, never a hide; mode becomes visible.
        agent_browser.write_json_atomic(
            agent_browser._agent_browser_state_path(PORT), {"mode": "hidden"}, mode=0o600
        )
        calls: list[str] = []

        def fake_jxa(pid: int, action: str) -> dict:
            calls.append(action)
            return {"ok": True, "is_hidden": False}

        with mock.patch.object(agent_browser, "_jxa_cft_visibility", side_effect=fake_jxa), mock.patch.object(
            agent_browser, "_find_cft_pid_for_port", return_value=4242
        ), mock.patch.object(agent_browser, "_is_pid_headless", return_value=False):
            r3 = agent_browser.maybe_auto_hide_agent_browser(port=PORT)
        self.assertEqual(r3["action"], "auto_hide_off_synced_visible")
        self.assertEqual(calls, ["status"])
        self.assertFalse(agent_browser.is_agent_browser_hidden(PORT))

    def test_on_again_restores_the_drift_guard(self) -> None:
        with mock.patch.object(agent_browser, "_find_cft_pid_for_port", return_value=None):
            agent_browser.set_auto_hide(False, port=PORT)
        agent_browser.set_auto_hide(True, port=PORT)
        self.assertTrue(agent_browser.auto_hide_enabled(PORT))
        agent_browser.write_json_atomic(
            agent_browser._agent_browser_state_path(PORT), {"mode": "hidden"}, mode=0o600
        )
        calls: list[str] = []

        def fake_jxa(pid: int, action: str) -> dict:
            calls.append(action)
            return {"ok": True, "is_hidden": action == "hide"}

        with mock.patch.object(agent_browser, "_jxa_cft_visibility", side_effect=fake_jxa), mock.patch.object(
            agent_browser, "_find_cft_pid_for_port", return_value=4242
        ), mock.patch.object(agent_browser, "_is_pid_headless", return_value=False):
            r = agent_browser.maybe_auto_hide_agent_browser(port=PORT)
        self.assertEqual(r["action"], "re_hidden_drift")
        self.assertEqual(calls, ["status", "hide"])

    def test_off_marks_an_already_visible_window_visible(self) -> None:
        agent_browser.write_json_atomic(
            agent_browser._agent_browser_state_path(PORT), {"mode": "hidden"}, mode=0o600
        )
        with mock.patch.object(
            agent_browser, "_jxa_cft_visibility", return_value={"ok": True, "is_hidden": False}
        ), mock.patch.object(agent_browser, "_find_cft_pid_for_port", return_value=4242), mock.patch.object(
            agent_browser, "_is_pid_headless", return_value=False
        ):
            agent_browser.set_auto_hide(False, port=PORT)
        st = agent_browser.read_json(agent_browser._agent_browser_state_path(PORT), {})
        self.assertEqual(st["mode"], "visible")
        self.assertFalse(agent_browser.is_agent_browser_hidden(PORT))

    def test_status_reports_the_switch(self) -> None:
        with mock.patch.object(agent_browser, "_cdp_get_json", return_value=None):
            self.assertTrue(agent_browser.agent_browser_status(port=PORT)["auto_hide"])
            with mock.patch.object(agent_browser, "_find_cft_pid_for_port", return_value=None):
                agent_browser.set_auto_hide(False, port=PORT)
            self.assertFalse(agent_browser.agent_browser_status(port=PORT)["auto_hide"])

    def test_cli_on_off_and_query(self) -> None:
        env = dict(os.environ, FLEET_STATE_DIR=self._td.name, PYTHONPATH=str(REPO))

        def run(*a: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [sys.executable, str(REPO / "bin" / "fleet"), "browser", "autohide", *a],
                env=env, capture_output=True, text=True, timeout=60,
            )

        off = run("off")
        self.assertEqual(off.returncode, 0, off.stderr)
        self.assertIn('"auto_hide": false', off.stdout)
        self.assertFalse(agent_browser.auto_hide_enabled())
        q = run()
        self.assertIn('"auto_hide": false', q.stdout)
        on = run("on")
        self.assertEqual(on.returncode, 0, on.stderr)
        self.assertTrue(agent_browser.auto_hide_enabled())
        bad = run("maybe")
        self.assertEqual(bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
