"""Regression tests: reopen/park/spawn daemon HTTP calls must not double-run locally on timeout."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import os
import unittest
import urllib.error
from unittest.mock import patch

from fleetd import spawner


class TestReopenDaemonTimeout(unittest.TestCase):
    def test_01_reopen_uses_long_timeout_and_never_falls_back_on_read_timeout(self) -> None:
        seen_timeouts: list[float] = []

        def fake_urlopen(req, timeout=None):
            seen_timeouts.append(timeout)
            raise TimeoutError("timed out")

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FLEET_NO_DAEMON", None)
            with patch.object(spawner, "get_or_create_auth_token", return_value="tok"):
                with patch("urllib.request.urlopen", side_effect=fake_urlopen):
                    with patch.object(spawner, "reopen_session") as local_reopen:
                        res = spawner.reopen_via_daemon_or_local(
                            "loop4-claude-e", headless=True, prompt="continue"
                        )
        self.assertEqual(seen_timeouts, [120.0])
        local_reopen.assert_not_called()
        self.assertTrue(res["ok"])
        self.assertTrue(res["pending"])
        self.assertEqual(res["state"], "starting")
        self.assertEqual(res["name"], "loop4-claude-e")

    def test_02_reopen_never_falls_back_on_urlerror_wrapping_timeout(self) -> None:
        def fake_urlopen(req, timeout=None):
            raise urllib.error.URLError(TimeoutError("timed out"))

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FLEET_NO_DAEMON", None)
            with patch.object(spawner, "get_or_create_auth_token", return_value="tok"):
                with patch("urllib.request.urlopen", side_effect=fake_urlopen):
                    with patch.object(spawner, "reopen_session") as local_reopen:
                        res = spawner.reopen_via_daemon_or_local("satisfying-cut4", headless=True)
        local_reopen.assert_not_called()
        self.assertTrue(res["pending"])
        self.assertEqual(res["name"], "satisfying-cut4")

    def test_03_reopen_still_falls_back_when_daemon_refuses_connection(self) -> None:
        def fake_urlopen(req, timeout=None):
            raise urllib.error.URLError(ConnectionRefusedError(61, "Connection refused"))

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FLEET_NO_DAEMON", None)
            with patch.object(spawner, "get_or_create_auth_token", return_value="tok"):
                with patch("urllib.request.urlopen", side_effect=fake_urlopen):
                    with patch.object(spawner, "reopen_session", return_value={"ok": True, "local": True}) as local_reopen:
                        res = spawner.reopen_via_daemon_or_local("loop4-claude-e", headless=True)
        local_reopen.assert_called_once()
        self.assertTrue(res["local"])

    def test_04_park_and_spawn_do_not_fall_back_on_timeout(self) -> None:
        def fake_urlopen(req, timeout=None):
            raise urllib.error.URLError(TimeoutError("timed out"))

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FLEET_NO_DAEMON", None)
            with patch.object(spawner, "get_or_create_auth_token", return_value="tok"):
                with patch("urllib.request.urlopen", side_effect=fake_urlopen):
                    with patch.object(spawner, "park_session") as local_park:
                        park_res = spawner.park_via_daemon_or_local("loop4-claude-e")
                    with patch.object(spawner, "spawn_session") as local_spawn:
                        spawn_res = spawner.spawn_via_daemon_or_local(name="loop4-claude-e", cwd="/tmp")
        local_park.assert_not_called()
        local_spawn.assert_not_called()
        self.assertTrue(park_res["pending"])
        self.assertTrue(spawn_res["pending"])


if __name__ == "__main__":
    unittest.main()
