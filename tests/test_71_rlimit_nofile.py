"""Tests for raising soft RLIMIT_NOFILE on fleetd startup above macOS launchd's 256 default."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import resource
import unittest
from unittest import mock


class RaiseNofileLimitTests(unittest.TestCase):
    def test_raises_from_launchd_256_default_with_infinite_hard_limit(self) -> None:
        from fleetd import server

        calls: list[tuple[int, int]] = []
        state = {"soft": 256, "hard": resource.RLIM_INFINITY}

        def fake_get(_which: int) -> tuple[int, int]:
            return (state["soft"], state["hard"])

        def fake_set(_which: int, lim: tuple[int, int]) -> None:
            calls.append(lim)
            state["soft"], state["hard"] = lim

        with mock.patch.object(resource, "getrlimit", side_effect=fake_get), mock.patch.object(
            resource, "setrlimit", side_effect=fake_set
        ):
            soft, hard = server.raise_nofile_limit(8192)
        self.assertEqual(soft, 8192)
        self.assertEqual(hard, resource.RLIM_INFINITY)
        self.assertEqual(calls, [(8192, resource.RLIM_INFINITY)])

    def test_falls_back_when_target_rejected_by_kernel(self) -> None:
        from fleetd import server

        state = {"soft": 256, "hard": resource.RLIM_INFINITY}

        def fake_get(_which: int) -> tuple[int, int]:
            return (state["soft"], state["hard"])

        def fake_set(_which: int, lim: tuple[int, int]) -> None:
            if lim[0] > 4096:
                raise ValueError("exceeds kern.maxfilesperproc")
            state["soft"], state["hard"] = lim

        with mock.patch.object(resource, "getrlimit", side_effect=fake_get), mock.patch.object(
            resource, "setrlimit", side_effect=fake_set
        ):
            soft, _ = server.raise_nofile_limit(8192)
        self.assertEqual(soft, 4096)

    def test_noop_when_already_above_target(self) -> None:
        from fleetd import server

        with mock.patch.object(resource, "getrlimit", return_value=(16384, resource.RLIM_INFINITY)), mock.patch.object(
            resource, "setrlimit"
        ) as m_set:
            soft, _ = server.raise_nofile_limit(8192)
        self.assertEqual(soft, 16384)
        m_set.assert_not_called()


if __name__ == "__main__":
    unittest.main()
