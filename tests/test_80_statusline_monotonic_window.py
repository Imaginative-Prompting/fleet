"""Tests for same-window monotonicity in Claude statusLine usage hook (prevents idle-session regressions)."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fleetd.statusline_hook import process_statusline


class TestStatuslineMonotonicWindow(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = self._tmp.name

    def tearDown(self) -> None:
        if self._old_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._old_state
        self._tmp.cleanup()

    def _payload(self, *, sid: str, model: str, seven_pct: float | None, seven_reset: float | None, five_pct: float | None = None, five_reset: float | None = None) -> str:
        rl: dict = {}
        if seven_pct is not None:
            rl["seven_day"] = {"used_percentage": seven_pct, "resets_at": seven_reset}
        if five_pct is not None:
            rl["five_hour"] = {"used_percentage": five_pct, "resets_at": five_reset}
        return json.dumps({
            "session_id": sid,
            "model": {"display_name": model},
            "workspace": {"current_dir": "/tmp/test"},
            "context_window": {"used_percentage": 40},
            "rate_limits": rl,
        })

    def test_idle_session_stale_lower_reading_rejected_in_same_window(self) -> None:
        now = 1_800_000_000.0
        reset = now + 400_000.0

        # Active session writes 42%
        rec1, _ = process_statusline(
            self._payload(sid="active-opus", model="Opus 5.5", seven_pct=42, seven_reset=reset),
            "claude-1",
            now=now,
        )
        self.assertEqual(rec1["seven_day_pct"], 42)

        # Idle session woken 17h later emits stale 22% for the exact same reset window
        rec2, line2 = process_statusline(
            self._payload(sid="idle-h2h", model="Sonnet 5.5", seven_pct=22, seven_reset=reset),
            "claude-1",
            now=now + 30.0,
        )
        self.assertEqual(rec2["seven_day_pct"], 42)
        self.assertEqual(rec2["session_id"], "active-opus")
        self.assertEqual(rec2["updated_at"], now)
        self.assertIn("7d 42%", line2)

        on_disk = json.loads((Path(self._tmp.name) / "usage" / "claude-1.json").read_text())
        self.assertEqual(on_disk["seven_day_pct"], 42)
        self.assertEqual(on_disk["session_id"], "active-opus")

    def test_higher_reading_accepted_and_window_rollover_resets_cleanly(self) -> None:
        now = 1_800_000_000.0
        reset = now + 400_000.0

        process_statusline(
            self._payload(sid="s1", model="Opus 5.5", seven_pct=42, seven_reset=reset),
            "claude-1",
            now=now,
        )
        rec_up, _ = process_statusline(
            self._payload(sid="s2", model="Opus 5.5", seven_pct=45, seven_reset=reset + 30),
            "claude-1",
            now=now + 60.0,
        )
        self.assertEqual(rec_up["seven_day_pct"], 45)
        self.assertEqual(rec_up["session_id"], "s2")

        # Next week's window: resets_at advances by 7 days -> lower % accepted immediately
        rec_new_win, _ = process_statusline(
            self._payload(sid="s3", model="Opus 5.5", seven_pct=1, seven_reset=reset + 7 * 86400),
            "claude-1",
            now=now + 120.0,
        )
        self.assertEqual(rec_new_win["seven_day_pct"], 1)
        self.assertEqual(rec_new_win["session_id"], "s3")

    def test_expired_window_accepts_lower_reading(self) -> None:
        now = 1_800_000_000.0
        old_reset = now - 60.0  # already elapsed

        process_statusline(
            self._payload(sid="s1", model="Opus 5.5", seven_pct=88, seven_reset=old_reset),
            "claude-3",
            now=now - 120.0,
        )
        rec, _ = process_statusline(
            self._payload(sid="s2", model="Opus 5.5", seven_pct=2, seven_reset=old_reset),
            "claude-3",
            now=now,
        )
        self.assertEqual(rec["seven_day_pct"], 2)


if __name__ == "__main__":
    unittest.main()
