"""Regression tests for AGY transient Keychain login splash auto-clearing in PtyHost."""

from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import unittest

from fleetd.pty_host import PtyHost


def _make_agy_host(name: str = "test-agy") -> PtyHost:
    return PtyHost(
        name=name,
        cli="agy",
        account="agy",
        role="worker",
        cwd="/tmp",
        cmd=["/Users/demo/.local/bin/agy"],
    )


class TestAgyLoginSplashAutoClear(unittest.TestCase):
    def test_transient_login_splash_clears_after_keychain_signin(self) -> None:
        host = _make_agy_host()
        # Chunk 1: transient ~20ms Keychain startup splash before auto-login completes
        host._ingest_output(
            b"\x1b[2J\x1b[HYou are currently not signed in.\r\nSelect login method:\r\n> Google\r\n"
        )
        self.assertEqual(host.blocked_dialog, "Antigravity login required")
        self.assertEqual(host.current_state(), "blocked:dialog")

        # Chunk 2: Keychain auto-login succeeds and renders the live signed-in prompt
        host._ingest_output(
            b"\x1b[2J\x1b[H\xe2\xa3\xb7  Signing in...\r\n"
            b"Antigravity CLI 1.5.26\r\n"
            b"user@example.com\r\n"
            b"? for shortcuts\t\tGemini 4 Neon (High)\r\n"
            b"Auto mode: edits & safe commands auto-approved (shift+tab to cycle)\r\n"
            b"  \xe2\x8e\xbf  Remote control on for this session.\r\n"
        )
        self.assertIsNone(host.blocked_dialog)
        self.assertNotEqual(host.current_state(), "blocked:dialog")
        self.assertEqual(host._dialog_buf, "")

    def test_single_chunk_splash_and_signin_does_not_latch(self) -> None:
        host = _make_agy_host()
        host._ingest_output(
            b"You are currently not signed in\r"
            b"Antigravity CLI 1.5.26\r\n"
            b"user@example.com\r\n"
            b"? for shortcutsauto \xc2\xb7 Gemini 4 Neon \xc2\xb7 high\r\n"
        )
        self.assertIsNone(host.blocked_dialog)
        self.assertEqual(host._dialog_buf, "")

    def test_real_login_screen_stays_blocked(self) -> None:
        host = _make_agy_host()
        host._ingest_output(
            b"\x1b[2J\x1b[HYou are currently not signed in.\r\n"
            b"Select login method:\r\n"
            b"1. Login with Google\r\n"
        )
        self.assertEqual(host.blocked_dialog, "Antigravity login required")
        self.assertEqual(host.current_state(), "blocked:dialog")

    def test_mid_session_logout_still_blocks(self) -> None:
        host = _make_agy_host()
        host._ingest_output(
            b"Antigravity CLI 1.5.26\r\n"
            b"user@example.com\r\n"
            b"? for shortcuts\tGemini 4 Neon (High)\r\n"
        )
        self.assertIsNone(host.blocked_dialog)

        # Later logout/auth expiry prints login prompt AFTER the earlier signed-in footer
        host._ingest_output(
            b"\r\nYou are currently not signed in.\r\n"
            b"Select login method:\r\n"
        )
        self.assertEqual(host.blocked_dialog, "Antigravity login required")
        self.assertEqual(host.current_state(), "blocked:dialog")

    def test_trust_dialog_after_login_splash_still_blocks(self) -> None:
        host = _make_agy_host()
        host._ingest_output(b"You are currently not signed in.\r\n")
        self.assertEqual(host.blocked_dialog, "Antigravity login required")

        host._ingest_output(
            b"Antigravity CLI 1.5.26\r\n"
            b"? for shortcuts\r\n"
            b"Do you trust the contents of this directory?\r\n"
        )
        self.assertEqual(host.blocked_dialog, "Do you trust the contents (Antigravity)")
        self.assertEqual(host.current_state(), "blocked:dialog")


if __name__ == "__main__":
    unittest.main()
