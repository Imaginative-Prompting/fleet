"""Verify PtyHost and spawner strip inherited SSH markers so visible-tab AGY uses macOS Keychain."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fleetd import pty_host, spawner  # noqa: E402


class TestSshEnvStrip(unittest.TestCase):
    def test_build_pty_shell_command_unsets_ssh_markers(self) -> None:
        cmd = spawner.build_pty_shell_command(
            name="test-agy-ssh-strip",
            cli="agy",
            account_id="agy",
            cwd="/tmp",
            role="worker",
            model="gemini-4-neon-xhigh",
            remote_control=True,
        )
        self.assertIn("unset SSH_CLIENT SSH_CONNECTION SSH_TTY;", cmd)

    def test_pty_host_strips_ssh_session_vars_but_keeps_auth_sock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "env.txt"
            old_env = {k: os.environ.get(k) for k in ("SSH_CLIENT", "SSH_CONNECTION", "SSH_TTY", "SSH_AUTH_SOCK", "FLEET_STATE_DIR")}
            try:
                os.environ["SSH_CLIENT"] = "169.254.36.178"
                os.environ["SSH_CONNECTION"] = "169.254.36.178"
                os.environ["SSH_TTY"] = "/dev/ttys099"
                os.environ["SSH_AUTH_SOCK"] = "/tmp/fake-ssh-agent.sock"
                os.environ["FLEET_STATE_DIR"] = td

                script = (
                    "import os, json, pathlib; "
                    f"pathlib.Path({str(out_file)!r}).write_text(json.dumps({{"
                    "'SSH_CLIENT': os.environ.get('SSH_CLIENT'), "
                    "'SSH_CONNECTION': os.environ.get('SSH_CONNECTION'), "
                    "'SSH_TTY': os.environ.get('SSH_TTY'), "
                    "'SSH_AUTH_SOCK': os.environ.get('SSH_AUTH_SOCK')"
                    "}))"
                )
                host = pty_host.PtyHost(
                    name="ssh-strip-probe",
                    cli="agy",
                    account="agy",
                    role="worker",
                    cwd=td,
                    cmd=[sys.executable, "-c", script],
                )
                rc = host.run()
                self.assertEqual(rc, 0)
                import json

                seen = json.loads(out_file.read_text())
                self.assertIsNone(seen["SSH_CLIENT"])
                self.assertIsNone(seen["SSH_CONNECTION"])
                self.assertIsNone(seen["SSH_TTY"])
                self.assertEqual(seen["SSH_AUTH_SOCK"], "/tmp/fake-ssh-agent.sock")
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_agy_login_prompt_detected_as_blocking_dialog(self) -> None:
        sample = "Welcome to the Antigravity CLI. You are currently not signed in.\nSelect login method:\n> 1. Google OAuth"
        matched = [label for rx, label in pty_host.BLOCKING_DIALOG_PATTERNS if rx.search(sample)]
        self.assertTrue(matched, "Expected AGY login prompt to match BLOCKING_DIALOG_PATTERNS")

    def test_agy_login_splash_clears_when_keyring_auth_renders_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_sd = os.environ.get("FLEET_STATE_DIR")
            os.environ["FLEET_STATE_DIR"] = td
            try:
                host = pty_host.PtyHost("agy-splash", "agy", "agy", "worker", td, ["true"])
                host._ingest_output(b"Welcome to the Antigravity CLI. You are currently not signed in.\nSelect login method:\n")
                self.assertEqual(host.blocked_dialog, "Antigravity login required")
                # Simulate keyring auto-login completing and redrawing the ready prompt with no user input
                host._ingest_output(
                    (
                        "\n" * 16
                        + "> Auto mode: edits & safe commands auto-approved\n"
                        + "? for shortcuts auto · Gemini 4 Neon · xhigh (Google AI Ultra)\n"
                    ).encode("utf-8")
                )
                self.assertIsNone(host.blocked_dialog)
            finally:
                if old_sd is None:
                    os.environ.pop("FLEET_STATE_DIR", None)
                else:
                    os.environ["FLEET_STATE_DIR"] = old_sd


if __name__ == "__main__":
    unittest.main()
