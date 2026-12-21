"""Verify raw_prompt / --raw-prompt skips standing Fleet rule injection across all spawn paths."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fleetd import mcp_server, spawner  # noqa: E402


class TestRawPromptSpawn(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self._old_sd = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = self._td.name

    def tearDown(self) -> None:
        if self._old_sd is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._old_sd
        self._td.cleanup()

    def test_spawn_session_raw_prompt_writes_exact_brief_with_no_standing_rules(self) -> None:
        from fleetd.config import get_or_create_auth_token

        tok = get_or_create_auth_token()
        exact = "Fix the broken hover state on the map legend."

        # Default (raw_prompt=False) appends INTERRUPT_ATTRIBUTION_RULE & BLOCKER_ESCALATION_RULE
        res_default = spawner.spawn_session(
            name="po-dry-default",
            cli="claude",
            account="claude-1",
            cwd=self._td.name,
            prompt=exact,
            dry_run=True,
            owner_token=tok,
        )
        m_def = re.search(r'cat ([^")]+)', res_default["command"])
        self.assertIsNotNone(m_def)
        default_text = Path(m_def.group(1).strip("'\"")).read_text(encoding="utf-8")
        self.assertIn(exact, default_text)
        self.assertIn(spawner.INTERRUPT_ATTRIBUTION_RULE, default_text)
        self.assertIn(spawner.BLOCKER_ESCALATION_RULE, default_text)

        # raw_prompt=True preserves exact text verbatim
        res_raw = spawner.spawn_session(
            name="po-dry-raw",
            cli="claude",
            account="claude-1",
            cwd=self._td.name,
            prompt=exact,
            dry_run=True,
            raw_prompt=True,
            owner_token=tok,
        )
        self.assertTrue(res_raw.get("raw_prompt"))
        m_raw = re.search(r'cat ([^")]+)', res_raw["command"])
        self.assertIsNotNone(m_raw)
        raw_text = Path(m_raw.group(1).strip("'\"")).read_text(encoding="utf-8")
        self.assertEqual(raw_text, exact)
        self.assertNotIn(spawner.INTERRUPT_ATTRIBUTION_RULE, raw_text)
        self.assertNotIn(spawner.BLOCKER_ESCALATION_RULE, raw_text)

    def test_spawn_headless_pty_respects_inject_rules_false(self) -> None:
        import threading
        from fleetd import seatd

        exact = "Open the Settings modal and tell me what looks off."
        captured_cmd: list[str] = []

        class _FakeProc:
            pid = 99999

            def poll(self):
                return 0

        def fake_popen(cmd, **kwargs):
            captured_cmd.extend(cmd)
            return _FakeProc()

        daemon = seatd.SeatDaemon(
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
            popen_fn=fake_popen,
        )
        daemon.start_listening()
        t = threading.Thread(target=daemon.serve_forever, daemon=True)
        t.start()
        try:
            spawner.spawn_headless_pty(
                name="po-dry-headless",
                cli="claude",
                account_id="claude-1",
                cwd=self._td.name,
                role="worker",
                prompt=exact,
                inject_rules=False,
            )
        finally:
            daemon.stop()
            t.join(timeout=3.0)
        self.assertIn(exact, captured_cmd)
        self.assertFalse(
            any(
                spawner.INTERRUPT_ATTRIBUTION_RULE in a or spawner.BLOCKER_ESCALATION_RULE in a
                for a in captured_cmd
            )
        )

    def test_mcp_fleet_spawn_schema_and_forwarding(self) -> None:
        tool = next(t for t in mcp_server.TOOLS if t["name"] == "fleet_spawn")
        self.assertIn("raw_prompt", tool["inputSchema"]["properties"])
        with mock.patch("fleetd.mcp_server.spawn_via_daemon_or_local", return_value={"ok": True}) as m_spawn:
            mcp_server.handle_tool_call(
                "fleet_spawn",
                {
                    "name": "po-dry-mcp",
                    "cli": "claude",
                    "cwd": self._td.name,
                    "prompt": "Just my sentence.",
                    "raw_prompt": True,
                },
            )
        self.assertTrue(m_spawn.call_args.kwargs.get("raw_prompt"))

    def test_cli_fleet_spawn_raw_prompt_dry_run(self) -> None:
        exact = "Can you inspect the timeline zoom behavior?"
        env = dict(os.environ, FLEET_STATE_DIR=self._td.name)
        fleet_bin = str(Path(__file__).resolve().parent.parent / "bin" / "fleet")
        r = subprocess.run(
            [
                fleet_bin,
                "spawn",
                "po-dry-cli",
                "--cli",
                "claude",
                "--account",
                "claude-1",
                "--cwd",
                self._td.name,
                "--prompt",
                exact,
                "--raw-prompt",
                "--dry-run",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r.returncode, 0, f"stderr={r.stderr}")
        out = json.loads(r.stdout)
        self.assertTrue(out.get("ok"))
        self.assertTrue(out.get("raw_prompt"))
        m = re.search(r'cat ([^")]+)', out["command"])
        self.assertIsNotNone(m)
        brief_text = Path(m.group(1).strip("'\"")).read_text(encoding="utf-8")
        self.assertEqual(brief_text, exact)


if __name__ == "__main__":
    unittest.main()
