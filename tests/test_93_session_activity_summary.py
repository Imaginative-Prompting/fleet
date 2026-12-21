"""Tests for plain-English session activity line extraction (Item 2)."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import json
import os
import tempfile
import unittest
from pathlib import Path

from fleetd import messaging


class TestSessionActivityLine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        messaging._ACTIVITY_CACHE.clear()
        if hasattr(messaging, "_LAST_GOOD_ACTIVITY"):
            messaging._LAST_GOOD_ACTIVITY.clear()

    def tearDown(self) -> None:
        if self._old_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._old_state
        self._tmp.cleanup()

    def test_codex_skips_raw_tool_calls_and_incoming_messages(self) -> None:
        rollout = Path(self._tmp.name) / "rollout-codex.jsonl"
        lines = [
            json.dumps({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "You are demo-director, opened by lead-agent. Read /Users/demo/foo.md"}],
                },
            }),
            json.dumps({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "The camera clipped the corner of the quay office at frame 5743. Moving the building back 40 cm now."}],
                },
            }),
            json.dumps({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "[Message from amv-flo]: Clean at 241, fitting the elbow next."}],
                },
            }),
            json.dumps({
                "type": "response_item",
                "payload": {
                    "type": "function_call",
                    "name": "exec",
                    "arguments": json.dumps({"cmd": "await eval(load('sh'))('sed -n 1,40p layout15/stand.mjs')"}),
                },
            }),
        ]
        rollout.write_text("\n".join(lines) + "\n", encoding="utf-8")
        sess = {"name": "demo-director", "cli": "codex", "state": "working", "transcript_path": str(rollout)}
        snippet, _, _ = messaging._session_activity_summary(sess)
        self.assertNotIn("Tools:", snippet)
        self.assertNotIn("await eval", snippet)
        self.assertNotIn("Message from amv-flo", snippet)
        self.assertIn("quay office at frame 5743", snippet)

    def test_codex_scans_past_large_tool_output_tail(self) -> None:
        rollout = Path(self._tmp.name) / "rollout-large.jsonl"
        lines = [
            json.dumps({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "Checking all six exhibit frames after rebuilding the shadow pass."}],
                },
            }),
        ]
        # Append ~400 KB of tool call outputs (bigger than old 128 KB window)
        blob = "x" * 80_000
        for i in range(5):
            lines.append(json.dumps({
                "type": "response_item",
                "payload": {"type": "function_call_output", "call_id": f"c{i}", "output": blob},
            }))
        lines.append(json.dumps({
            "type": "response_item",
            "payload": {"type": "function_call", "name": "wait", "arguments": '{"ms": 500}'},
        }))
        rollout.write_text("\n".join(lines) + "\n", encoding="utf-8")
        sess = {"name": "amv-borough", "cli": "codex", "state": "working", "transcript_path": str(rollout)}
        snippet, _, _ = messaging._session_activity_summary(sess)
        self.assertNotIn("Tools:", snippet)
        self.assertIn("rebuilding the shadow pass", snippet)

    def test_claude_skips_bash_tools_and_garbled_pty_spinner_fallback(self) -> None:
        cfg_dir = Path(self._tmp.name) / "claude-cfg"
        cwd = "/tmp/demo-proj"
        slug = cwd.replace("/", "-")
        tpath = cfg_dir / "projects" / slug / "sess-123.jsonl"
        tpath.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            json.dumps({
                "type": "assistant",
                "message": {"content": [{"type": "text", "text": "Writing the scene book for the demo film now."}]},
            }),
        ]
        # Push >100 KB of Bash tool calls + tool results after the spoken text
        big_out = "z" * 40_000
        for i in range(4):
            lines.append(json.dumps({
                "type": "assistant",
                "message": {"content": [{"type": "tool_use", "id": f"t{i}", "name": "Bash", "input": {"command": "ls"}}]},
            }))
            lines.append(json.dumps({
                "type": "user",
                "message": {"content": [{"type": "tool_result", "tool_use_id": f"t{i}", "content": big_out}]},
            }))
        tpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
        sess = {
            "name": "po-films",
            "cli": "claude",
            "state": "working",
            "config_dir": str(cfg_dir),
            "cwd": cwd,
            "session_id": "sess-123",
        }
        garbled_pty = "✳✶9✻ ✽7✻✶✳✢50· Infusing… thought for 128s) running PreToolUse hooks… 0/2 · 21m 59s · ↓116.2k tokens)"
        snippet, _, _ = messaging._session_activity_summary(sess, fallback_line=garbled_pty)
        self.assertNotIn("Tools:", snippet)
        self.assertNotIn("PreToolUse", snippet)
        self.assertNotIn("✳", snippet)
        self.assertIn("scene book for the demo film", snippet)

    def test_agy_uses_in_progress_step_while_working_and_spoken_text_when_done(self) -> None:
        tpath = Path(self._tmp.name) / "agy-transcript.jsonl"
        lines = [
            json.dumps({
                "type": "USER_INPUT",
                "content": "<USER_REQUEST>\nYou are demo-feed, opened by lead-agent. Read /Users/demo/brief.md\n</USER_REQUEST>",
            }),
            json.dumps({
                "type": "PLANNER_RESPONSE",
                "content": "Finished auditing the feed contract.",
                "tool_calls": [],
            }),
            json.dumps({
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [
                    {
                        "name": "update_steps",
                        "args": {
                            "steps": [
                                {"title": "Audit feed contract", "status": "done"},
                                {"title": "Wire feed into home routes", "status": "in_progress"},
                            ]
                        },
                    },
                    {"name": "run_command", "args": {"CommandLine": "node test.mjs"}},
                ],
            }),
            json.dumps({
                "type": "USER_INPUT",
                "content": "[Message from core-worker]: Hey demo-feed, checking in.",
            }),
        ]
        tpath.write_text("\n".join(lines) + "\n", encoding="utf-8")

        # While working: prefer the newer in_progress step over older spoken text and never show tools or peer messages
        sess_working = {"name": "po-feed", "cli": "agy", "state": "working", "transcript_path": str(tpath)}
        snippet_w, _, _ = messaging._session_activity_summary(sess_working)
        self.assertEqual(snippet_w, "Wire feed into home routes")

        # Append final spoken reply after steps finish -> spoken reply wins
        with open(tpath, "a", encoding="utf-8") as f:
            f.write(
                json.dumps({
                    "type": "PLANNER_RESPONSE",
                    "content": "Wired the feed route and all 14 checks are passing.",
                    "tool_calls": [],
                })
                + "\n"
            )
        messaging._ACTIVITY_CACHE.clear()
        sess_idle = {"name": "po-feed", "cli": "agy", "state": "idle+bg", "transcript_path": str(tpath)}
        snippet_i, _, _ = messaging._session_activity_summary(sess_idle)
        self.assertEqual(snippet_i, "Wired the feed route and all 14 checks are passing.")

    def test_markdown_and_tailnet_url_sanitization_and_boilerplate_rejection(self) -> None:
        # Strips markdown links + private *.ts.net URLs
        cleaned_link = messaging._clean_activity_line(
            "[**Open One Tap**](https://host.tail00000.ts.net:8479/tap) In Safari, choose **Share → Add to Home Screen** once."
        )
        self.assertNotIn("ts.net", cleaned_link)
        self.assertNotIn("**", cleaned_link)
        self.assertNotIn("https://", cleaned_link)
        self.assertIn("Open One Tap", cleaned_link)
        self.assertIn("Share → Add to Home Screen", cleaned_link)

        # Stops before markdown tables and secondary headings
        self.assertEqual(
            messaging._clean_activity_line("Verified and sent to fs-lead. | Jam | Theme | Twist |\n|---|---|---|"),
            "Verified and sent to fs-lead.",
        )
        self.assertEqual(
            messaging._clean_activity_line("Deployed cleanly to production. ### Deployment Receipts - zero errors"),
            "Deployed cleanly to production.",
        )

        # Rejects pasted brief boilerplate, raw tool calls, and garbled PTY spinners
        self.assertEqual(
            messaging._clean_activity_line("You are core-worker, opened by lead-agent. Read /Users/demo/brief.md"),
            "",
        )
        self.assertEqual(messaging._clean_activity_line("Tools: Bash"), "")
        self.assertEqual(
            messaging._clean_activity_line("A cancelled tool call followed by a Fleet message was the sender's interrupt, not the owner"),
            "",
        )
        self.assertEqual(
            messaging.activity_summary("Tools: Bash"),
            "",
        )
        self.assertEqual(
            messaging.activity_summary("Writing the scene book now."),
            "Writing the scene book now.",
        )

        self.assertEqual(messaging._clean_activity_line("[Message from amv-flo]: Please wait"), "")
        self.assertEqual(
            messaging._clean_activity_line("✳✶9✻ ✽7✻ running PreToolUse hooks… 0/2 · 4m 10s · ↓ 41.1k tokens)"),
            "",
        )

        # Opening intro ending with colon pulls in first bullet instead of leaving trailing colon
        intro_bullets = messaging._clean_activity_line(
            "Stopped `lock-open v5` as instructed:\n\n- Cancelled background capture task and confirmed zero processes running."
        )
        self.assertIn("Stopped lock-open v5 as instructed:", intro_bullets)
        self.assertIn("Cancelled background capture task", intro_bullets)

        # Preserves genuine watchdog error/quota/auth lines
        self.assertEqual(
            messaging._clean_activity_line("API Error: 529 Overloaded"),
            "API Error: 529 Overloaded",
        )
        self.assertEqual(
            messaging._clean_activity_line("Not logged in · Please run /login"),
            "Not logged in · Please run /login",
        )
        self.assertEqual(
            messaging._clean_activity_line("You've hit your Fable limit · resets 10pm (America/New_York)."),
            "You've hit your Fable limit · resets 10pm (America/New_York).",
        )

    def test_brand_new_session_with_only_pasted_brief_uses_honest_fallback(self) -> None:
        tpath = Path(self._tmp.name) / "agy-brand-new.jsonl"
        tpath.write_text(
            json.dumps({
                "type": "USER_INPUT",
                "content": "<USER_REQUEST>\nYou are core-worker, opened by lead-agent in the release program. Read /Users/demo/brief.md and start.\n</USER_REQUEST>",
            })
            + "\n",
            encoding="utf-8",
        )
        sess = {"name": "core-worker", "cli": "agy", "state": "working", "transcript_path": str(tpath)}
        snippet, _, _ = messaging._session_activity_summary(sess)
        self.assertEqual(snippet, "Working on initial task")
        self.assertNotIn("You are core-worker", snippet)


if __name__ == "__main__":
    unittest.main()
