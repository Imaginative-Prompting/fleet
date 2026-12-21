"""Tests for scoped-limit footer false-positive protections (quoted/watchdog prose, resumed sessions, fresh cachedUsage)."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock


class ScopedLimitFalsePositiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._orig_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = str(self.root / "state")

    def tearDown(self) -> None:
        if self._orig_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._orig_state
        self._tmp.cleanup()

    def test_01_parser_accepts_genuine_banners_and_rejects_quoted_or_watchdog_text(self) -> None:
        from fleetd import usage

        # Real standalone Claude Code banners MUST still parse
        genuine = [
            ("You've used 99% of your Fable limit · resets Nov 23 at 3pm", 99.0, False),
            ("You've hit your Fable limit · resets 10pm (America/New_York)", 100.0, True),
            ("  ⎿ \xa0You've hit your Fable limit · resets 10pm (America/New_York). /model to switch models.", 100.0, True),
        ]
        for txt, expected_pct, expected_hit in genuine:
            obs = usage.parse_claude_scoped_limit_text(txt)
            self.assertEqual(len(obs), 1, f"expected match for: {txt!r}")
            self.assertEqual(obs[0]["name"], "Fable")
            self.assertEqual(obs[0]["percent"], expected_pct)
            self.assertEqual(obs[0]["hit"], expected_hit)

        # Watchdog alerts, peer messages, and quoted prose MUST be ignored
        false_positives = [
            'Watchdog QUOTA-LIMITED: lead-agent (claude-3/claude-opus-5-5) — You\'ve hit your Fable limit · resets 10pm (America/New_York).',
            'jam6-a-claude-1 (claude-3/claude-fable-5-2) —You\'ve hit your Fable limit · resets 10pm (America/New_York)',
            'That came from MY screen quoting claude-3\'s real limit text ("You\'ve hit your Fable limit · resets 10pm").',
            "Saw `You've used 99% of your Fable limit · resets 10pm` on another account.",
            "[Message from quota-agent]: You've hit your Fable limit · resets 10pm",
            "From lead-agent: You've hit your Fable limit · resets 10pm",
            "Note: 'You've hit your Fable limit · resets 10pm' was seen on claude-3",
        ]
        for txt in false_positives:
            obs = usage.parse_claude_scoped_limit_text(txt)
            self.assertEqual(obs, [], f"expected NO match for: {txt!r}, got {obs}")

    def test_02_working_or_resumed_session_with_old_scrollback_does_not_poison_new_account(self) -> None:
        from fleetd import watchdog

        t0 = 1_800_000_000.0
        # Simulate jam6-b-claude-2 moved from claude-3 -> claude-4:
        # 1) Old limit banner buried in startup replay >2500 chars back
        old_replay = "  ⎿ \xa0You've hit your Fable limit · resets 10pm (America/New_York). /model to switch models." + ("x" * 4000)
        # 2) Even if inside last 2500 chars, session is actively `working` on claude-4!
        recent_replay = "  ⎿ \xa0You've hit your Fable limit · resets 10pm (America/New_York)."
        sessions = [
            {
                "name": "jam6-a-claude-2",
                "cli": "claude",
                "account": "claude-4",
                "state": "idle",
                "last_active_at": t0,
                "last_snippet": "Tools: Bash",
            },
            {
                "name": "jam6-b-claude-2",
                "cli": "claude",
                "account": "claude-4",
                "state": "working",
                "last_active_at": t0,
                "last_snippet": "Tools: Write",
            },
            {
                "name": "quota-agent",
                "cli": "claude",
                "account": "claude-2",
                "state": "working",
                "last_active_at": t0,
                "last_snippet": "Tools: Bash",
            },
        ]
        peek_map = {
            "jam6-a-claude-2": [old_replay],
            "jam6-b-claude-2": [recent_replay],
            "quota-agent": [
                "Watchdog QUOTA-LIMITED: lead-agent (claude-3/claude-opus-5-5) — You've hit your Fable limit · resets 10pm (America/New_York)."
            ],
        }
        with mock.patch("fleetd.watchdog.cached_scoped_limit_for_account", return_value=None):
            obs = watchdog.harvest_scoped_limits_from_sessions(
                sessions,
                now=t0,
                peek_fn=lambda n: peek_map.get(n, []),
            )
        self.assertEqual(obs, [])

    def test_03_fresh_cached_usage_beats_disagreeing_session_footer_while_stale_cache_is_overridden(self) -> None:
        from fleetd import usage

        t0 = 1_800_000_000.0
        fake_cfg = self.root / "claude-4-cfg"
        fake_cfg.mkdir(parents=True, exist_ok=True)
        # Fresh cachedUsage fetched 2 minutes ago says Fable 22%
        (fake_cfg / ".claude.json").write_text(
            json.dumps(
                {
                    "oauthAccount": {"emailAddress": "test@example.com"},
                    "cachedUsageUtilization": {
                        "fetchedAtMs": int((t0 - 120) * 1000),
                        "utilization": {
                            "seven_day": {"utilization": 13},
                            "limits": [
                                {
                                    "kind": "weekly_scoped",
                                    "percent": 22,
                                    "scope": {"model": {"display_name": "Fable"}},
                                }
                            ],
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        # Poisoned session-footer observation at t0 claiming 100%
        usage.record_scoped_limit_observation(
            "claude-4", "Fable", 100.0, reset_text="10pm", observed_at=t0, session="jam6-b-claude-2", source="session-footer"
        )
        u = usage._claude_usage(
            {"id": "claude-4", "label": "Claude 4", "cli": "claude", "config_dir": str(fake_cfg), "enabled": True},
            force_refresh=True,
        )
        fable = next(x for x in u["scoped_limits"] if x["name"].lower() == "fable")
        self.assertEqual(fable["percent"], 22)
        self.assertEqual(fable["source"], "cachedUsage")

        # Now make cachedUsage STALE (2 hours old, 79%) — genuine session-footer 99% SHOULD override it
        (fake_cfg / ".claude.json").write_text(
            json.dumps(
                {
                    "oauthAccount": {"emailAddress": "test@example.com"},
                    "cachedUsageUtilization": {
                        "fetchedAtMs": int((t0 - 7200) * 1000),
                        "utilization": {
                            "seven_day": {"utilization": 70},
                            "limits": [
                                {
                                    "kind": "weekly_scoped",
                                    "percent": 79,
                                    "scope": {"model": {"display_name": "Fable"}},
                                }
                            ],
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        usage.record_scoped_limit_observation(
            "claude-4", "Fable", 99.0, reset_text="10pm", observed_at=t0 + 120, session="lead-agent", source="session-footer"
        )
        u2 = usage._claude_usage(
            {"id": "claude-4", "label": "Claude 4", "cli": "claude", "config_dir": str(fake_cfg), "enabled": True},
            force_refresh=True,
        )
        fable2 = next(x for x in u2["scoped_limits"] if x["name"].lower() == "fable")
        self.assertEqual(fable2["percent"], 99.0)
        self.assertEqual(fable2["source"], "session-footer")

    def test_04_watchdog_suppresses_alert_when_fresh_cached_usage_disagrees(self) -> None:
        from fleetd import watchdog

        t0 = 1_800_000_000.0
        sent: list[tuple[str, str]] = []
        sessions = [
            {
                "name": "jam6-a-claude-2",
                "cli": "claude",
                "account": "claude-4",
                "state": "idle",
                "last_active_at": t0,
                "last_snippet": "You've hit your Fable limit · resets 10pm (America/New_York).",
            }
        ]
        fresh_cache = {"name": "Fable", "percent": 22.0, "updated_at": t0 - 120.0, "source": "cachedUsage"}
        with mock.patch("fleetd.watchdog.cached_scoped_limit_for_account", return_value=fresh_cache):
            obs = watchdog.harvest_scoped_limits_from_sessions(sessions, now=t0, peek_fn=lambda _n: [])
        self.assertEqual(obs, [])
        self.assertEqual(sent, [])

    def test_05_pty_host_resume_launch_ignores_replayed_limit_banner_until_live_input(self) -> None:
        from fleetd import pty_host, usage

        host = pty_host.PtyHost(
            name="jam6-b-claude-2",
            cli="claude",
            account="claude-4",
            role="worker",
            cwd=str(self.root),
            cmd=["claude", "--resume", "abc-123"],
        )
        with mock.patch("fleetd.usage.cached_scoped_limit_for_account", return_value=None):
            # Immediately during startup replay (no input sent yet): MUST be ignored
            host._maybe_record_claude_limit("  ⎿ \xa0You've hit your Fable limit · resets 10pm (America/New_York).")
            scoped_file = usage._usage_dir() / "claude-4-scoped.json"
            self.assertFalse(scoped_file.exists())

            # After real input has been submitted on the new account: genuine hit MUST record
            host.last_input_at = time.time() + 1.0
            host._maybe_record_claude_limit("  ⎿ \xa0You've hit your Fable limit · resets 10pm (America/New_York).")
            self.assertTrue(scoped_file.exists())
            data = json.loads(scoped_file.read_text(encoding="utf-8"))
            self.assertEqual(data["scopes"]["fable"]["percent"], 100.0)

    def test_06_quota_limit_stall_alerts_once_even_when_messages_bounce_and_advance_ts(self) -> None:
        from fleetd import watchdog

        t0 = 1_800_000_000.0
        sent: list[tuple[str, str]] = []
        base_sess = {
            "name": "lead-agent",
            "cli": "claude",
            "account": "claude-3",
            "model": "claude-opus-5-5",
            "state": "idle+bg",
            "last_active_at": t0,
            "last_snippet": "You've hit your Fable limit · resets 10pm (America/New_York). /model to switch models.",
        }
        with mock.patch("fleetd.watchdog.cached_scoped_limit_for_account", return_value=None):
            # Tick 1: initial stall alerts fleet-usage once
            watchdog.run_watchdog_tick(
                now=t0 + 5.0,
                sessions=[base_sess],
                briefs=[],
                team_specs=[],
                lock_globs=[],
                enable_auto_probe=False,
                peek_fn=lambda _n: [],
                send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
                brief_fn=lambda **kw: {"ok": True},
            )
            stall_msgs = [m for to, m in sent if to == "fleet-usage" and "lead-agent (" in m]
            self.assertEqual(len(stall_msgs), 1)

            # Tick 2: incoming message briefly flickers state to working, still same limit snippet -> does NOT clear dedup
            watchdog.run_watchdog_tick(
                now=t0 + 25.0,
                sessions=[{**base_sess, "state": "working", "last_active_at": t0 + 25.0}],
                briefs=[],
                team_specs=[],
                lock_globs=[],
                enable_auto_probe=False,
                peek_fn=lambda _n: [],
                send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
                brief_fn=lambda **kw: {"ok": True},
            )

            # Tick 3: bounces off the SAME limit wall, advancing last_active_at by 60s -> MUST NOT re-alert!
            watchdog.run_watchdog_tick(
                now=t0 + 65.0,
                sessions=[{**base_sess, "state": "idle+bg", "last_active_at": t0 + 60.0}],
                briefs=[],
                team_specs=[],
                lock_globs=[],
                enable_auto_probe=False,
                peek_fn=lambda _n: [],
                send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
                brief_fn=lambda **kw: {"ok": True},
            )
            stall_msgs_after = [m for to, m in sent if to == "fleet-usage" and "lead-agent (" in m]
            self.assertEqual(len(stall_msgs_after), 1)

            # Tick 4: session genuinely recovers (snippet no longer a limit error) -> clears dedup
            watchdog.run_watchdog_tick(
                now=t0 + 120.0,
                sessions=[{**base_sess, "state": "idle+bg", "last_active_at": t0 + 115.0, "last_snippet": "All done."}],
                briefs=[],
                team_specs=[],
                lock_globs=[],
                enable_auto_probe=False,
                peek_fn=lambda _n: [],
                send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
                brief_fn=lambda **kw: {"ok": True},
            )

            # Tick 5: later hits a fresh limit episode -> alerts fresh once!
            watchdog.run_watchdog_tick(
                now=t0 + 200.0,
                sessions=[{**base_sess, "state": "idle+bg", "last_active_at": t0 + 195.0}],
                briefs=[],
                team_specs=[],
                lock_globs=[],
                enable_auto_probe=False,
                peek_fn=lambda _n: [],
                send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
                brief_fn=lambda **kw: {"ok": True},
            )
            stall_msgs_final = [m for to, m in sent if to == "fleet-usage" and "lead-agent (" in m]
            self.assertEqual(len(stall_msgs_final), 2)

    def test_07_reset_text_strips_tui_garbage_and_quota_alerts_never_flipflop(self) -> None:
        from fleetd import usage, watchdog

        # Trailing double-spaced TUI columns must NOT leak into reset_text
        obs = usage.parse_claude_scoped_limit_text(
            "  ⎿ \xa0You've hit your Fable limit · resets 10pm   lead-agent one fleet_send line: what"
        )
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0]["reset_text"], "10pm")

        # Two sessions on same account with slightly different reset formatting must NOT flip-flop spam
        t0 = 1_800_000_000.0
        sent: list[tuple[str, str]] = []
        sessions = [
            {"name": "sess-a", "cli": "claude", "account": "claude-3", "state": "idle", "last_active_at": t0, "last_snippet": "Ready."},
            {"name": "sess-b", "cli": "claude", "account": "claude-3", "state": "idle", "last_active_at": t0, "last_snippet": "Ready."},
        ]
        peeks = {
            "sess-a": ["You've used 99% of your Fable limit · resets 10pm"],
            "sess-b": ["You've used 99% of your Fable limit · resets Nov 27 at 10pm"],
        }
        with mock.patch("fleetd.watchdog.cached_scoped_limit_for_account", return_value=None):
            for dt in (0.0, 30.0, 60.0):
                watchdog.run_watchdog_tick(
                    now=t0 + dt,
                    sessions=sessions,
                    briefs=[],
                    team_specs=[],
                    lock_globs=[],
                    enable_auto_probe=False,
                    peek_fn=lambda n: peeks.get(n, []),
                    send_fn=lambda to, msg, sender="", interrupt=False: (sent.append((to, msg)) or {"ok": True}),
                    brief_fn=lambda **kw: {"ok": True},
                )
        early_msgs = [m for to, m in sent if to == "fleet-usage" and "claude-3 Fable at 99%" in m]
        self.assertEqual(len(early_msgs), 1)

    def test_08_bare_rate_limit_in_prose_never_triggers_quota_stall(self) -> None:
        from fleetd import watchdog

        prose_samples = [
            "the chat's rate limit spreads over several minutes",
            "Added a per-user rate limit on POST /api/chat (20 req/min).",
            "If the endpoint returns HTTP 429 or rate limit exceeded, the client retries with backoff.",
            "We tested quota exceeded handling in our unit tests.",
        ]
        for txt in prose_samples:
            self.assertIsNone(watchdog.detect_quota_limit_stall(txt), f"False positive on prose: {txt}")
            self.assertFalse(watchdog.is_quota_limited_snippet(txt), f"False positive on snippet: {txt}")

        genuine_samples = [
            "You've hit your Fable limit · resets Nov 23 at 3pm",
            "Usage limit reached — resets at 10pm",
            "API Error: 429 {\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\",\"message\":\"Rate limit exceeded\"}}",
            "Error: Rate limit exceeded",
            "HTTP 429 Too Many Requests",
            "Quota exceeded for model claude-opus-5-5",
        ]
        for txt in genuine_samples:
            self.assertIsNotNone(watchdog.detect_quota_limit_stall(txt), f"Missed genuine limit: {txt}")
            self.assertTrue(watchdog.is_quota_limited_snippet(txt), f"Missed genuine snippet: {txt}")

        # Normal Claude JSONL assistant turn (isApiErrorMessage=False) suppresses any stray match
        with tempfile.TemporaryDirectory() as td:
            jsonl = Path(td) / "demo-server.jsonl"
            jsonl.write_text(
                json.dumps(
                    {
                        "type": "assistant",
                        "isApiErrorMessage": False,
                        "message": {
                            "content": [
                                {"type": "text", "text": "HTTP 429 Too Many Requests\nHandled in the chat worker."}
                            ]
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            sess = {
                "name": "demo-server",
                "cli": "claude",
                "account": "claude-3",
                "state": "idle",
                "last_active_at": 1_800_000_000.0,
                "last_snippet": "HTTP 429 Too Many Requests",
            }
            with mock.patch("fleetd.messaging._claude_transcript_path", return_value=jsonl):
                ev = watchdog.evaluate_watchdog([sess], [], watchdog.load_watchdog_state(), now=1_800_000_010.0)
            self.assertEqual(ev["limit_stalls_due"], [])


if __name__ == "__main__":
    unittest.main()
