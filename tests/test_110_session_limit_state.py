"""Failing-first tests for per-session `limit` state payload ({account, kind, resets_at, reset_text, since})."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fleetd import mcp_server, projects, server, watchdog


class TestSessionLimitState(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-session-limit-")
        self._prev_env = {
            k: os.environ.get(k)
            for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_NO_DAEMON")
        }
        os.environ["FLEET_STATE_DIR"] = self._td.name
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"

    def tearDown(self) -> None:
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._td.cleanup()

    def test_01_limit_snippets_set_structured_limit_field_without_new_polling(self) -> None:
        """5h, weekly, scoped-model, and HTTP 429 snippets set exact `{account, kind, resets_at, reset_text, since}`."""
        now = 1_800_000_000.0
        accounts = [
            {
                "id": "claude-2",
                "cli": "claude",
                "five_hour_pct": 100.0,
                "five_hour_resets_at": now + 3600.0,
                "seven_day_pct": 42.0,
                "seven_day_resets_at": now + 3 * 86400.0,
                "updated_at": now - 10.0,
            },
            {
                "id": "claude-3",
                "cli": "claude",
                "five_hour_pct": 35.0,
                "five_hour_resets_at": now + 7200.0,
                "seven_day_pct": 100.0,
                "seven_day_resets_at": now + 2 * 86400.0,
                "updated_at": now - 10.0,
            },
            {
                "id": "claude-4",
                "cli": "claude",
                "five_hour_pct": 50.0,
                "seven_day_pct": 60.0,
                "scoped_limits": [
                    {
                        "name": "Fable",
                        "percent": 100.0,
                        "resets_at": now + 10800.0,
                        "reset_text": "10pm (America/New_York)",
                    }
                ],
                "scoped_updated_at": now - 10.0,
                "updated_at": now - 10.0,
            },
            {
                "id": "codex",
                "cli": "codex",
                "five_hour_pct": 40.0,
                "updated_at": now - 10.0,
            },
        ]
        sessions = [
            {
                "name": "seat-5h",
                "cli": "claude",
                "account": "claude-2",
                "state": "idle",
                "last_active_at": now - 120.0,
                "last_snippet": "You've hit your limit · resets 5pm (America/New_York)",
            },
            {
                "name": "seat-week",
                "cli": "claude",
                "account": "claude-3",
                "state": "idle",
                "last_active_at": now - 180.0,
                "last_snippet": "You've hit your limit · resets Dec 22 at 3pm",
            },
            {
                "name": "seat-scoped",
                "cli": "claude",
                "account": "claude-4",
                "state": "idle",
                "last_active_at": now - 60.0,
                "last_snippet": "You've hit your Fable limit · resets 10pm (America/New_York). /model to switch models.",
            },
            {
                "name": "seat-429",
                "cli": "codex",
                "account": "codex",
                "state": "idle",
                "last_active_at": now - 30.0,
                "last_snippet": "API Error: 429 rate_limit_error: Too many requests",
            },
            {
                "name": "seat-ok",
                "cli": "claude",
                "account": "claude-2",
                "state": "idle",
                "last_active_at": now - 30.0,
                "last_snippet": "All unit tests pass cleanly.",
            },
        ]

        watchdog.annotate_sessions_with_watchdog(sessions, [], now=now, accounts=accounts)
        by_name = {s["name"]: s for s in sessions}

        # 5h limit inferred from account usage + snippet
        lim_5h = by_name["seat-5h"]["limit"]
        self.assertIsInstance(lim_5h, dict)
        self.assertEqual(set(lim_5h.keys()), {"account", "kind", "resets_at", "reset_text", "since"})
        self.assertEqual(lim_5h["account"], "claude-2")
        self.assertEqual(lim_5h["kind"], "5h")
        self.assertEqual(lim_5h["resets_at"], now + 3600.0)
        self.assertEqual(lim_5h["reset_text"], "5pm (America/New_York)")
        self.assertEqual(lim_5h["since"], now - 120.0)
        self.assertTrue(by_name["seat-5h"]["stalled"])

        # Weekly limit inferred from account seven_day_pct == 100
        lim_wk = by_name["seat-week"]["limit"]
        self.assertIsInstance(lim_wk, dict)
        self.assertEqual(lim_wk["account"], "claude-3")
        self.assertEqual(lim_wk["kind"], "week")
        self.assertEqual(lim_wk["resets_at"], now + 2 * 86400.0)
        self.assertEqual(lim_wk["reset_text"], "Dec 22 at 3pm")
        self.assertEqual(lim_wk["since"], now - 180.0)

        # Scoped model limit extracts model kind + strips trailing /model hint
        lim_sc = by_name["seat-scoped"]["limit"]
        self.assertIsInstance(lim_sc, dict)
        self.assertEqual(lim_sc["account"], "claude-4")
        self.assertEqual(lim_sc["kind"], "fable")
        self.assertEqual(lim_sc["resets_at"], now + 10800.0)
        self.assertEqual(lim_sc["reset_text"], "10pm (America/New_York)")
        self.assertEqual(lim_sc["since"], now - 60.0)

        # HTTP 429 rate_limit_error reports kind="rate" and is NOT cleared by 40% 5h usage
        lim_429 = by_name["seat-429"]["limit"]
        self.assertIsInstance(lim_429, dict)
        self.assertEqual(lim_429["account"], "codex")
        self.assertEqual(lim_429["kind"], "rate")
        self.assertIsNone(lim_429["resets_at"])
        self.assertEqual(lim_429["since"], now - 30.0)

        # Normal idle session has limit=None
        self.assertIsNone(by_name["seat-ok"]["limit"])

    def test_02_recovery_on_new_output_or_working_state_clears_limit(self) -> None:
        """Producing output again (working state OR non-limit idle snippet) clears `limit` and wd_state."""
        now = 1_800_000_000.0
        acct = {
            "id": "claude-2",
            "cli": "claude",
            "five_hour_pct": 100.0,
            "five_hour_resets_at": now + 3600.0,
            "updated_at": now - 5.0,
        }
        sess = {
            "name": "worker-1",
            "cli": "claude",
            "account": "claude-2",
            "state": "idle",
            "last_active_at": now - 120.0,
            "last_snippet": "You've hit your 5-hour limit · resets 5pm",
        }
        # First tick records limit_stalls in wd_state
        sent: list[str] = []
        watchdog.run_watchdog_tick(
            sessions=[dict(sess)],
            briefs=[],
            send_fn=lambda to, msg, **kw: (sent.append(msg) or {"ok": True}),
            now=now,
            accounts=[acct],
        )
        wd_st = watchdog.load_watchdog_state()
        self.assertIn("worker-1", wd_st["limit_stalls"])
        self.assertEqual(wd_st["limit_stalls"]["worker-1"]["kind"], "5h")
        self.assertEqual(wd_st["limit_stalls"]["worker-1"]["resets_at"], now + 3600.0)

        # (a) Session goes back to working -> limit immediately clears
        working_sess = {**sess, "state": "working"}
        watchdog.annotate_sessions_with_watchdog([working_sess], [], now=now + 10.0, accounts=[acct])
        self.assertIsNone(working_sess["limit"])

        # (b) Session finishes with fresh non-limit snippet -> limit clears and wd_state entry is popped
        recovered_sess = {**sess, "state": "idle", "last_active_at": now + 30.0, "last_snippet": "Completed patch."}
        watchdog.run_watchdog_tick(
            sessions=[dict(recovered_sess)],
            briefs=[],
            send_fn=lambda to, msg, **kw: {"ok": True},
            now=now + 35.0,
            accounts=[acct],
        )
        self.assertNotIn("worker-1", watchdog.load_watchdog_state()["limit_stalls"])
        watchdog.annotate_sessions_with_watchdog([recovered_sess], [], now=now + 35.0, accounts=[acct])
        self.assertIsNone(recovered_sess["limit"])

    def test_03_account_usage_reset_clears_stale_limit_but_prelimit_cache_never_suppresses(self) -> None:
        """Account reset (fresher pct drop, expired resets_at, or rolled window) clears `limit`; stale pre-limit cache does not."""
        t_hit = 1_800_000_000.0
        sess_base = {
            "name": "worker-2",
            "cli": "claude",
            "account": "claude-2",
            "state": "idle",
            "last_active_at": t_hit,
            "last_snippet": "You've hit your 5-hour limit · resets 5pm",
        }

        # (a) Stale pre-limit cache (updated BEFORE t_hit with 45%) MUST NOT suppress the newly hit limit!
        stale_pre_acct = {
            "id": "claude-2",
            "cli": "claude",
            "five_hour_pct": 45.0,
            "five_hour_resets_at": t_hit + 3600.0,
            "updated_at": t_hit - 300.0,
        }
        s1 = dict(sess_base)
        watchdog.annotate_sessions_with_watchdog([s1], [], now=t_hit + 20.0, accounts=[stale_pre_acct])
        self.assertIsNotNone(s1["limit"])
        self.assertEqual(s1["limit"]["kind"], "5h")

        # (b) Fresher account usage reading AFTER t_hit drops to 10% -> limit clears, BUT seat stays stalled
        #     ("Limit reset; not resumed yet") with NO new limit_stalls_due alert until new non-limit output arrives!
        fresh_reset_acct = {
            "id": "claude-2",
            "cli": "claude",
            "five_hour_pct": 10.0,
            "five_hour_resets_at": t_hit + 5 * 3600.0,
            "updated_at": t_hit + 120.0,
        }
        s2 = dict(sess_base)
        alerts_after_reset: list[str] = []
        ev_reset = watchdog.evaluate_watchdog([dict(s2)], [], {}, now=t_hit + 130.0, accounts=[fresh_reset_acct])
        self.assertEqual(ev_reset["limit_stalls_due"], [], "Must NOT fire a new limit_stalls_due alert after reset")
        watchdog.run_watchdog_tick(
            sessions=[dict(s2)],
            briefs=[],
            send_fn=lambda to, msg, **kw: (alerts_after_reset.append(msg) or {"ok": True}),
            now=t_hit + 130.0,
            accounts=[fresh_reset_acct],
        )
        self.assertEqual(alerts_after_reset, [])
        watchdog.annotate_sessions_with_watchdog([s2], [], now=t_hit + 130.0, accounts=[fresh_reset_acct])
        self.assertIsNone(s2["limit"])
        self.assertTrue(s2["stalled"], "Seat still sitting on limit banner after reset must stay stalled")
        self.assertEqual(s2["stalled_reason"], "Limit reset; not resumed yet")

        # (b2) Once the seat produces new non-limit output, BOTH stalled and limit clear cleanly
        s2_resumed = {**sess_base, "last_active_at": t_hit + 200.0, "last_snippet": "Resumed work cleanly."}
        watchdog.annotate_sessions_with_watchdog([s2_resumed], [], now=t_hit + 210.0, accounts=[fresh_reset_acct])
        self.assertIsNone(s2_resumed["limit"])
        self.assertFalse(s2_resumed["stalled"])
        self.assertIsNone(s2_resumed["stalled_reason"])

        # (c) Window resets_at rolled forward so new window_start > t_hit + 60 -> limit clears, stays stalled!
        rolled_acct = {
            "id": "claude-2",
            "cli": "claude",
            "five_hour_pct": None,
            "five_hour_resets_at": (t_hit + 3600.0) + 5 * 3600.0,  # window_start = t_hit + 3600 > t_hit + 60
            "updated_at": t_hit - 10.0,
        }
        s3 = dict(sess_base)
        watchdog.annotate_sessions_with_watchdog([s3], [], now=t_hit + 3610.0, accounts=[rolled_acct])
        self.assertIsNone(s3["limit"])
        self.assertTrue(s3["stalled"])
        self.assertEqual(s3["stalled_reason"], "Limit reset; not resumed yet")

        # (d) Account five_hour_resets_at has already passed (<= now) -> limit clears, stays stalled!
        expired_acct = {
            "id": "claude-2",
            "cli": "claude",
            "five_hour_pct": 100.0,
            "five_hour_resets_at": t_hit + 3600.0,
            "updated_at": t_hit + 10.0,
        }
        s4 = dict(sess_base)
        watchdog.annotate_sessions_with_watchdog([s4], [], now=t_hit + 3605.0, accounts=[expired_acct])
        self.assertIsNone(s4["limit"])
        self.assertTrue(s4["stalled"])
        self.assertEqual(s4["stalled_reason"], "Limit reset; not resumed yet")

    def test_04_auth_block_stays_blocked_auth_and_is_never_reported_as_limit(self) -> None:
        """Auth-blocked session stays `blocked_auth: True` / `state: blocked:auth` and ALWAYS has `limit: None`."""
        now = 1_800_000_000.0
        sessions = [
            {
                "name": "auth-only",
                "cli": "claude",
                "account": "claude-1",
                "state": "idle",
                "last_active_at": now - 60.0,
                "last_snippet": "Not logged in · Please run /login",
            },
            {
                "name": "auth-state-with-limit-snippet",
                "cli": "claude",
                "account": "claude-1",
                "state": "blocked:auth",
                "last_active_at": now - 60.0,
                "last_snippet": "You've hit your 5-hour limit · resets 5pm",
            },
        ]
        watchdog.annotate_sessions_with_watchdog(sessions, [], now=now)
        for s in sessions:
            self.assertTrue(s["blocked_auth"], f"{s['name']} must be blocked_auth")
            self.assertEqual(s["state"], "blocked:auth")
            self.assertIsNone(s["limit"], f"{s['name']} must NEVER report limit when auth-blocked")

        # Also verify PTY footer auth detection overrides a quota-limit snippet in evaluate_watchdog
        footer_sess = {
            "name": "auth-footer-plus-limit",
            "cli": "claude",
            "account": "claude-1",
            "state": "idle",
            "last_active_at": now - 60.0,
            "last_snippet": "You've hit your 5-hour limit · resets 5pm",
        }
        ev = watchdog.evaluate_watchdog(
            [footer_sess],
            [],
            {},
            now=now,
            peek_fn=lambda _n: ["You've hit your 5-hour limit · resets 5pm", "Not logged in · Please run /login"],
        )
        fl = ev["session_flags"].get("auth-footer-plus-limit") or {}
        self.assertTrue(fl.get("blocked_auth"))
        self.assertIsNone(fl.get("limit"))

    def test_05_build_state_payload_exposes_scrubbed_limit_and_stable_sse_sig(self) -> None:
        """Full build_state_payload -> sanitize_deck_state_payload emits `limit`, keeps SSE sig stable, zero new polling."""
        now = 1_800_000_000.0
        fake_usage = {
            "accounts": [
                {
                    "id": "claude-2",
                    "label": "Claude 2",
                    "cli": "claude",
                    "enabled": True,
                    "logged_in": True,
                    "five_hour_pct": 100.0,
                    "five_hour_resets_at": now + 3600.0,
                    "updated_at": now - 5.0,
                }
            ],
            "system": {"tailscale_ip": None, "tailscale_dns": None, "tailscale_https_active": False},
            "updated_at": now,
        }
        fake_sessions = [
            {
                "name": "demo-worker",
                "cli": "claude",
                "account": "claude-2",
                "role": "worker",
                "state": "idle",
                "cwd": self._td.name,
                "last_active_at": now - 90.0,
                "last_snippet": "You've hit your limit · resets 5pm (America/New_York)",
            }
        ]
        with (
            mock.patch.object(server, "collect_all_usage", return_value=fake_usage),
            mock.patch.object(server, "list_sessions", return_value=[dict(s) for s in fake_sessions]),
            mock.patch.object(server, "list_parked_sessions", return_value=[]),
            mock.patch.object(server, "list_proposals", return_value=[]),
            mock.patch.object(server, "collect_vault_state", return_value={"installed": False, "updated_at": now}),
            mock.patch.object(server, "collect_extension_state_fields", return_value={}),
            mock.patch.object(server, "agent_browser_status", return_value={"running": False}),
            mock.patch.object(server, "get_bug_reports_payload", return_value={"apps": {}, "open": []}),
            mock.patch.object(watchdog.time, "time", return_value=now),
            mock.patch.object(projects.time, "time", return_value=now),
        ):
            st1 = server.sanitize_deck_state_payload(server.build_state_payload(False))
        with (
            mock.patch.object(server, "collect_all_usage", return_value=fake_usage),
            mock.patch.object(server, "list_sessions", return_value=[dict(s) for s in fake_sessions]),
            mock.patch.object(server, "list_parked_sessions", return_value=[]),
            mock.patch.object(server, "list_proposals", return_value=[]),
            mock.patch.object(server, "collect_vault_state", return_value={"installed": False, "updated_at": now + 5.0}),
            mock.patch.object(server, "collect_extension_state_fields", return_value={}),
            mock.patch.object(server, "agent_browser_status", return_value={"running": False}),
            mock.patch.object(server, "get_bug_reports_payload", return_value={"apps": {}, "open": []}),
            mock.patch.object(watchdog.time, "time", return_value=now + 5.0),
            mock.patch.object(projects.time, "time", return_value=now + 5.0),
        ):
            st2 = server.sanitize_deck_state_payload(server.build_state_payload(False))

        self.assertTrue(st1["capabilities"]["session_limit"])
        s_out = st1["sessions"][0]
        self.assertEqual(
            s_out["limit"],
            {
                "account": "claude-2",
                "kind": "5h",
                "resets_at": now + 3600.0,
                "reset_text": "5pm (America/New_York)",
                "since": now - 90.0,
            },
        )
        # SSE signature MUST stay identical across two rebuilds 5s apart with no real state change
        srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        self.assertEqual(srv._compute_state_sig(st1), srv._compute_state_sig(st2))

    def test_06_mcp_fleet_list_exposes_limit_for_limited_session_and_none_for_blocked_auth(self) -> None:
        """MCP fleet_list includes `limit` (populated on limited seat, None on blocked_auth/normal) while omitting stalled/blocked_auth."""
        now = 1_800_000_000.0
        accounts = [
            {
                "id": "claude-2",
                "cli": "claude",
                "five_hour_pct": 100.0,
                "five_hour_resets_at": now + 3600.0,
                "updated_at": now - 5.0,
            }
        ]
        sessions = [
            {
                "name": "mcp-limited",
                "cli": "claude",
                "account": "claude-2",
                "role": "worker",
                "state": "idle",
                "cwd": self._td.name,
                "managed": True,
                "can_interrupt": True,
                "last_active_at": now - 90.0,
                "last_snippet": "You've hit your limit · resets 5pm (America/New_York)",
            },
            {
                "name": "mcp-auth",
                "cli": "claude",
                "account": "claude-1",
                "role": "worker",
                "state": "idle",
                "cwd": self._td.name,
                "managed": True,
                "can_interrupt": True,
                "last_active_at": now - 90.0,
                "last_snippet": "Not logged in · Please run /login",
            },
            {
                "name": "mcp-ok",
                "cli": "claude",
                "account": "claude-2",
                "role": "worker",
                "state": "idle",
                "cwd": self._td.name,
                "managed": True,
                "can_interrupt": True,
                "last_active_at": now - 30.0,
                "last_snippet": "Tests green.",
            },
        ]
        watchdog.annotate_sessions_with_watchdog(sessions, [], now=now, accounts=accounts)
        with mock.patch.object(mcp_server, "list_sessions_via_daemon_or_local", return_value=sessions):
            out = mcp_server.handle_tool_call("fleet_list", {})

        by_name = {row["name"]: row for row in out["sessions"]}
        self.assertEqual(
            by_name["mcp-limited"]["limit"],
            {
                "account": "claude-2",
                "kind": "5h",
                "resets_at": now + 3600.0,
                "reset_text": "5pm (America/New_York)",
                "since": now - 90.0,
            },
        )
        self.assertIn("limit", by_name["mcp-auth"])
        self.assertIsNone(by_name["mcp-auth"]["limit"])
        self.assertEqual(by_name["mcp-auth"]["state"], "blocked:auth")
        self.assertIn("limit", by_name["mcp-ok"])
        self.assertIsNone(by_name["mcp-ok"]["limit"])
        # stalled / blocked_auth remain omitted from fleet_list slim allowlist
        for row in by_name.values():
            self.assertNotIn("stalled", row)
            self.assertNotIn("blocked_auth", row)


if __name__ == "__main__":
    unittest.main()
