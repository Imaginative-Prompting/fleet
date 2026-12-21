"""Tests for Claude OAuth login-expiry tracking (8a), 48h/12h/2h warnings + spawn block + auto-re-seat (8b),
and the `c1()` shell helper CLAUDE_CONFIG_DIR fix (8c).
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from fleetd import browser_tap, config, profiles, projects, server, spawner, usage, watchdog


class TestClaudeLoginExpiry(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-login-exp-")
        self.root = Path(self._td.name)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, mode=0o700)
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = str(self.state_dir)
        config.invalidate_claude_keychain_meta_cache()
        config.ensure_dirs()

    def tearDown(self) -> None:
        config.invalidate_claude_keychain_meta_cache()
        if self._prev_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_state
        self._td.cleanup()

    def _seed_accounts(self) -> list[dict[str, Any]]:
        accts = [
            {"id": "claude-1", "cli": "claude", "label": "Claude 1", "config_dir": str(Path.home() / ".claude"), "is_default": True, "enabled": True},
            {"id": "claude-2", "cli": "claude", "label": "Claude 2", "config_dir": str(self.root / "profiles" / "claude-2"), "enabled": True},
            {"id": "claude-3", "cli": "claude", "label": "Claude 3", "config_dir": str(self.root / "profiles" / "claude-3"), "enabled": True},
            {"id": "claude-4", "cli": "claude", "label": "Claude 4", "config_dir": str(self.root / "profiles" / "claude-4"), "enabled": True},
        ]
        for a in accts[1:]:
            Path(a["config_dir"]).mkdir(parents=True, exist_ok=True)
        config.save_accounts(accts)
        return accts

    def test_01_keychain_service_name_matches_claude_config_dir_rules(self) -> None:
        default_acc = {"id": "claude-1", "cli": "claude", "config_dir": str(Path.home() / ".claude"), "is_default": True}
        self.assertEqual(config.claude_keychain_service_name(default_acc), "Claude Code-credentials")

        p2 = "/Users/test/.claude-profiles/claude-2"
        expected_h = hashlib.sha256(p2.encode("utf-8")).hexdigest()[:8]
        acc2 = {"id": "claude-2", "cli": "claude", "config_dir": p2}
        self.assertEqual(
            config.claude_keychain_service_name(acc2),
            f"Claude Code-credentials-{expected_h}",
        )

    def test_02_keychain_metadata_reader_extracts_expiry_and_login_ended_without_leaking_tokens(self) -> None:
        now = 1_800_000_000.0
        exp_ms = int((now + 17.5 * 3600.0) * 1000)
        secret_access = "synthetic-access-credential-do-not-leak-001"
        secret_refresh = "synthetic-refresh-credential-do-not-leak-002"
        secret_email = "private-person@example.invalid"

        acc_ok = {"id": "claude-4", "cli": "claude", "config_dir": "/tmp/fake-claude-4"}
        raw_ok = json.dumps(
            {
                "claudeAiOauth": {
                    "accessToken": secret_access,
                    "refreshToken": secret_refresh,
                    "expiresAt": int((now + 4 * 3600) * 1000),
                    "refreshTokenExpiresAt": exp_ms,
                    "email": secret_email,
                    "subscriptionType": "max",
                }
            }
        )
        seen_svc: list[str] = []

        def fake_sec_ok(svc: str) -> str:
            seen_svc.append(svc)
            return raw_ok

        meta = config.read_claude_keychain_login_meta(acc_ok, now=now, security_fn=fake_sec_ok)
        self.assertTrue(meta["keychain_checked"])
        self.assertAlmostEqual(meta["login_expires_at"], now + 17.5 * 3600.0, places=2)
        self.assertAlmostEqual(meta["login_expires_in_sec"], 17.5 * 3600.0, places=1)
        self.assertIsNone(meta["login_ended"])
        self.assertTrue(meta["has_tokens"])
        serialized = json.dumps(meta)
        self.assertNotIn(secret_access, serialized)
        self.assertNotIn(secret_refresh, serialized)
        self.assertNotIn(secret_email, serialized)
        self.assertEqual(len(seen_svc), 1)
        self.assertTrue(seen_svc[0].startswith("Claude Code-credentials-"))

        # Signed-out time_limit item (matches real claude-3 Keychain structure)
        raw_ended = json.dumps(
            {
                "claudeAiOauth": {
                    "accessToken": None,
                    "refreshToken": None,
                    "expiresAt": 0,
                    "refreshTokenExpiresAt": int((now - 2700) * 1000),
                    "loginEnded": "time_limit",
                }
            }
        )
        ended_meta = config.read_claude_keychain_login_meta(acc_ok, now=now, security_fn=lambda _s: raw_ended)
        self.assertTrue(ended_meta["keychain_checked"])
        self.assertEqual(ended_meta["login_ended"], "time_limit")
        self.assertFalse(ended_meta["has_tokens"])
        self.assertLess(ended_meta["login_expires_in_sec"], 0.0)

        # Missing / invalid JSON fails cleanly
        miss = config.read_claude_keychain_login_meta(acc_ok, now=now, security_fn=lambda _s: None)
        self.assertFalse(miss["keychain_checked"])
        self.assertIsNone(miss["login_expires_at"])

        # Isolation fence: without security_fn inside FLEET_TEST_ROOT, never touches host Keychain
        with mock.patch.object(config, "_default_read_macos_keychain_secret", side_effect=AssertionError("must not call security")):
            iso_meta = config.read_claude_keychain_login_meta(acc_ok, now=now)
            self.assertFalse(iso_meta["keychain_checked"])

    def test_03_usage_and_accounts_status_surface_login_expiry_and_state_sig_ignores_ticking_sec(self) -> None:
        accts = self._seed_accounts()
        acc3 = accts[2]
        acc4 = accts[3]
        now = 1_800_000_000.0

        # 1) claude-3 signed out with loginEnded="time_limit" -> logged_in forced False + honest note
        kc_ended = {
            "keychain_checked": True,
            "login_expires_at": now - 1200.0,
            "login_expires_in_sec": -1200.0,
            "login_ended": "time_limit",
            "has_tokens": False,
        }
        with (
            mock.patch.object(usage, "read_claude_keychain_login_meta", return_value=kc_ended),
            mock.patch.object(usage, "_usage_probes_disabled", return_value=True),
            mock.patch.object(usage.time, "time", return_value=now),
        ):
            u3 = usage._claude_usage(acc3, force_refresh=True)
        self.assertFalse(u3["logged_in"])
        self.assertEqual(u3["login_ended"], "time_limit")
        self.assertEqual(u3["login_expires_text"], "expired (time_limit)")
        self.assertIn("time limit", str(u3.get("note") or "").lower())
        self.assertIn("fleet accounts login claude-3", str(u3.get("note") or ""))

        # 2) claude-4 logged in with 17h left -> surfaces expiry fields + Deck sanitizer keeps them + SSE sig stable
        kc_soon = {
            "keychain_checked": True,
            "login_expires_at": now + 17 * 3600.0,
            "login_expires_in_sec": 17 * 3600.0,
            "login_ended": None,
            "has_tokens": True,
        }
        fake_auth_proc = mock.MagicMock(
            returncode=0,
            stdout=json.dumps({"loggedIn": True, "email": "demo@example.invalid", "accountUuid": "uuid-4", "planTier": "max_20x"}),
            stderr="",
        )
        with (
            mock.patch.object(usage, "read_claude_keychain_login_meta", return_value=kc_soon),
            mock.patch.object(usage, "_usage_probes_disabled", return_value=False),
            mock.patch.object(usage.os.path, "exists", return_value=True),
            mock.patch.object(usage.subprocess, "run", return_value=fake_auth_proc),
            mock.patch.object(usage.time, "time", return_value=now),
        ):
            u4 = usage._claude_usage(acc4, force_refresh=True)
        self.assertTrue(u4["logged_in"])
        self.assertEqual(u4["login_expires_at"], now + 17 * 3600.0)
        self.assertEqual(u4["login_expires_text"], "17h 00m")
        self.assertIn("Login expires in 17h 00m", str(u4.get("note") or ""))

        sanitized = server.sanitize_deck_state_payload({"accounts": [u4]})
        a4_pub = sanitized["accounts"][0]
        self.assertEqual(a4_pub["login_expires_at"], now + 17 * 3600.0)
        self.assertEqual(a4_pub["login_expires_text"], "17h 00m")
        self.assertNotIn("email", a4_pub)

        # SSE signature must NOT churn when only relative countdown seconds tick down
        sig1 = server._compute_state_sig({"accounts": [dict(a4_pub, login_expires_in_sec=61200.0, login_expires_text="17h 00m")]})
        sig2 = server._compute_state_sig({"accounts": [dict(a4_pub, login_expires_in_sec=61140.0, login_expires_text="16h 59m")]})
        sig3 = server._compute_state_sig({"accounts": [dict(a4_pub, login_expires_at=now + 29 * 86400.0)]})
        self.assertEqual(sig1, sig2, "SSE signature must ignore ticking login_expires_in_sec")
        self.assertNotEqual(sig1, sig3, "SSE signature must change when login_expires_at changes")

        # 3) profiles._probe_claude_auth surfaces expiry for `fleet accounts status`
        with (
            mock.patch.object(profiles, "read_claude_keychain_login_meta", return_value=kc_soon),
            mock.patch.object(profiles.subprocess, "run", return_value=fake_auth_proc),
        ):
            p4 = profiles._probe_claude_auth(acc4)
        self.assertTrue(p4["logged_in"])
        self.assertEqual(p4["login_expires_at"], now + 17 * 3600.0)
        self.assertEqual(p4["login_expires_text"], "17h 00m")

    def test_04_c1_shell_helper_unsets_claude_config_dir_without_mutating_parent_shell(self) -> None:
        fake_home = self.root / "fake-home"
        fake_home.mkdir(parents=True)
        with mock.patch.object(profiles.Path, "home", return_value=fake_home):
            profiles._install_shell_helpers()

        zshrc = (fake_home / ".zshrc").read_text(encoding="utf-8")
        self.assertIn("c1()", zshrc)
        self.assertIn("unset CLAUDE_CONFIG_DIR", zshrc)
        self.assertNotIn('c1() { CLAUDE_CONFIG_DIR="$HOME/.claude"', zshrc)
        self.assertIn('c2() { CLAUDE_CONFIG_DIR="$HOME/.claude-profiles/claude-2"', zshrc)

        # Execute the real generated `c1` function in zsh with a stale CLAUDE_CONFIG_DIR exported!
        fake_bin = self.root / "fake-bin"
        fake_bin.mkdir(parents=True)
        fake_claude = fake_bin / "claude"
        fake_claude.write_text(
            "#!/bin/sh\n"
            'printf "CCD=%s|ACCT=%s|ARGS=%s\\n" "${CLAUDE_CONFIG_DIR-<UNSET>}" "${FLEET_ACCOUNT-<UNSET>}" "$*"\n',
            encoding="utf-8",
        )
        os.chmod(fake_claude, 0o755)
        r = subprocess.run(
            [
                "/bin/zsh",
                "-c",
                f'source "{fake_home / ".zshrc"}"; '
                'export CLAUDE_CONFIG_DIR="/tmp/stale-slot"; '
                'c1 --version; '
                'printf "AFTER=%s\\n" "$CLAUDE_CONFIG_DIR"',
            ],
            capture_output=True,
            text=True,
            env={"HOME": str(fake_home), "PATH": f"{fake_bin}:/usr/bin:/bin"},
            timeout=5,
        )
        self.assertEqual(r.returncode, 0, f"zsh failed: {r.stderr}")
        self.assertIn(
            "CCD=<UNSET>|ACCT=claude-1|ARGS=--dangerously-skip-permissions --permission-mode bypassPermissions --version",
            r.stdout,
        )
        self.assertIn("AFTER=/tmp/stale-slot", r.stdout)

    def test_05_spawn_blocked_at_2h_or_signed_out_and_default_spawn_auto_routes_to_healthy_account(self) -> None:
        self._seed_accounts()
        now = time.time()
        usage_dir = self.state_dir / "usage"
        usage_dir.mkdir(parents=True, exist_ok=True)

        # claude-1: expiring in 1h 15m (<= 2h)
        config.write_json_atomic(
            usage_dir / "auth-claude-1.json",
            {"logged_in": True, "auth_checked": True, "keychain_checked": True, "login_expires_at": now + 4500.0, "login_ended": None, "has_tokens": True},
        )
        # claude-2: healthy (+20 days)
        config.write_json_atomic(
            usage_dir / "auth-claude-2.json",
            {"logged_in": True, "auth_checked": True, "keychain_checked": True, "login_expires_at": now + 20 * 86400.0, "login_ended": None, "has_tokens": True},
        )
        # claude-3: signed out (time_limit)
        config.write_json_atomic(
            usage_dir / "auth-claude-3.json",
            {"logged_in": False, "auth_checked": True, "keychain_checked": True, "login_expires_at": now - 600.0, "login_ended": "time_limit", "has_tokens": False},
        )
        # claude-4: healthy (+15 days)
        config.write_json_atomic(
            usage_dir / "auth-claude-4.json",
            {"logged_in": True, "auth_checked": True, "keychain_checked": True, "login_expires_at": now + 15 * 86400.0, "login_ended": None, "has_tokens": True},
        )

        # 1) Explicit spawn onto expiring <=2h account -> refused with healthy alternatives named
        with self.assertRaises(ValueError) as ctx1:
            spawner._preflight_target_account("claude-1", "claude", check_login=False, dry_run=False)
        self.assertIn("login expires in", str(ctx1.exception))
        self.assertIn("fleet accounts login claude-1", str(ctx1.exception))
        self.assertIn("claude-2", str(ctx1.exception))

        # 2) Explicit spawn onto signed-out account -> refused
        with self.assertRaises(ValueError) as ctx3:
            spawner._preflight_target_account("claude-3", "claude", check_login=False, dry_run=False)
        self.assertIn("time_limit", str(ctx3.exception))

        # 3) Explicit spawn onto healthy account -> passes
        spawner._preflight_target_account("claude-2", "claude", check_login=False, dry_run=False)

        # 4) Unspecified fresh spawn when default claude-1 is <=2h -> auto-selects healthy claude-2!
        captured_acct: list[str] = []

        def fake_body(**kw: Any) -> dict[str, Any]:
            captured_acct.append(str(kw.get("account")))
            return {"ok": True, "account": kw.get("account"), "name": kw.get("clean_name")}

        with (
            mock.patch.object(spawner, "_spawn_session_body", side_effect=fake_body),
            mock.patch.object(spawner, "find_exact_session", return_value=None),
        ):
            res = spawner.spawn_session(
                name="fresh-worker",
                cli="claude",
                account=None,
                cwd=str(self.root),
                owner_token=config.get_or_create_auth_token(),
            )
        self.assertTrue(res["ok"])
        self.assertEqual(captured_acct, ["claude-2"])

        # 5) pick_recovery_account excludes <=2h and signed-out accounts
        acct_rows = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "login_expires_at": now + 4500.0, "five_hour_pct": 10.0, "seven_day_pct": 10.0},
            {"id": "claude-2", "cli": "claude", "enabled": True, "logged_in": True, "login_expires_at": now + 20 * 86400.0, "five_hour_pct": 40.0, "seven_day_pct": 40.0},
            {"id": "claude-3", "cli": "claude", "enabled": True, "logged_in": False, "login_ended": "time_limit", "five_hour_pct": 0.0, "seven_day_pct": 0.0},
        ]
        picked = projects.pick_recovery_account({"cli": "claude", "account": "claude-3"}, acct_rows, now=now)
        self.assertIsNotNone(picked)
        assert picked is not None
        self.assertEqual(picked["id"], "claude-2")

        # 6) handoff_session refuses a target account within <=2h of login expiry
        fake_sess = {"name": "w1", "cli": "claude", "account": "claude-3", "cwd": str(self.root), "role": "worker"}
        with (
            mock.patch.object(spawner, "find_exact_session", return_value=fake_sess),
            mock.patch.object(spawner, "collect_all_usage", return_value={"accounts": acct_rows}),
        ):
            with self.assertRaises(ValueError) as hctx:
                spawner.handoff_session(
                    "w1",
                    target_account="claude-1",
                    owner_token=config.get_or_create_auth_token(),
                )
        self.assertIn("login expires in", str(hctx.exception))

    def test_06_warnings_fire_once_per_48h_12h_2h_tier_to_chief_and_webpush_and_reset_on_relogin(self) -> None:
        exp_ts = 1_800_200_000.0
        sent_msgs: list[tuple[str, str]] = []
        sent_pushes: list[tuple[dict[str, Any], str | None]] = []
        sent_briefs: list[dict[str, Any]] = []

        def fake_send(to: str, msg: str, **_kw: Any) -> dict[str, Any]:
            sent_msgs.append((to, msg))
            return {"ok": True}

        def fake_push(payload: dict[str, Any], *, topic: str | None = None, urgency: str = "high") -> dict[str, Any]:
            sent_pushes.append((payload, topic))
            return {"ok": True, "sent": 1}

        def fake_brief(**kw: Any) -> dict[str, Any]:
            sent_briefs.append(kw)
            return {"ok": True}

        def tick(hours_left: float, *, override_exp: float | None = None) -> dict[str, Any]:
            cur_exp = override_exp if override_exp is not None else exp_ts
            now = cur_exp - hours_left * 3600.0
            accts = [
                {
                    "id": "claude-4",
                    "cli": "claude",
                    "enabled": True,
                    "logged_in": True,
                    "auth_checked": True,
                    "keychain_checked": True,
                    "login_expires_at": cur_exp,
                    "login_ended": None,
                }
            ]
            sessions = [{"name": "demo-worker-a", "cli": "claude", "account": "claude-4", "state": "idle", "managed": True}]
            return watchdog.run_watchdog_tick(
                now=now,
                sessions=sessions,
                briefs=[],
                accounts=accts,
                enable_auto_probe=False,
                enable_login_auto_reseat=False,
                send_fn=fake_send,
                brief_fn=fake_brief,
                webpush_fn=fake_push,
            )

        # 50h left -> no warning
        tick(50.0)
        self.assertEqual(len(sent_msgs), 0)
        self.assertEqual(len(sent_pushes), 0)

        # 47h left -> 48h warning once (chief + webpush + brief)
        tick(47.0)
        self.assertEqual(len(sent_msgs), 1)
        self.assertEqual(sent_msgs[-1][0], "chief-of-staff")
        self.assertIn("LOGIN-EXPIRY (48h)", sent_msgs[-1][1])
        self.assertIn("fleet accounts login claude-4", sent_msgs[-1][1])
        self.assertEqual(len(sent_pushes), 1)
        self.assertEqual(sent_pushes[-1][1], "claude-login-expiry-claude-4-48h")
        self.assertEqual(sent_pushes[-1][0]["tab"], "usage")
        self.assertEqual(sent_pushes[-1][0]["id"], "claude-login-expiry-claude-4-48h")
        self.assertEqual(len(sent_briefs), 1)

        # 46h left -> deduped (0 new)
        tick(46.0)
        self.assertEqual(len(sent_msgs), 1)
        self.assertEqual(len(sent_pushes), 1)

        # 11.5h left -> 12h warning once
        tick(11.5)
        self.assertEqual(len(sent_msgs), 2)
        self.assertIn("LOGIN-EXPIRY (12h)", sent_msgs[-1][1])
        self.assertEqual(len(sent_pushes), 2)
        self.assertEqual(sent_pushes[-1][1], "claude-login-expiry-claude-4-12h")

        # 1.8h left -> 2h warning once (blocker brief)
        tick(1.8)
        self.assertEqual(len(sent_msgs), 3)
        self.assertIn("LOGIN-EXPIRY (2h)", sent_msgs[-1][1])
        self.assertEqual(len(sent_pushes), 3)
        self.assertEqual(sent_pushes[-1][1], "claude-login-expiry-claude-4-2h")
        self.assertEqual(sent_briefs[-1]["kind"], "blocker")

        # 1.5h left -> deduped
        tick(1.5)
        self.assertEqual(len(sent_msgs), 3)
        self.assertEqual(len(sent_pushes), 3)

        # Re-login resets expiry +29 days -> clears warning record, then fresh cycle warns again at 47h
        new_exp = exp_ts + 29 * 86400.0
        tick(650.0, override_exp=new_exp)
        wd_after_relogin = watchdog.load_watchdog_state()
        self.assertNotIn("claude-4", wd_after_relogin["login_expiry_warnings"])
        tick(47.0, override_exp=new_exp)
        self.assertEqual(len(sent_msgs), 4)
        self.assertEqual(len(sent_pushes), 4)

        # Verify _send_owner_webpush wires cleanly to real fleetd.webpush (unconfigured -> not_configured)
        # and forwards payload/topic/urgency cleanly to send_webpush_notification.
        unconf = watchdog._send_owner_webpush({"title": "t", "body": "b"}, topic="x")
        self.assertFalse(unconf["ok"])
        self.assertEqual(unconf["reason"], "not_configured")

        stub_calls: list[tuple[Any, Any, Any]] = []
        with mock.patch(
            "fleetd.webpush.send_webpush_notification",
            side_effect=lambda payload, *, topic=None, urgency="high": (
                stub_calls.append((payload, topic, urgency)) or {"ok": True, "sent": 1}
            ),
        ):
            ok_res = watchdog._send_owner_webpush({"title": "t", "body": "b"}, topic="t1", urgency="high")
        self.assertTrue(ok_res["ok"])
        self.assertEqual(len(stub_calls), 1)
        self.assertEqual(stub_calls[0][1], "t1")

    def test_07_auto_reseat_moves_signed_out_and_1h_seats_as_fresh_handoffs_preserving_model_and_effort(self) -> None:
        now = 1_800_000_000.0
        sent_msgs: list[tuple[str, str]] = []
        sent_pushes: list[tuple[dict[str, Any], str | None]] = []
        handoff_calls: list[dict[str, Any]] = []

        def fake_send(to: str, msg: str, **_kw: Any) -> dict[str, Any]:
            sent_msgs.append((to, msg))
            return {"ok": True}

        def fake_push(payload: dict[str, Any], *, topic: str | None = None, urgency: str = "high") -> dict[str, Any]:
            sent_pushes.append((payload, topic))
            return {"ok": True, "sent": 1}

        def fake_handoff(name: str, **kw: Any) -> dict[str, Any]:
            handoff_calls.append({"name": name, **kw})
            return {
                "ok": True,
                "mode": "handoff",
                "name": name,
                "to_account": kw["target_account"],
                "parked_name": f"{name}--prev",
                "handoff_name": f"{name}-handoff.md",
                "spawn": {"ok": True, "model": "claude-opus-5-5", "effort": "xhigh"},
            }

        # Case A: claude-3 signed out (login_ended="time_limit") -> moves idle workers immediately to claude-1
        accounts_a = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "login_expires_at": now + 20 * 86400.0, "five_hour_pct": 20.0, "seven_day_pct": 30.0},
            {"id": "claude-3", "cli": "claude", "enabled": True, "logged_in": False, "auth_checked": True, "keychain_checked": True, "login_expires_at": now - 600.0, "login_ended": "time_limit", "five_hour_pct": 10.0, "seven_day_pct": 25.0},
        ]
        sessions_a = [
            {"name": "demo-director", "cli": "claude", "account": "claude-3", "role": "director", "state": "idle", "managed": True, "tty": None, "model": "claude-opus-5-5", "effort": "xhigh"},
            {"name": "demo-worker-b", "cli": "claude", "account": "claude-3", "role": "worker", "state": "blocked:auth", "managed": True, "tty": None, "model": "claude-sonnet-5-6", "effort": "high"},
        ]
        watchdog.run_watchdog_tick(
            now=now,
            sessions=sessions_a,
            briefs=[],
            accounts=accounts_a,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        self.assertEqual([c["name"] for c in handoff_calls], ["demo-director", "demo-worker-b"])
        for c in handoff_calls:
            self.assertEqual(c["target_account"], "claude-1")
            self.assertTrue(c["headless"])
            self.assertFalse(c["stop_bg"])
            self.assertIn("time_limit", c["reason"])
        # Every move goes to chief as ONE line naming (seat, from, to, why).
        chief_move_lines = [m for to, m in sent_msgs if to == "chief-of-staff" and "Watchdog AUTO-RESEAT:" in m]
        self.assertEqual(len(chief_move_lines), 2, chief_move_lines)
        for line, expected_seat in zip(chief_move_lines, ["demo-director", "demo-worker-b"]):
            self.assertNotIn("\n", line)
            self.assertIn(expected_seat, line)
            self.assertIn("claude-3 -> claude-1", line)
            self.assertIn("time_limit", line)
        self.assertEqual(sent_pushes[-1][0]["tab"], "usage")
        self.assertEqual(sent_pushes[-1][0]["id"], "claude-login-reseat-claude-3")

        # Second tick must NOT re-move already moved seats
        watchdog.run_watchdog_tick(
            now=now + 30.0,
            sessions=sessions_a,
            briefs=[],
            accounts=accounts_a,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        self.assertEqual(len(handoff_calls), 2)

        # Case B: claude-4 within <=1h (45m left), >1h after Case A so fleet 3/hr window is fresh:
        # idle seat moves now, working seat defers until idle!
        handoff_calls.clear()
        now_b = now + 3700.0
        accounts_b = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "login_expires_at": now_b + 20 * 86400.0, "five_hour_pct": 20.0, "seven_day_pct": 30.0},
            {"id": "claude-4", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "keychain_checked": True, "login_expires_at": now_b + 2700.0, "login_ended": None, "five_hour_pct": 10.0, "seven_day_pct": 20.0},
        ]
        sessions_b = [
            {"name": "idle-worker", "cli": "claude", "account": "claude-4", "role": "worker", "state": "idle", "managed": True},
            {"name": "busy-worker", "cli": "claude", "account": "claude-4", "role": "worker", "state": "working", "managed": True},
        ]
        watchdog.run_watchdog_tick(
            now=now_b,
            sessions=sessions_b,
            briefs=[],
            accounts=accounts_b,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        self.assertEqual([c["name"] for c in handoff_calls], ["idle-worker"])
        # Once busy-worker finishes its turn and becomes idle, next tick moves it cleanly!
        sessions_b[1]["state"] = "idle"
        watchdog.run_watchdog_tick(
            now=now_b + 60.0,
            sessions=[sessions_b[1]],
            briefs=[],
            accounts=accounts_b,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        self.assertEqual([c["name"] for c in handoff_calls], ["idle-worker", "busy-worker"])

        # Case C: End-to-end spawner.handoff_session preserves live argv model & effort and NEVER passes resume_id!
        self._seed_accounts()
        spawn_kwargs: list[dict[str, Any]] = []

        def capture_spawn(**kw: Any) -> dict[str, Any]:
            spawn_kwargs.append(kw)
            return {"ok": True, "name": kw["name"], "account": kw["account"], "model": kw["model"], "effort": kw["effort"]}

        live_sess = {
            "name": "demo-director",
            "cli": "claude",
            "account": "claude-3",
            "role": "director",
            "cwd": str(self.root),
            "session_id": "old-sid-1234",
            "model": "",  # intentionally blank in manifest/sess -> must come from live argv!
            "effort": "",
            "child_pid": 42424,
        }
        with (
            mock.patch.object(spawner, "find_exact_session", return_value=live_sess),
            mock.patch.object(spawner, "collect_all_usage", return_value={"accounts": accounts_a}),
            mock.patch.object(spawner, "_preflight_seat_keeper", return_value=None),
            mock.patch.object(spawner, "_terminate_and_cleanup_session", return_value=None),
            mock.patch.object(spawner, "read_chat_messages", return_value=[]),
            mock.patch.object(spawner, "list_briefs", return_value=[]),
            mock.patch.object(spawner, "spawn_session", side_effect=capture_spawn),
            mock.patch(
                "fleetd.pins.extract_seat_relaunch_params",
                return_value={"model": "claude-opus-5-5", "effort": "xhigh"},
            ),
        ):
            hres = spawner.handoff_session(
                "demo-director",
                target_account="claude-1",
                owner_token=config.get_or_create_auth_token(),
                headless=True,
                stop_bg=False,
                reason="was signed out (time_limit)",
            )
        self.assertTrue(hres["ok"])
        self.assertEqual(hres["mode"], "handoff")
        self.assertEqual(len(spawn_kwargs), 1)
        sk = spawn_kwargs[0]
        self.assertEqual(sk["account"], "claude-1")
        self.assertIsNone(sk["resume_id"], "Cross-account handoff MUST be fresh (no --resume consent modal)")
        self.assertIsNone(sk["migrate_from"])
        self.assertEqual(sk["model"], "claude-opus-5-5")
        self.assertEqual(sk["effort"], "xhigh")
        self.assertIn("was signed out (time_limit)", sk["prompt"])
        self.assertTrue(Path(sk["handoff_path"]).is_file())

    def test_08_auto_reseat_protects_supervisor_unmanaged_chrome_ext_and_no_target_and_caps_retries(self) -> None:
        now = 1_800_000_000.0
        sent_msgs: list[tuple[str, str]] = []
        sent_pushes: list[tuple[dict[str, Any], str | None]] = []
        handoff_calls: list[str] = []

        accounts = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "login_expires_at": now + 20 * 86400.0, "five_hour_pct": 15.0, "seven_day_pct": 20.0},
            {"id": "claude-3", "cli": "claude", "enabled": True, "logged_in": False, "auth_checked": True, "keychain_checked": True, "login_ended": "time_limit"},
        ]
        protected_sessions = [
            {"name": "chief-of-staff", "cli": "claude", "account": "claude-3", "role": "supervisor", "state": "idle", "managed": True},
            {"name": "my-iterm-tab", "cli": "claude", "account": "claude-3", "role": "worker", "state": "idle", "managed": False},
            {"name": "browser-seat", "cli": "claude", "account": "claude-3", "role": "worker", "state": "idle", "managed": True, "needs_tags": [config.CHROME_EXT_TAG]},
            {"name": "paused-seat", "cli": "claude", "account": "claude-3", "role": "worker", "state": "idle", "managed": True, "paused": True},
        ]
        watchdog.run_watchdog_tick(
            now=now,
            sessions=protected_sessions,
            briefs=[],
            accounts=accounts,
            enable_auto_probe=False,
            send_fn=lambda to, msg, **_kw: sent_msgs.append((to, msg)) or {"ok": True},
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=lambda p, *, topic=None, urgency="high": sent_pushes.append((p, topic)) or {"ok": True},
            handoff_fn=lambda name, **_kw: handoff_calls.append(name) or {"ok": True},
        )
        self.assertEqual(handoff_calls, [], "Protected/unmanaged/paused/chrome-ext seats must NOT be auto-re-seated")
        self.assertTrue(any(t == "claude-login-supervisor-claude-3" for _, t in sent_pushes))

        # Unprobed / non-Aqua unknown account (logged_in=False, auth_checked=False, keychain_checked=False) -> NEVER auto-re-seats!
        unprobed_accounts = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "login_expires_at": now + 20 * 86400.0},
            {"id": "claude-3", "cli": "claude", "enabled": True, "logged_in": False, "auth_checked": False, "keychain_checked": False, "source": "none"},
        ]
        eligible_sess = [{"name": "worker-x", "cli": "claude", "account": "claude-3", "role": "worker", "state": "idle", "managed": True}]
        watchdog.run_watchdog_tick(
            now=now,
            sessions=eligible_sess,
            briefs=[],
            accounts=unprobed_accounts,
            enable_auto_probe=False,
            send_fn=lambda to, msg, **_kw: {"ok": True},
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=lambda p, *, topic=None, urgency="high": {"ok": True},
            handoff_fn=lambda name, **_kw: handoff_calls.append(name) or {"ok": True},
        )
        self.assertEqual(handoff_calls, [], "Unprobed account must NEVER trigger auto-re-seat")

        # No healthy target available -> 0 seats moved, chief + push alerted once
        sent_msgs.clear()
        sent_pushes.clear()
        no_target_accounts = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "login_expires_at": now + 3000.0, "five_hour_pct": 10.0, "seven_day_pct": 10.0},  # <=2h!
            {"id": "claude-2", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "login_expires_at": now + 20 * 86400.0, "five_hour_pct": 97.0, "seven_day_pct": 97.0},  # >=95%!
            {"id": "claude-3", "cli": "claude", "enabled": True, "logged_in": False, "auth_checked": True, "login_ended": "time_limit"},
        ]
        watchdog.run_watchdog_tick(
            now=now,
            sessions=eligible_sess,
            briefs=[],
            accounts=no_target_accounts,
            enable_auto_probe=False,
            send_fn=lambda to, msg, **_kw: sent_msgs.append((to, msg)) or {"ok": True},
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=lambda p, *, topic=None, urgency="high": sent_pushes.append((p, topic)) or {"ok": True},
            handoff_fn=lambda name, **_kw: handoff_calls.append(name) or {"ok": True},
        )
        self.assertEqual(handoff_calls, [])
        self.assertTrue(any("AUTO-RESEAT BLOCKED" in m for _, m in sent_msgs))
        self.assertTrue(any(t == "claude-login-notarget-claude-3" for _, t in sent_pushes))

        # Handoff failure backs off and caps at LOGIN_RESEAT_MAX_ATTEMPTS
        attempts: list[float] = []

        def failing_handoff(name: str, **_kw: Any) -> dict[str, Any]:
            attempts.append(1.0)
            raise RuntimeError("keeper unavailable")

        for delta in (0.0, 60.0, 310.0, 700.0):
            watchdog.run_watchdog_tick(
                now=now + delta,
                sessions=eligible_sess,
                briefs=[],
                accounts=accounts,
                enable_auto_probe=False,
                send_fn=lambda to, msg, **_kw: {"ok": True},
                brief_fn=lambda **_kw: {"ok": True},
                webpush_fn=lambda p, *, topic=None, urgency="high": {"ok": True},
                handoff_fn=failing_handoff,
            )
        self.assertEqual(len(attempts), watchdog.LOGIN_RESEAT_MAX_ATTEMPTS)

    def test_09_detect_auth_blocked_recognizes_time_limit_expired_and_revoked_and_ignores_quoted_prose(self) -> None:
        self.assertEqual(
            watchdog.detect_auth_blocked("Login reached its time limit · Please run /login"),
            "Login reached its time limit · Please run /login",
        )
        self.assertEqual(
            watchdog.detect_auth_blocked("Login expired · Please run /login"),
            "Login expired · Please run /login",
        )
        self.assertEqual(
            watchdog.detect_auth_blocked("OAuth token revoked · Please run /login"),
            "OAuth token revoked · Please run /login",
        )
        # Quoted peer message MUST NOT trigger false auth-blocked
        self.assertIsNone(
            watchdog.detect_auth_blocked(
                '[Message from demo-director]: your account shows as signed out (another seat already fails with "Login reached its time limit · Please run /login")'
            )
        )

    def test_10_one_tap_sends_immediate_webpush_and_60s_reminder_and_cancels_on_done(self) -> None:
        dns = "fixture.test.ts.net"
        tab_key = "A" * 32
        tabs = [{"id": tab_key, "url": "https://example.test/checkout", "title": "Private Page"}]
        view = browser_tap.View("loader-1", 1200.0, 800.0, 0.0, 0.0)
        jpeg = base64.b64encode(b"fixture").decode("ascii")
        req = {"who": "demo-worker-a", "why": "Click Continue on sign-in prompt", "selector": "/checkout"}

        pushes: list[tuple[dict[str, Any], str | None, str]] = []

        def fake_push(payload: dict[str, Any], *, topic: str | None = None, urgency: str = "high") -> dict[str, Any]:
            pushes.append((dict(payload), topic, urgency))
            return {"ok": True, "sent": 1}

        async def _run() -> None:
            relay = browser_tap.TapRelay()
            try:
                with (
                    mock.patch.object(browser_tap, "get_active_cdp_tabs", return_value=tabs),
                    mock.patch.object(browser_tap, "_capture", return_value=(view, jpeg)),
                    mock.patch.object(browser_tap, "send_message", return_value={"ok": True}),
                    mock.patch.object(browser_tap, "send_owner_webpush", side_effect=fake_push),
                ):
                    # 1) Immediate push + 60s-before-expiry reminder push (scaled timings for fast deterministic test)
                    with (
                        mock.patch.object(browser_tap, "TTL", 0.30),
                        mock.patch.object(browser_tap, "REMINDER_BEFORE_EXPIRY_SEC", 0.12),
                    ):
                        created = await relay.create(req, dns)
                        tap_secret_id = created["id"]
                        # Immediate push already fired before create() returned
                        self.assertEqual(len(pushes), 1)
                        p0, t0, u0 = pushes[0]
                        self.assertEqual(u0, "high")
                        self.assertIn("One Tap needed", p0["title"])
                        self.assertIn("demo-worker-a", p0["title"])
                        self.assertIn("Click Continue on sign-in prompt", p0["body"])
                        self.assertIn("left", p0["body"])
                        self.assertEqual(p0["tab"], "onetap")
                        self.assertEqual(p0["kind"], "one_tap")
                        self.assertEqual(p0["id"], p0["tag"])
                        self.assertEqual(p0["url"], "/?tab=onetap")
                        # Security: NEVER leak tap link secret, Tailscale DNS, URL, or page title in push!
                        p0_blob = json.dumps(p0) + str(t0)
                        for secret in (tap_secret_id, dns, "https://", "8479", "Private Page", "/checkout"):
                            self.assertNotIn(secret, p0_blob)

                        # Wait past reminder time (0.30 - 0.12 = 0.18s) -> second push fires!
                        await asyncio.sleep(0.24)
                        self.assertEqual(len(pushes), 2)
                        p1, t1, _ = pushes[1]
                        self.assertIn("expiring soon", p1["title"])
                        self.assertIn("Click Continue on sign-in prompt", p1["body"])
                        self.assertIn("left", p1["body"])
                        self.assertEqual(p1["tab"], "onetap")
                        self.assertEqual(p1["kind"], "one_tap_reminder")
                        self.assertTrue(str(t1).endswith("-60s"))
                        # Distinct id/tag on 60s reminder so browsers/iOS sound again instead of silently replacing.
                        self.assertEqual(p1["id"], f"{p0['id']}-60s")
                        self.assertEqual(p1["tag"], p1["id"])
                        self.assertNotEqual(p1["id"], p0["id"])
                        self.assertNotIn(tap_secret_id, json.dumps(p1) + str(t1))

                        # Wait past full expiry (0.30s) -> no third push
                        await asyncio.sleep(0.14)
                        self.assertEqual(len(pushes), 2)
                        self.assertFalse(relay.live)

                    # 2) Completing request (`done`) before reminder cancels the second push!
                    pushes.clear()
                    with (
                        mock.patch.object(browser_tap, "TTL", 0.30),
                        mock.patch.object(browser_tap, "REMINDER_BEFORE_EXPIRY_SEC", 0.12),
                    ):
                        created2 = await relay.create(req, dns)
                        self.assertEqual(len(pushes), 1)
                        await relay.handle("done", {"id": created2["id"]})
                        await asyncio.sleep(0.25)
                        self.assertEqual(len(pushes), 1, "Completed One Tap request must cancel the 60s reminder push")

                    # 3) Standard TTL=180 formats "3m left" and schedules reminder ~120s out (60s before expiry)
                    pushes.clear()
                    created3 = await relay.create(req, dns)
                    self.assertEqual(len(pushes), 1)
                    self.assertIn("3m left", pushes[0][0]["body"])
                    r3 = relay.live[created3["id"]]
                    self.assertIsNotNone(r3.reminder_timer)
                    await relay.handle("done", {"id": created3["id"]})
            finally:
                relay.close()

        asyncio.run(_run())

    def test_11_keychain_cache_min_5min_secret_dropping_and_no_watchdog_keychain_reads(self) -> None:
        """Review (1)&(2): Keychain reads never leak secrets, cache >=5 min per account, and never run on state/watchdog ticks."""
        now = 1_800_000_000.0
        acc = {"id": "claude-4", "cli": "claude", "config_dir": str(self.root / "profiles" / "claude-4")}
        secret_tok = "synthetic-secret-token-never-cache-or-raise-999"
        raw_ok = json.dumps(
            {
                "claudeAiOauth": {
                    "accessToken": secret_tok,
                    "refreshToken": secret_tok + "-ref",
                    "refreshTokenExpiresAt": int((now + 20 * 3600.0) * 1000),
                }
            }
        )

        # 1) _default_read_macos_keychain_secret swallows TimeoutExpired and scrubs stdout/stderr
        te = subprocess.TimeoutExpired(
            cmd=["/usr/bin/security"],
            timeout=3.0,
            output=raw_ok,
            stderr="err-" + secret_tok,
        )
        with mock.patch("subprocess.run", side_effect=te):
            res_te = config._default_read_macos_keychain_secret("Claude Code-credentials-test")
        self.assertIsNone(res_te)
        self.assertIsNone(te.stdout)
        self.assertIsNone(te.stderr)

        # Malformed JSON carrying a secret never raises JSONDecodeError with .doc
        bad = config.read_claude_keychain_login_meta(
            acc,
            now=now,
            security_fn=lambda _s: '{"claudeAiOauth":{"accessToken":"' + secret_tok,
        )
        self.assertFalse(bad["keychain_checked"])

        # 2) Production path caches per account for >=300s (5 min), ticking login_expires_in_sec without re-reading Keychain
        calls: list[str] = []

        def fake_default_read(svc: str, *, timeout_sec: float = 3.0) -> str:
            calls.append(svc)
            return raw_ok

        with (
            mock.patch.object(config, "_keychain_probes_disabled", return_value=False),
            mock.patch.object(config, "_default_read_macos_keychain_secret", side_effect=fake_default_read),
        ):
            m0 = config.read_claude_keychain_login_meta(acc, now=now)
            m1 = config.read_claude_keychain_login_meta(acc, now=now + 60.0)
            m2 = config.read_claude_keychain_login_meta(acc, now=now + 299.0)
            self.assertEqual(len(calls), 1, "Must hit >=5 min Keychain cache for repeated reads within 300s")
            self.assertAlmostEqual(m0["login_expires_in_sec"], 20 * 3600.0, places=1)
            self.assertAlmostEqual(m1["login_expires_in_sec"], 20 * 3600.0 - 60.0, places=1)
            self.assertAlmostEqual(m2["login_expires_in_sec"], 20 * 3600.0 - 299.0, places=1)

            # In-memory cache holds ZERO secret tokens
            self.assertNotIn(secret_tok, json.dumps(config._KEYCHAIN_META_CACHE))

            # At >=300s cache expires -> reads Keychain once more
            config.read_claude_keychain_login_meta(acc, now=now + 300.0)
            self.assertEqual(len(calls), 2)

            # Explicit invalidation (e.g. after `fleet accounts login`) forces refresh on next read
            config.invalidate_claude_keychain_meta_cache(acc)
            config.read_claude_keychain_login_meta(acc, now=now + 310.0)
            self.assertEqual(len(calls), 3)

        # 3) usage._auth_cache_check does NOT re-call Keychain at +120s (within the 5-min auth cache)
        accts = self._seed_accounts()
        acc4 = accts[3]
        auth_cache_path = self.state_dir / "usage" / "auth-claude-4.json"
        config.write_json_atomic(
            auth_cache_path,
            {
                "checked_at": now,
                "logged_in": True,
                "auth_checked": True,
                "keychain_checked": True,
                "keychain_checked_at": now,
                "login_expires_at": now + 20 * 3600.0,
                "login_ended": None,
                "has_tokens": True,
            },
        )
        with (
            mock.patch.object(usage, "read_claude_keychain_login_meta", side_effect=AssertionError("must not call Keychain within 5 min cache")),
            mock.patch.object(usage.time, "time", return_value=now + 120.0),
        ):
            cached_out = usage._auth_cache_check(acc4, force_refresh=False)
        self.assertTrue(cached_out["keychain_checked"])

        # 4) watchdog._load_cached_usage_accounts NEVER calls Keychain; reads cached disk files only
        config.write_json_atomic(
            self.state_dir / "state-snapshot.json",
            {"accounts": [{"id": "claude-4", "cli": "claude", "logged_in": True}]},
        )
        with mock.patch.object(config, "read_claude_keychain_login_meta", side_effect=AssertionError("watchdog must never read Keychain")):
            loaded = watchdog._load_cached_usage_accounts()
        row4 = next(a for a in loaded if a["id"] == "claude-4")
        self.assertTrue(row4["keychain_checked"])
        self.assertEqual(row4["login_expires_at"], now + 20 * 3600.0)

    def test_12_auto_reseat_ceilings_per_seat_6h_and_fleet_3_per_hour_and_one_line_per_move(self) -> None:
        """Review (4): max 1 move/seat/6h, max 3 moves/fleet/1h, over cap -> chief + push + 0 move, 1 chief line/move."""
        now = 1_800_000_000.0
        sent_msgs: list[tuple[str, str]] = []
        sent_pushes: list[tuple[dict[str, Any], str | None]] = []
        handoff_calls: list[dict[str, Any]] = []

        def fake_send(to: str, msg: str, **_kw: Any) -> dict[str, Any]:
            sent_msgs.append((to, msg))
            return {"ok": True}

        def fake_push(payload: dict[str, Any], *, topic: str | None = None, urgency: str = "high") -> dict[str, Any]:
            sent_pushes.append((dict(payload), topic))
            return {"ok": True, "sent": 1}

        def fake_handoff(name: str, **kw: Any) -> dict[str, Any]:
            handoff_calls.append({"name": name, **kw})
            return {
                "ok": True,
                "mode": "handoff",
                "name": name,
                "to_account": kw["target_account"],
                "spawn": {"ok": True, "model": "claude-opus-5-5", "effort": "high"},
            }

        # --- Part A: Fleet ceiling (max 3 per hour across whole fleet) ---
        accounts_5 = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "login_expires_at": now + 20 * 86400.0, "five_hour_pct": 10.0, "seven_day_pct": 15.0},
            {"id": "claude-3", "cli": "claude", "enabled": True, "logged_in": False, "auth_checked": True, "keychain_checked": True, "login_expires_at": now - 300.0, "login_ended": "time_limit"},
        ]
        five_seats = [
            {"name": f"worker-{c}", "cli": "claude", "account": "claude-3", "role": "worker", "state": "idle", "managed": True, "model": "claude-opus-5-5", "effort": "high"}
            for c in ("a", "b", "c", "d", "e")
        ]
        watchdog.run_watchdog_tick(
            now=now,
            sessions=five_seats,
            briefs=[],
            accounts=accounts_5,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        # Exactly 3 moved (worker-a, worker-b, worker-c); worker-d and worker-e capped!
        self.assertEqual([c["name"] for c in handoff_calls], ["worker-a", "worker-b", "worker-c"])
        move_lines = [m for to, m in sent_msgs if to == "chief-of-staff" and "Watchdog AUTO-RESEAT:" in m]
        self.assertEqual(len(move_lines), 3, move_lines)
        for line, expected_seat in zip(move_lines, ["worker-a", "worker-b", "worker-c"]):
            self.assertNotIn("\n", line)
            self.assertIn(expected_seat, line)
            self.assertIn("claude-3 -> claude-1", line)
            self.assertIn("time_limit", line)
        cap_lines = [m for to, m in sent_msgs if to == "chief-of-staff" and "AUTO-RESEAT CAPPED" in m]
        self.assertEqual(len(cap_lines), 1, cap_lines)
        self.assertIn("fleet ceiling", cap_lines[0].lower())
        self.assertIn("worker-d", cap_lines[0])
        self.assertIn("worker-e", cap_lines[0])
        cap_pushes = [p for p, t in sent_pushes if t == "claude-login-cap-fleet-claude-3"]
        self.assertEqual(len(cap_pushes), 1)
        self.assertEqual(cap_pushes[0]["tab"], "usage")
        self.assertEqual(cap_pushes[0]["kind"], "login_auto_reseat_capped")

        # Still inside 1h (+30m): worker-d & worker-e stay capped with 0 moves and 0 duplicate cap alerts
        remaining = [s for s in five_seats if s["name"] in ("worker-d", "worker-e")]
        watchdog.run_watchdog_tick(
            now=now + 1800.0,
            sessions=remaining,
            briefs=[],
            accounts=accounts_5,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        self.assertEqual(len(handoff_calls), 3)
        self.assertEqual(len([m for _, m in sent_msgs if "AUTO-RESEAT CAPPED" in m]), 1)

        # After 1h (+61m): window rolls over -> remaining 2 move cleanly with 1 chief line each!
        watchdog.run_watchdog_tick(
            now=now + 3660.0,
            sessions=remaining,
            briefs=[],
            accounts=accounts_5,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        self.assertEqual([c["name"] for c in handoff_calls], ["worker-a", "worker-b", "worker-c", "worker-d", "worker-e"])
        self.assertEqual(len([m for to, m in sent_msgs if to == "chief-of-staff" and "Watchdog AUTO-RESEAT:" in m]), 5)

        # --- Part B: Per-seat ceiling (max 1 per seat per 6h, even across accounts!) ---
        # worker-a was moved to claude-1 at `now`. At `now + 2h`, claude-1 also expires while claude-2 is healthy!
        sent_msgs.clear()
        sent_pushes.clear()
        handoff_calls.clear()
        t_2h = now + 2 * 3600.0
        accounts_2h = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": False, "auth_checked": True, "keychain_checked": True, "login_expires_at": t_2h - 60.0, "login_ended": "time_limit"},
            {"id": "claude-2", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "login_expires_at": t_2h + 20 * 86400.0, "five_hour_pct": 10.0, "seven_day_pct": 10.0},
        ]
        seat_on_c1 = [
            {"name": "worker-a", "cli": "claude", "account": "claude-1", "role": "worker", "state": "idle", "managed": True},
        ]
        watchdog.run_watchdog_tick(
            now=t_2h,
            sessions=seat_on_c1,
            briefs=[],
            accounts=accounts_2h,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        self.assertEqual(handoff_calls, [], "Per-seat 6h ceiling must block moving worker-a a second time at +2h")
        seat_cap_lines = [m for to, m in sent_msgs if to == "chief-of-staff" and "per-seat ceiling" in m.lower()]
        self.assertEqual(len(seat_cap_lines), 1, sent_msgs)
        self.assertIn("worker-a", seat_cap_lines[0])
        self.assertTrue(any(t == "claude-login-cap-seat-claude-1" for _, t in sent_pushes))

        # Still inside 6h (+4h): 0 moves, 0 duplicate cap spam
        watchdog.run_watchdog_tick(
            now=now + 4 * 3600.0,
            sessions=seat_on_c1,
            briefs=[],
            accounts=accounts_2h,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        self.assertEqual(handoff_calls, [])
        self.assertEqual(len([m for _, m in sent_msgs if "per-seat ceiling" in m.lower()]), 1)

        # Past 6h (+6h 10s): ceiling clears -> worker-a moves cleanly claude-1 -> claude-2 with 1 chief line!
        t_6h = now + 6 * 3600.0 + 10.0
        accounts_6h = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": False, "auth_checked": True, "keychain_checked": True, "login_expires_at": t_2h - 60.0, "login_ended": "time_limit"},
            {"id": "claude-2", "cli": "claude", "enabled": True, "logged_in": True, "auth_checked": True, "login_expires_at": t_6h + 20 * 86400.0, "five_hour_pct": 10.0, "seven_day_pct": 10.0},
        ]
        watchdog.run_watchdog_tick(
            now=t_6h,
            sessions=seat_on_c1,
            briefs=[],
            accounts=accounts_6h,
            enable_auto_probe=False,
            send_fn=fake_send,
            brief_fn=lambda **_kw: {"ok": True},
            webpush_fn=fake_push,
            handoff_fn=fake_handoff,
        )
        self.assertEqual([c["name"] for c in handoff_calls], ["worker-a"])
        self.assertEqual(handoff_calls[0]["target_account"], "claude-2")
        self.assertTrue(any("worker-a moved claude-1 -> claude-2" in m for to, m in sent_msgs if to == "chief-of-staff"))

    def test_15_page_or_tool_login_expired_never_strands_while_real_claude_banner_strands(self) -> None:
        now = 1_790_000_000.0
        accounts_ok = [{"id": "claude-3", "cli": "claude", "logged_in": True}]
        false_positive_screens: list[tuple[str, list[str]]] = [
            ("bare website text in tool output", ["⏺ mcp__browser__read_page()", "  ⎿  Login expired", "  ⎿  Please sign in again"]),
            ("tool output glyph with run /login", ["⏺ Bash(curl -s https://site.example/status)", "  ⎿  Login expired · Please run /login"]),
            ("multiline tool output without glyph on line 2", ["⏺ Bash(cat page.txt)", "  ⎿  Response:", "     Not logged in · Please run /login"]),
            ("json error payload", ['{"error": "Login expired · Please run /login"}']),
            ("html toast markup", ['<div class="toast">Login expired · Please run /login</div>']),
            ("table box-drawing border", ["│ Login expired · Please run /login │"]),
            ("stderr log line", ["stderr: Login expired · run /login"]),
            ("url prefixed line", ["https://site.example/login — Login expired · Please run /login"]),
            (
                "tool output above prompt with normal status bar",
                [
                    "⏺ mcp__browser__snapshot()",
                    "  ⎿  Login expired · Please run /login",
                    "────────────────────────────────────",
                    "❯",
                    "────────────────────────────────────",
                    "Opus 5.5 · demo · ctx 24%",
                ],
            ),
        ]
        for label, pty_lines in false_positive_screens:
            with self.subTest(case=label):
                self.assertIsNone(
                    watchdog.detect_auth_blocked("\n".join(pty_lines), footer_only=True),
                    f"Page/tool text must NEVER match detect_auth_blocked(footer_only=True): {label}",
                )
                sessions = [
                    {
                        "name": "demo-web-worker",
                        "cli": "claude",
                        "account": "claude-3",
                        "state": "idle+bg",
                        "last_snippet": "Checked page snapshot",
                        "orphaned": False,
                        "orphan": None,
                        "updated_at": now - 10.0,
                    },
                    {
                        "name": "demo-healthy-sib",
                        "cli": "claude",
                        "account": "claude-3",
                        "state": "working",
                        "last_snippet": "Running build",
                        "orphaned": False,
                        "orphan": None,
                        "updated_at": now - 5.0,
                    },
                ]
                with mock.patch.object(watchdog, "_last_claude_turn_auth_failed", return_value=(None, None)):
                    ev = watchdog.evaluate_watchdog(
                        sessions,
                        [],
                        watchdog.load_watchdog_state(),
                        now=now,
                        accounts=accounts_ok,
                        peek_fn=lambda nm, _lines=pty_lines: _lines if nm == "demo-web-worker" else [],
                    )
                    self.assertNotIn("demo-web-worker", ev["session_flags"], f"False flag for {label}: {ev['session_flags']}")
                    with mock.patch.object(watchdog, "evaluate_watchdog", return_value=ev):
                        watchdog.annotate_sessions_with_watchdog(sessions, [], now=now, accounts=accounts_ok)
                self.assertFalse(sessions[0]["orphaned"], f"Page/tool text falsely marked orphaned for {label}")
                self.assertIsNone(sessions[0]["orphan"])
                self.assertFalse(sessions[0]["blocked_auth"])

        # Claude Code's REAL sign-out banner (status bar or standalone below prompt) -> stranded when account is logged in!
        real_claude_screens: list[tuple[str, list[str]]] = [
            (
                "compact status bar below prompt",
                [
                    "⏺ Bash(echo ok)",
                    "  ⎿  ok",
                    "────────────────────────────────────",
                    "❯",
                    "────────────────────────────────────",
                    "Opus5.5·ctx14%Notloggedin·run/login",
                ],
            ),
            (
                "spaced status bar with profile prefix",
                [
                    "────────────────────────────────────",
                    "❯",
                    "────────────────────────────────────",
                    "claude-3 · Opus 5.5 · demo · ctx 14% · Not logged in · run /login",
                ],
            ),
            (
                "standalone Claude banner at prompt",
                [
                    "────────────────────────────────────",
                    "❯",
                    "────────────────────────────────────",
                    "Not logged in · Please run /login",
                ],
            ),
        ]
        for label, pty_lines in real_claude_screens:
            with self.subTest(real_case=label):
                self.assertEqual(
                    watchdog.detect_auth_blocked("\n".join(pty_lines), footer_only=True),
                    "Not logged in · Please run /login",
                    f"Real Claude banner must match: {label}",
                )
                sessions = [
                    {
                        "name": "demo-stranded-worker",
                        "cli": "claude",
                        "account": "claude-3",
                        "state": "idle",
                        "last_snippet": "Waiting for reply",
                        "orphaned": False,
                        "orphan": None,
                        "updated_at": now - 10.0,
                    },
                    {
                        "name": "demo-healthy-sib",
                        "cli": "claude",
                        "account": "claude-3",
                        "state": "working",
                        "last_snippet": "Running build",
                        "orphaned": False,
                        "orphan": None,
                        "updated_at": now - 5.0,
                    },
                ]
                with mock.patch.object(watchdog, "_last_claude_turn_auth_failed", return_value=(None, None)):
                    ev = watchdog.evaluate_watchdog(
                        sessions,
                        [],
                        watchdog.load_watchdog_state(),
                        now=now,
                        accounts=accounts_ok,
                        peek_fn=lambda nm, _lines=pty_lines: _lines if nm == "demo-stranded-worker" else [],
                    )
                    fl = ev["session_flags"].get("demo-stranded-worker") or {}
                    self.assertTrue(fl.get("functional_stranding"), f"Expected functional_stranding for {label}: {fl}")
                    self.assertFalse(fl.get("blocked_auth"))
                    with mock.patch.object(watchdog, "evaluate_watchdog", return_value=ev):
                        watchdog.annotate_sessions_with_watchdog(sessions, [], now=now, accounts=accounts_ok)
                self.assertTrue(sessions[0]["orphaned"], f"Real Claude banner must surface stranded for {label}")
                self.assertEqual((sessions[0]["orphan"] or {}).get("reason"), "functional_stranding")
                self.assertIs((sessions[0]["orphan"] or {}).get("access_lost"), True)
                self.assertFalse(sessions[0]["blocked_auth"])

    def test_16_stale_oauth_time_limit_turn_never_marks_keeper_seat_functionally_stranded_after_relogin(self) -> None:
        now = 1_790_000_000.0
        accounts_logged_in = [{"id": "claude-3", "cli": "claude", "logged_in": True}]
        accounts_logged_out = [{"id": "claude-3", "cli": "claude", "logged_in": False}]

        for phrase in (
            "Login reached its time limit · Please run /login",
            "Login expired · Please run /login",
            "OAuth token revoked · Please run /login",
        ):
            with self.subTest(oauth_phrase=phrase):
                tr_path = self.state_dir / f"demo-transcript-{abs(hash(phrase))}.jsonl"
                tr_path.write_text(
                    json.dumps(
                        {
                            "type": "assistant",
                            "isApiErrorMessage": True,
                            "message": {"content": [{"type": "text", "text": phrase}]},
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                sess_in = [
                    {
                        "name": "demo-keeper-worker",
                        "cli": "claude",
                        "account": "claude-3",
                        "state": "idle+bg",
                        "last_snippet": phrase,
                        "orphaned": False,
                        "orphan": None,
                        "updated_at": now - 600.0,
                    },
                    {
                        "name": "demo-healthy-sib",
                        "cli": "claude",
                        "account": "claude-3",
                        "state": "working",
                        "last_snippet": "Active after re-login",
                        "orphaned": False,
                        "orphan": None,
                        "updated_at": now - 5.0,
                    },
                ]
                with mock.patch("fleetd.messaging._claude_transcript_path", side_effect=lambda s: tr_path if s.get("name") == "demo-keeper-worker" else None):
                    tr_ok, tr_label = watchdog._last_claude_turn_auth_failed(sess_in[0])
                    self.assertTrue(tr_ok)
                    self.assertEqual(tr_label, phrase, "_last_claude_turn_auth_failed must preserve the real OAuth expiry label")

                    # Account is NOW logged in -> stale pre-relogin OAuth expiry MUST NOT trigger functional_stranding!
                    ev_in = watchdog.evaluate_watchdog(
                        sess_in,
                        [],
                        watchdog.load_watchdog_state(),
                        now=now,
                        accounts=accounts_logged_in,
                    )
                    fl_in = ev_in["session_flags"].get("demo-keeper-worker") or {}
                    self.assertFalse(fl_in.get("functional_stranding"), f"Stale OAuth expiry must not strand: {fl_in}")
                    self.assertFalse(fl_in.get("blocked_auth"))
                    watchdog.annotate_sessions_with_watchdog(sess_in, [], now=now, accounts=accounts_logged_in)
                    self.assertFalse(sess_in[0]["orphaned"])
                    self.assertIsNone(sess_in[0]["orphan"])
                    self.assertFalse(sess_in[0]["blocked_auth"])

                    # Account is genuinely logged out -> MUST still set blocked_auth (not orphaned/functional_stranding)!
                    sess_out = [dict(sess_in[0])]
                    ev_out = watchdog.evaluate_watchdog(
                        sess_out,
                        [],
                        watchdog.load_watchdog_state(),
                        now=now,
                        accounts=accounts_logged_out,
                    )
                    fl_out = ev_out["session_flags"].get("demo-keeper-worker") or {}
                    self.assertTrue(fl_out.get("blocked_auth"), f"Logged-out account must still block auth: {fl_out}")
                    self.assertFalse(fl_out.get("functional_stranding"))
                    watchdog.annotate_sessions_with_watchdog(sess_out, [], now=now, accounts=accounts_logged_out)
                    self.assertEqual(sess_out[0]["state"], "blocked:auth")
                    self.assertTrue(sess_out[0]["blocked_auth"])
                    self.assertFalse(sess_out[0]["orphaned"])

        # Contrast: genuine "Not logged in · Please run /login" isApiErrorMessage turn while account IS logged in
        # MUST still trigger functional_stranding (Keychain/TCC cutoff detection stays intact).
        tr_nli = self.state_dir / "demo-transcript-not-logged-in.jsonl"
        tr_nli.write_text(
            json.dumps(
                {
                    "type": "assistant",
                    "isApiErrorMessage": True,
                    "message": {"content": [{"type": "text", "text": "Not logged in · Please run /login"}]},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        sess_nli = [
            {
                "name": "demo-keychain-cut",
                "cli": "claude",
                "account": "claude-3",
                "state": "idle",
                "last_snippet": "Not logged in · Please run /login",
                "orphaned": False,
                "orphan": None,
                "updated_at": now - 60.0,
            },
            {
                "name": "demo-healthy-sib",
                "cli": "claude",
                "account": "claude-3",
                "state": "working",
                "last_snippet": "Healthy",
                "orphaned": False,
                "orphan": None,
                "updated_at": now - 5.0,
            },
        ]
        with mock.patch("fleetd.messaging._claude_transcript_path", side_effect=lambda s: tr_nli if s.get("name") == "demo-keychain-cut" else None):
            watchdog.annotate_sessions_with_watchdog(sess_nli, [], now=now, accounts=accounts_logged_in)
        self.assertTrue(sess_nli[0]["orphaned"])
        self.assertEqual((sess_nli[0]["orphan"] or {}).get("reason"), "functional_stranding")
        self.assertIs((sess_nli[0]["orphan"] or {}).get("access_lost"), True)


if __name__ == "__main__":
    unittest.main()
