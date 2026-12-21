"""Tests for Item 5: Account Identity Check (expected_email, duplicate/mismatch detection,
masked doctor output, zero-email Deck alerts, chief-of-staff watchdog dedupe, ONE-pool
usage meters & placement, and repo-wide no-real-email audit).
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_FLEET = REPO_ROOT / "bin" / "fleet"
AUDIT_PY = REPO_ROOT / "tools" / "audit_public_export.py"

from fleetd import bug_watcher, config, profiles, projects, server, spawner, trip, usage, watchdog  # noqa: E402
from tests import _email_audit  # noqa: E402


def _load_audit_module():
    spec = importlib.util.spec_from_file_location("audit_public_export_mod", AUDIT_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AccountIdentityTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-acct-identity-")
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.state = self.root / "state"
        self.home.mkdir(parents=True, exist_ok=True)
        self.state.mkdir(parents=True, exist_ok=True)
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "FLEET_STATE_DIR": str(self.state),
                "FLEET_ISOLATED": "1",
                "FLEET_NO_DAEMON": "1",
            },
            clear=False,
        )
        self._env_patch.start()
        config.ensure_dirs()
        self.accounts = [
            {
                "id": "claude-1",
                "label": "Claude 1 (primary)",
                "cli": "claude",
                "config_dir": str(self.home / ".claude"),
                "is_default": True,
                "enabled": True,
            },
            {
                "id": "claude-2",
                "label": "Claude 2",
                "cli": "claude",
                "config_dir": str(self.home / ".claude-profiles" / "claude-2"),
                "is_default": False,
                "enabled": True,
            },
            {
                "id": "claude-3",
                "label": "Claude 3",
                "cli": "claude",
                "config_dir": str(self.home / ".claude-profiles" / "claude-3"),
                "is_default": False,
                "enabled": True,
            },
            {
                "id": "claude-4",
                "label": "Claude 4",
                "cli": "claude",
                "config_dir": str(self.home / ".claude-profiles" / "claude-4"),
                "is_default": False,
                "enabled": True,
            },
            {
                "id": "codex",
                "label": "Codex",
                "cli": "codex",
                "config_dir": str(self.home / ".codex"),
                "is_default": True,
                "enabled": True,
            },
        ]
        config.save_accounts(self.accounts)

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()


class ExpectedEmailAndCliTests(AccountIdentityTestBase):
    def test_mask_email_style(self) -> None:
        self.assertEqual(profiles.mask_email("alice.smith@example.com"), "a\u2026@example.com")
        self.assertEqual(profiles.mask_email("BOB@EXAMPLE.COM"), "b\u2026@example.com")
        self.assertEqual(profiles.mask_email("x@example.org"), "x\u2026@example.org")
        self.assertEqual(profiles.mask_email(""), "")
        self.assertEqual(profiles.mask_email(None), "")

    def test_cli_accounts_expect_stores_in_accounts_json_only_and_masks_output(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        r = subprocess.run(
            [sys.executable, str(BIN_FLEET), "accounts", "expect", "claude-1", "Alice.One@Example.com"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        # Terminal output masks the address and never echoes the full raw email
        self.assertIn("a\u2026@example.com", r.stdout)
        self.assertNotIn("alice.one@example.com", r.stdout.lower())

        stored = {a["id"]: a for a in config.load_accounts()}
        self.assertEqual(stored["claude-1"].get("expected_email"), "alice.one@example.com")
        self.assertEqual(os.stat(self.state / "accounts.json").st_mode & 0o777, 0o600)

        # Audit log records only masked address, never raw email
        audit_text = (self.state / "logs" / "accounts-audit.jsonl").read_text(encoding="utf-8")
        audit_rec = json.loads(audit_text.strip().splitlines()[-1])
        self.assertEqual(audit_rec.get("expected_masked"), "a\u2026@example.com")
        self.assertIn("a\u2026@example.com", audit_text)
        self.assertNotIn("alice.one@example.com", audit_text.lower())

        # Clearing expected_email removes it cleanly
        r2 = subprocess.run(
            [sys.executable, str(BIN_FLEET), "accounts", "expect", "claude-1", "clear"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(r2.returncode, 0, msg=r2.stdout + r2.stderr)
        stored2 = {a["id"]: a for a in config.load_accounts()}
        self.assertNotIn("expected_email", stored2["claude-1"])

    def test_cli_accounts_expect_rejects_bad_slot_and_bad_email(self) -> None:
        with self.assertRaises(ValueError):
            profiles.set_account_expected_email("claude-99", "a@example.com")
        with self.assertRaises(ValueError):
            profiles.set_account_expected_email("claude-1", "not-an-email")


class IdentityEvaluationTests(AccountIdentityTestBase):
    def test_duplicate_detected_by_email_exact_wording_and_ignores_cross_cli_or_disabled(self) -> None:
        accts = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "email": "shared@example.com"},
            {"id": "claude-2", "cli": "claude", "enabled": True, "logged_in": True, "email": "two@example.com"},
            {"id": "claude-3", "cli": "claude", "enabled": False, "logged_in": True, "email": "shared@example.com"},
            {"id": "claude-4", "cli": "claude", "enabled": True, "logged_in": True, "email": "SHARED@EXAMPLE.COM"},
            # Same email on a DIFFERENT CLI (codex) is normal and must NOT trigger a duplicate
            {"id": "codex", "cli": "codex", "enabled": True, "logged_in": True, "email": "shared@example.com"},
        ]
        ev = usage.evaluate_account_identities(accts)
        dup_alerts = [a for a in ev["alerts"] if a["kind"] == "duplicate_account"]
        self.assertEqual(len(dup_alerts), 1)
        self.assertEqual(dup_alerts[0]["message"], "claude-1 is signed into the same account as claude-4")
        self.assertEqual(dup_alerts[0]["accounts"], ["claude-1", "claude-4"])
        self.assertNotIn("@", dup_alerts[0]["message"])

    def test_duplicate_detected_by_account_uuid_even_without_email(self) -> None:
        accts = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "email": None, "account_uuid": "uuid-same-1234"},
            {"id": "claude-4", "cli": "claude", "enabled": True, "logged_in": True, "email": None, "account_uuid": "UUID-SAME-1234"},
        ]
        ev = usage.evaluate_account_identities(accts)
        self.assertEqual(len(ev["alerts"]), 1)
        self.assertEqual(ev["alerts"][0]["kind"], "duplicate_account")
        self.assertEqual(ev["alerts"][0]["message"], "claude-1 is signed into the same account as claude-4")

    def test_unexpected_account_detected_exact_wording(self) -> None:
        accts = [
            {
                "id": "claude-1",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four@example.com",
                "expected_email": "one@example.com",
            },
            {
                "id": "claude-4",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four@example.com",
                "expected_email": "four@example.com",
            },
        ]
        ev = usage.evaluate_account_identities(accts)
        msgs = [a["message"] for a in ev["alerts"]]
        self.assertIn("claude-1 is signed into the same account as claude-4", msgs)
        self.assertIn("claude-1 is signed into a different account than expected", msgs)
        # claude-4 matches its own expected_email, so no mismatch alert for claude-4
        self.assertNotIn("claude-4 is signed into a different account than expected", msgs)
        for al in ev["alerts"]:
            self.assertNotIn("@", al["message"])

    def test_logged_out_slot_does_not_trigger_mismatch_or_duplicate(self) -> None:
        accts = [
            {"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": False, "email": "four@example.com", "expected_email": "one@example.com"},
            {"id": "claude-4", "cli": "claude", "enabled": True, "logged_in": True, "email": "four@example.com", "expected_email": "four@example.com"},
        ]
        ev = usage.evaluate_account_identities(accts)
        self.assertEqual(ev["alerts"], [])

    def test_probe_claude_auth_captures_account_uuid(self) -> None:
        acc = self.accounts[0]
        fake_stdout = json.dumps(
            {
                "loggedIn": True,
                "email": "acct1@example.com",
                "accountUuid": "acc-uuid-1111",
                "subscriptionType": "max",
            }
        )
        with mock.patch.object(profiles.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=fake_stdout, stderr="")):
            st = profiles._probe_claude_auth(acc)
        self.assertTrue(st["logged_in"])
        self.assertEqual(st["email"], "acct1@example.com")
        self.assertEqual(st["account_uuid"], "acc-uuid-1111")


class DoctorAndDeckAlertTests(AccountIdentityTestBase):
    def test_doctor_fails_on_duplicate_and_mismatch_with_masked_emails_only(self) -> None:
        fake_statuses = [
            {
                "id": "claude-1",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.acct@example.com",
                "expected_email": "one.acct@example.com",
                "account_uuid": "uuid-4",
            },
            {
                "id": "claude-4",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.acct@example.com",
                "expected_email": "four.acct@example.com",
                "account_uuid": "uuid-4",
            },
        ]
        with mock.patch.object(trip, "account_statuses", return_value=fake_statuses):
            doc = trip.run_doctor()
        self.assertFalse(doc["all_ok"])
        chk = next((c for c in doc["checks"] if c["name"] == "Account identity"), None)
        self.assertIsNotNone(chk)
        self.assertFalse(chk["ok"])
        self.assertEqual(chk.get("severity"), "fail")
        self.assertIn("claude-1 is signed into the same account as claude-4", chk["detail"])
        self.assertIn("claude-1 is signed into a different account than expected", chk["detail"])
        # Masked emails may appear in terminal doctor, NEVER raw full addresses!
        self.assertIn("f\u2026@example.com", chk["detail"])
        self.assertIn("o\u2026@example.com", chk["detail"])
        blob = json.dumps(doc)
        self.assertNotIn("four.acct@example.com", blob)
        self.assertNotIn("one.acct@example.com", blob)

    def test_doctor_passes_when_accounts_distinct_and_match_expected(self) -> None:
        fake_statuses = [
            {
                "id": "claude-1",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "one.acct@example.com",
                "expected_email": "one.acct@example.com",
                "account_uuid": "uuid-1",
            },
            {
                "id": "claude-4",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.acct@example.com",
                "expected_email": "four.acct@example.com",
                "account_uuid": "uuid-4",
            },
        ]
        with mock.patch.object(trip, "account_statuses", return_value=fake_statuses):
            doc = trip.run_doctor()
        chk = next((c for c in doc["checks"] if c["name"] == "Account identity"), None)
        self.assertIsNotNone(chk)
        self.assertTrue(chk["ok"])
        blob = json.dumps(doc)
        self.assertNotIn("one.acct@example.com", blob)
        self.assertNotIn("four.acct@example.com", blob)

    def test_deck_state_surfaces_alerts_without_any_email_raw_or_masked(self) -> None:
        raw_accounts = [
            {
                "id": "claude-1",
                "label": "Claude 1",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.secret@example.com",
                "expected_email": "one.secret@example.com",
                "account_uuid": "uuid-4444",
                "five_hour_pct": 12.0,
                "seven_day_pct": 18.0,
                "five_hour_reset_text": "3h",
                "seven_day_reset_text": "4d",
                "scoped_limits": [],
                "note": None,
            },
            {
                "id": "claude-4",
                "label": "Claude 4",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.secret@example.com",
                "expected_email": "four.secret@example.com",
                "account_uuid": "uuid-4444",
                "five_hour_pct": 91.0,
                "seven_day_pct": 84.0,
                "five_hour_reset_text": "2h",
                "seven_day_reset_text": "2d",
                "scoped_limits": [],
                "note": None,
            },
        ]
        merged_accts, alerts, pools = usage.apply_account_identity_checks(raw_accounts)
        raw_payload = {
            "accounts": merged_accts,
            "account_identity_alerts": alerts,
            "account_pools": pools,
            "sessions": [],
            "parked": [],
            "briefs": [],
            "system": {"disk_free_gb": 100},
            "capabilities": dict(server.FLEET_FEATURE_CAPABILITIES),
        }
        clean = server.sanitize_deck_state_payload(raw_payload)
        self.assertTrue(clean["capabilities"].get("account_identity_alerts"))
        self.assertEqual(len(clean["account_identity_alerts"]), 2)
        msgs = [a["message"] for a in clean["account_identity_alerts"]]
        self.assertIn("claude-1 is signed into the same account as claude-4", msgs)
        self.assertIn("claude-1 is signed into a different account than expected", msgs)
        self.assertEqual(len(clean["account_pools"]), 1)

        # ZERO email addresses (neither raw nor masked) and zero account_uuid/expected_email on Deck!
        blob = json.dumps(clean)
        self.assertNotIn("@", blob)
        self.assertNotIn("four.secret", blob)
        self.assertNotIn("one.secret", blob)
        self.assertNotIn("uuid-4444", blob)
        for acc in clean["accounts"]:
            self.assertNotIn("email", acc)
            self.assertNotIn("expected_email", acc)
            self.assertNotIn("account_uuid", acc)

        # Also verify Deck /api/doctor scrubs even masked emails
        scrubbed_doc = server._scrub_deck_text(
            "claude-1 is signed into the same account as claude-4 (f\u2026@example.com)"
        )
        self.assertNotIn("@example.com", scrubbed_doc)
        self.assertNotIn("f\u2026@", scrubbed_doc)

    def test_http_api_state_and_doctor_enforce_deck_email_privacy(self) -> None:
        import urllib.request

        raw_accounts = [
            {
                "id": "claude-1",
                "label": "Claude 1",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.secret@example.com",
                "expected_email": "one.secret@example.com",
                "account_uuid": "uuid-4444",
                "five_hour_pct": 12.0,
                "seven_day_pct": 18.0,
                "five_hour_reset_text": "3h",
                "seven_day_reset_text": "4d",
                "scoped_limits": [],
                "note": None,
            },
            {
                "id": "claude-4",
                "label": "Claude 4",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.secret@example.com",
                "expected_email": "four.secret@example.com",
                "account_uuid": "uuid-4444",
                "five_hour_pct": 91.0,
                "seven_day_pct": 84.0,
                "five_hour_reset_text": "2h",
                "seven_day_reset_text": "2d",
                "scoped_limits": [],
                "note": None,
            },
        ]
        merged_accts, alerts, pools = usage.apply_account_identity_checks(raw_accounts)
        raw_state = {
            "accounts": merged_accts,
            "account_identity_alerts": alerts,
            "account_pools": pools,
            "sessions": [],
            "parked": [],
            "briefs": [],
            "stale_briefs": [],
            "proposals": [],
            "system": {"disk_free_gb": 100},
            "capabilities": dict(server.FLEET_FEATURE_CAPABILITIES),
        }
        fake_statuses = [
            {
                "id": "claude-1",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.secret@example.com",
                "expected_email": "one.secret@example.com",
                "account_uuid": "uuid-4444",
            },
            {
                "id": "claude-4",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.secret@example.com",
                "expected_email": "four.secret@example.com",
                "account_uuid": "uuid-4444",
            },
        ]

        async def _run() -> None:
            with (
                mock.patch.object(server, "build_state_payload", return_value=raw_state),
                mock.patch.object(trip, "account_statuses", return_value=fake_statuses),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()

                def _get(path: str, headers: dict[str, str] | None = None):
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers or {}, method="GET")
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                try:
                    st_deck, body_deck = await asyncio.to_thread(_get, "/api/state")
                    self.assertEqual(st_deck, 200)
                    self.assertEqual(len(body_deck["account_identity_alerts"]), 2)
                    self.assertNotIn("@", json.dumps(body_deck))

                    st_doc_deck, doc_deck = await asyncio.to_thread(_get, "/api/doctor")
                    self.assertEqual(st_doc_deck, 200)
                    self.assertNotIn("@", json.dumps(doc_deck))

                    st_doc_cli, doc_cli = await asyncio.to_thread(
                        _get, "/api/doctor", {"Authorization": f"Bearer {tok}"}
                    )
                    self.assertEqual(st_doc_cli, 200)
                    id_chk = next(c for c in doc_cli["checks"] if c["name"] == "Account identity")
                    self.assertFalse(id_chk["ok"])
                    self.assertIn("f\u2026@example.com", id_chk["detail"])
                    self.assertNotIn("four.secret@example.com", json.dumps(doc_cli))
                finally:
                    await srv.close()

        asyncio.run(_run())


class WatchdogChiefAlertTests(AccountIdentityTestBase):
    def test_watchdog_sends_one_chief_line_per_incident_no_emails_and_resets_after_clear(self) -> None:
        sent: list[tuple[str, str]] = []

        def fake_send(target: str, message: str, **_kw):
            sent.append((target, message))
            return {"ok": True}

        dup_accts = [
            {
                "id": "claude-1",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.acct@example.com",
                "expected_email": "one.acct@example.com",
            },
            {
                "id": "claude-4",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.acct@example.com",
                "expected_email": "four.acct@example.com",
            },
        ]

        # Tick 1: fires ONE line per incident to chief-of-staff (2 incidents: dup + mismatch)
        watchdog.run_watchdog_tick(
            now=1000.0,
            sessions=[],
            briefs=[],
            accounts=dup_accts,
            enable_auto_probe=False,
            send_fn=fake_send,
        )
        chief_msgs = [m for t, m in sent if t == "chief-of-staff"]
        self.assertEqual(len(chief_msgs), 2, msg=chief_msgs)
        joined = "\n".join(chief_msgs)
        self.assertIn("claude-1 is signed into the same account as claude-4", joined)
        self.assertIn("claude-1 is signed into a different account than expected", joined)
        self.assertNotIn("@", joined)
        self.assertNotIn("four.acct", joined)
        self.assertNotIn("one.acct", joined)

        # Tick 2 (same incident still ongoing): ZERO duplicate lines!
        watchdog.run_watchdog_tick(
            now=1030.0,
            sessions=[],
            briefs=[],
            accounts=dup_accts,
            enable_auto_probe=False,
            send_fn=fake_send,
        )
        self.assertEqual(len([m for t, m in sent if t == "chief-of-staff"]), 2)

        # Tick 3 (resolved — claude-1 re-logged into its own account): clears state
        clean_accts = [
            {
                "id": "claude-1",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "one.acct@example.com",
                "expected_email": "one.acct@example.com",
            },
            {
                "id": "claude-4",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four.acct@example.com",
                "expected_email": "four.acct@example.com",
            },
        ]
        watchdog.run_watchdog_tick(
            now=1060.0,
            sessions=[],
            briefs=[],
            accounts=clean_accts,
            enable_auto_probe=False,
            send_fn=fake_send,
        )
        self.assertEqual(len([m for t, m in sent if t == "chief-of-staff"]), 2)

        # Tick 4 (new recurrence later): alerts fresh (1 line per incident again)
        watchdog.run_watchdog_tick(
            now=1090.0,
            sessions=[],
            briefs=[],
            accounts=dup_accts,
            enable_auto_probe=False,
            send_fn=fake_send,
        )
        self.assertEqual(len([m for t, m in sent if t == "chief-of-staff"]), 4)


class OnePoolUsageAndPlacementTests(AccountIdentityTestBase):
    def _sample_dup_accounts(self) -> list[dict]:
        return [
            {
                "id": "claude-1",
                "label": "Claude 1",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four@example.com",
                "expected_email": "one@example.com",
                "five_hour_pct": 10.0,  # stale low cache on claude-1!
                "seven_day_pct": 15.0,
                "five_hour_reset_text": "4h",
                "seven_day_reset_text": "5d",
                "scoped_limits": [{"name": "Fable", "percent": 20.0, "reset_text": "5d"}],
                "unprobed": False,
                "note": None,
            },
            {
                "id": "claude-2",
                "label": "Claude 2",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "two@example.com",
                "expected_email": "two@example.com",
                "five_hour_pct": 55.0,
                "seven_day_pct": 40.0,
                "five_hour_reset_text": "2h",
                "seven_day_reset_text": "3d",
                "scoped_limits": [],
                "unprobed": False,
                "note": None,
            },
            {
                "id": "claude-3",
                "label": "Claude 3",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "three@example.com",
                "expected_email": "three@example.com",
                "five_hour_pct": 70.0,
                "seven_day_pct": 60.0,
                "five_hour_reset_text": "1h",
                "seven_day_reset_text": "2d",
                "scoped_limits": [],
                "unprobed": False,
                "note": None,
            },
            {
                "id": "claude-4",
                "label": "Claude 4",
                "cli": "claude",
                "enabled": True,
                "logged_in": True,
                "email": "four@example.com",
                "expected_email": "four@example.com",
                "five_hour_pct": 92.0,  # real utilization of the shared account!
                "seven_day_pct": 96.0,
                "five_hour_reset_text": "45m",
                "seven_day_reset_text": "1d",
                "scoped_limits": [{"name": "Fable", "percent": 98.0, "reset_text": "1d"}],
                "unprobed": False,
                "note": None,
            },
        ]

    def test_meters_merge_duplicate_pair_into_one_pool(self) -> None:
        merged, alerts, pools = usage.apply_account_identity_checks(self._sample_dup_accounts())
        by_id = {a["id"]: a for a in merged}

        # 4 Claude slots -> 3 distinct pools!
        claude_pools = [p for p in pools if p["cli"] == "claude"]
        self.assertEqual(len(claude_pools), 3)
        dup_pool = next(p for p in claude_pools if p["duplicate"])
        self.assertEqual(dup_pool["accounts"], ["claude-1", "claude-4"])
        self.assertEqual(dup_pool["canonical"], "claude-4")  # matches expected_email
        self.assertEqual(dup_pool["five_hour_pct"], 92.0)
        self.assertEqual(dup_pool["seven_day_pct"], 96.0)

        # Both claude-1 and claude-4 carry the merged meter (never stale 10% on claude-1!)
        self.assertEqual(by_id["claude-1"]["five_hour_pct"], 92.0)
        self.assertEqual(by_id["claude-1"]["seven_day_pct"], 96.0)
        self.assertEqual(by_id["claude-4"]["five_hour_pct"], 92.0)
        self.assertEqual(by_id["claude-4"]["seven_day_pct"], 96.0)
        self.assertEqual(by_id["claude-1"]["shared_pool_with"], ["claude-4"])
        self.assertEqual(by_id["claude-4"]["shared_pool_with"], ["claude-1"])
        self.assertEqual(by_id["claude-1"]["pool_id"], by_id["claude-4"]["pool_id"])
        self.assertTrue(by_id["claude-1"]["pool_secondary"])
        self.assertTrue(by_id["claude-4"]["pool_canonical"])
        # Scoped limits merged too
        fable_c1 = next(s for s in by_id["claude-1"]["scoped_limits"] if s["name"] == "Fable")
        self.assertEqual(fable_c1["percent"], 98.0)

    def test_placement_and_recovery_treat_duplicate_pair_as_one_pool(self) -> None:
        raw = self._sample_dup_accounts()
        # Even though claude-1's raw cache says 10%, merged pool is 96% -> placement MUST pick claude-2 (55%)!
        chosen = bug_watcher.select_best_claude_account(preferred="claude-1", usage_data={"accounts": raw})
        self.assertEqual(chosen, "claude-2")

        # Direct pick_account_for_placement avoiding claude-1 ALSO excludes claude-4 (same pool)!
        # Set claude-4 & claude-1 low (20%), claude-2 higher (55%), claude-3 (70%) -> avoiding claude-1 must NOT pick claude-4!
        low_dup = [dict(a) for a in raw]
        low_dup[0]["five_hour_pct"], low_dup[0]["seven_day_pct"] = 20.0, 20.0
        low_dup[3]["five_hour_pct"], low_dup[3]["seven_day_pct"] = 20.0, 20.0
        picked = usage.pick_account_for_placement("claude", avoid_accounts={"claude-1"}, usage_data={"accounts": low_dup})
        self.assertEqual(picked, "claude-2")

        # pick_recovery_account for a session on claude-1 must NEVER pick claude-4 (same pool)!
        merged_low, _, _ = usage.apply_account_identity_checks(low_dup)
        rec = projects.pick_recovery_account({"cli": "claude", "account": "claude-1"}, merged_low)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["id"], "claude-2")

        # handoff_session refuses moving a session from claude-1 to claude-4 while they share one account
        tok = config.get_or_create_auth_token()
        fake_sess = {"name": "s1", "cli": "claude", "account": "claude-1", "cwd": str(self.root)}
        with (
            mock.patch.object(spawner, "find_exact_session", return_value=fake_sess),
            mock.patch.object(spawner, "collect_all_usage", return_value={"accounts": merged_low}),
        ):
            with self.assertRaises(ValueError) as ctx:
                spawner.handoff_session("s1", target_account="claude-4", owner_token=tok)
        self.assertIn("same account", str(ctx.exception).lower())


class RepoNoRealEmailAuditTests(unittest.TestCase):
    def test_audit_scanner_catches_real_emails_and_allows_example_domains(self) -> None:
        scanner = _load_audit_module() if AUDIT_PY.is_file() else _email_audit
        # Catch real provider & arbitrary non-example domains
        fake_gmail = "real.user" + "@gmail.com"
        fake_corp = "alice" + "@acme-corp.org"
        sample_lines = [
            "ok: owner@example.com test@example.test",
            f"bad1: {fake_gmail}",
            f"bad2: {fake_corp}",
        ]
        if hasattr(scanner, "ALLOWED_PUBLIC_BOT_EMAILS"):
            allowed_bot = next(iter(scanner.ALLOWED_PUBLIC_BOT_EMAILS))
            sample_lines.insert(1, f"bot: {allowed_bot}")
            expected_bad_lines = [3, 4]
        else:
            expected_bad_lines = [2, 3]
        hits = scanner.find_real_emails_in_text("\n".join(sample_lines) + "\n")
        self.assertEqual(len(hits), 2, msg=hits)
        lines = [ln for ln, _ in hits]
        self.assertEqual(lines, expected_bad_lines)

        # Shared path-scoped synthetic Vault fixture allowlist applies ONLY to its exact paths
        self.assertIs(scanner.ALLOWED_SYNTHETIC_EMAILS_BY_PATH, _email_audit.ALLOWED_SYNTHETIC_EMAILS_BY_PATH)
        for relpath, addrs in scanner.ALLOWED_SYNTHETIC_EMAILS_BY_PATH.items():
            for addr in addrs:
                self.assertEqual(scanner.find_real_emails_in_text(f"fixture: {addr}\n", relpath=relpath), [])
                self.assertEqual(len(scanner.find_real_emails_in_text(f"leaked: {addr}\n", relpath="other/file.txt")), 1)

    def test_no_real_email_anywhere_in_tracked_repo(self) -> None:
        # Both private repo (`tools/audit_public_export.py`) and exported public repo share the
        # single `tests._email_audit` definition (`ALLOWED_SYNTHETIC_EMAILS_BY_PATH`, etc.).
        scanner = _load_audit_module() if AUDIT_PY.is_file() else _email_audit
        findings = scanner.scan_repo_for_real_emails(REPO_ROOT)
        formatted = [f"{rel}:{ln} ({profiles.mask_email(addr)})" for rel, ln, addr in findings]
        self.assertEqual(
            findings,
            [],
            msg=f"Real (non-example) email(s) found in tracked repo files: {formatted}",
        )


if __name__ == "__main__":
    unittest.main()
