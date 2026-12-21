"""Regression tests for Vault Agent Mode integration in Fleet Deck (`fleetd/vault.py`)."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import unittest
from unittest.mock import patch

from fleetd import vault


class TestVaultAgentMode(unittest.TestCase):
    def setUp(self) -> None:
        vault.invalidate_vault_cache()

    def tearDown(self) -> None:
        vault.invalidate_vault_cache()

    def test_01_collect_vault_state_parses_agent_mode_freeze_alerts_delegable_and_full_digest(self) -> None:
        agent_mode_summary = (
            "AGENT MODE ON: these sessions may approve on your behalf, without asking you:\n"
            "• lead-agent: every project\n"
            "• workspace-12: machine/* only\n"
            "At most 30 an hour, then back to you."
        )

        def fake_run(args, timeout=6.0, stdin_text=None):
            cmd = args[0]
            if cmd == "status":
                return 0, {
                    "ok": True,
                    "data": {
                        "version": "1.1",
                        "keys": 188,
                        "projects": 46,
                        "pendingApprovals": 2,
                        "dueWithin14Days": 1,
                        "agentMode": True,
                        "frozen": False,
                    },
                }
            if cmd == "ls":
                return 0, {"ok": True, "data": []}
            if cmd == "approvals":
                return 0, {
                    "ok": True,
                    "data": [
                        {
                            "id": "ap-mode01",
                            "kind": "policy",
                            "requestedBy": "lead-agent",
                            "createdAt": "2026-12-03T12:00:00Z",
                            "status": "pending",
                            "summary": agent_mode_summary,
                            "phoneOK": True,
                            "delegable": False,
                        },
                        {
                            "id": "ap-grant02",
                            "kind": "grant",
                            "requestedBy": "windmill-director",
                            "createdAt": "2026-12-03T12:01:00Z",
                            "status": "pending",
                            "summary": "Grant windmill-astra-load use on windmill/*",
                            "phoneOK": True,
                            "delegable": True,
                        },
                        {
                            "id": "ap-pk03",
                            "kind": "passkey",
                            "requestedBy": "owner",
                            "createdAt": "2026-12-03T11:59:00Z",
                            "status": "pending",
                            "summary": "Trust new passkey",
                            "phoneOK": False,
                            "delegable": False,
                        },
                    ],
                }
            if cmd == "due":
                return 0, {"ok": True, "data": []}
            if cmd == "policy":
                return 0, {
                    "ok": True,
                    "data": {
                        "agentMode": {
                            "on": True,
                            "delegates": {
                                "lead-agent": ["*"],
                                "workspace-12": ["machine"],
                            },
                            "capPerHour": 30,
                            "changedBy": "owner (iPhone, Face ID)",
                            "changedAt": "2026-12-03T12:00:00Z",
                        },
                        "frozen": None,
                    },
                }
            if cmd == "alerts":
                return 0, {
                    "ok": True,
                    "data": [
                        {
                            "id": "al-001",
                            "at": "2026-12-03T11:30:00Z",
                            "text": "Agent mode reached its cap (30 delegate approvals in an hour)",
                            "session": "lead-agent",
                        },
                        {
                            "id": "al-002",
                            "at": "2026-12-03T12:05:00Z",
                            "text": "worker-x used 9 different keys in the last hour",
                            "session": "worker-x",
                        },
                    ],
                }
            if cmd == "digest":
                return 0, {
                    "ok": True,
                    "message": "1 auto, 2 delegated, 1 decided, 1 first use, 2 alerts in 24h.",
                    "data": {
                        "auto": [{"ts": "2026-12-03T10:00:00Z", "actor": "s1", "detail": "auto ok"}],
                        "delegated": [{"ts": "2026-12-03T11:00:00Z", "actor": "lead-agent", "action": "grant", "detail": "delegate ok"}],
                        "decided": [{"id": "ap-old", "status": "done", "decidedBy": "owner", "summary": "done"}],
                        "firstUse": [{"ts": "2026-12-03T11:10:00Z", "actor": "s2", "detail": "s2 used p/K for the first time"}],
                        "alerts": [{"id": "al-002", "at": "2026-12-03T12:05:00Z", "text": "bulk keys"}],
                        "agentMode": [{"ts": "2026-12-03T12:00:00Z", "actor": "owner", "action": "agent-mode", "result": "on"}],
                    },
                }
            return 1, {"ok": False, "error": f"unexpected {args}"}

        with patch.object(vault, "_run_vault", side_effect=fake_run):
            st = vault.collect_vault_state(force_refresh=True)

        self.assertTrue(st["available"])
        self.assertTrue(st["agent_mode"]["on"])
        self.assertEqual(st["agent_mode"]["capPerHour"], 30)
        self.assertEqual(st["agent_mode"]["delegates"]["lead-agent"], ["*"])
        self.assertFalse(st["frozen"])
        self.assertIsNone(st["frozen_info"])

        by_id = {a["id"]: a for a in st["approvals"]}
        self.assertEqual(by_id["ap-mode01"]["summary"], agent_mode_summary)
        self.assertTrue(by_id["ap-mode01"]["phoneOK"])
        self.assertFalse(by_id["ap-mode01"]["delegable"])
        self.assertTrue(by_id["ap-grant02"]["phoneOK"])
        self.assertTrue(by_id["ap-grant02"]["delegable"])
        self.assertFalse(by_id["ap-pk03"]["phoneOK"])

        # Alerts preserve Vault's newest-last order and stable IDs
        self.assertEqual([a["id"] for a in st["alerts"]], ["al-001", "al-002"])
        self.assertEqual(st["alerts_count"], 2)

        # All 6 digest arrays parsed
        dd = st["digest_data"]
        self.assertEqual(len(dd["auto"]), 1)
        self.assertEqual(len(dd["delegated"]), 1)
        self.assertEqual(len(dd["decided"]), 1)
        self.assertEqual(len(dd["firstUse"]), 1)
        self.assertEqual(len(dd["alerts"]), 1)
        self.assertEqual(len(dd["agentMode"]), 1)

    def test_02_backwards_compatible_with_pre_agent_mode_vault(self) -> None:
        def fake_run(args, timeout=6.0, stdin_text=None):
            cmd = args[0]
            if cmd == "status":
                return 0, {"ok": True, "data": {"keys": 10, "projects": 2}}
            if cmd in ("ls", "approvals", "due"):
                return 0, {"ok": True, "data": []}
            if cmd == "digest":
                return 0, {"ok": True, "data": [{"at": "2026-12-03T10:00:00Z", "actor": "s1", "summary": "legacy"}]}
            # Older vault rejects unknown `alerts` or `policy`
            return 2, {"ok": False, "error": f"unknown command: {cmd}"}

        with patch.object(vault, "_run_vault", side_effect=fake_run):
            st = vault.collect_vault_state(force_refresh=True)

        self.assertTrue(st["available"])
        self.assertFalse(st["agent_mode"]["on"])
        self.assertFalse(st["frozen"])
        self.assertEqual(st["alerts"], [])
        self.assertEqual(len(st["digest"]), 1)
        self.assertEqual(len(st["digest_data"]["auto"]), 1)
        self.assertEqual(st["digest_data"]["delegated"], [])

    def test_03_freeze_unfreeze_and_agent_mode_off_ops(self) -> None:
        calls: list[list[str]] = []

        def fake_run(args, timeout=6.0, stdin_text=None):
            calls.append(list(args))
            cmd = args[0]
            if cmd == "freeze":
                return 0, {"ok": True, "message": "Vault is FROZEN"}
            if cmd == "unfreeze":
                return 3, {"ok": False, "pending": "ap-unfrz99", "message": "Waiting for owner to approve (ap-unfrz99)"}
            if cmd == "agent-mode":
                return 0, {"ok": True, "message": "Agent mode is OFF."}
            if cmd == "status":
                return 0, {"ok": True, "data": {"keys": 1, "agentMode": False, "frozen": True}}
            if cmd == "policy":
                return 0, {"ok": True, "data": {"frozen": {"by": "Fleet Deck", "at": "2026-12-03T12:10:00Z", "reason": "Stop"}}}
            return 0, {"ok": True, "data": []}

        with patch.object(vault, "_run_vault", side_effect=fake_run):
            fr = vault.freeze_vault(reason="Stop")
            uf = vault.unfreeze_vault()
            am = vault.turn_agent_mode_off()

        self.assertTrue(fr["ok"])
        self.assertTrue(fr["vault"]["frozen"])
        self.assertEqual(fr["vault"]["frozen_info"]["by"], "Fleet Deck")
        self.assertTrue(uf["ok"])
        self.assertTrue(uf["queued"])
        self.assertEqual(uf["pending"], "ap-unfrz99")
        self.assertTrue(am["ok"])
        self.assertIn("OFF", am["message"])
        self.assertIn(["freeze", "--reason", "Stop", "--json"], calls)
        self.assertIn(["unfreeze", "--json"], calls)
        self.assertIn(["agent-mode", "off", "--json"], calls)

    def test_04_turning_it_back_on_is_titled_in_sentence_case(self) -> None:
        for item in (
            {"kind": "policy", "details": [{"op": "agent-mode-on", "delegates": {"atlas-lead": ["demo"]}, "capPerHour": 12}]},
            {"kind": "agent-mode", "summary": "Turn Agent Mode back on"},
        ):
            self.assertEqual(vault.format_vault_approval_plain(item)["headline"], "Turn agent mode back on", item)


if __name__ == "__main__":
    unittest.main()
