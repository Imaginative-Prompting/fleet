"""Tests for Vault approval decision notifications to requestedBy and phoneOK-only gating (no kind allowlist)."""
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
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fleetd import vault as vault_mod


class TestVaultApprovalNotifyAndPhoneOK(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_state = os.environ.get("FLEET_STATE_DIR")
        self._old_no_notify = os.environ.pop("FLEET_VAULT_NO_NOTIFY", None)
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        vault_mod.invalidate_vault_cache()

    def tearDown(self) -> None:
        if self._old_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._old_state
        if self._old_no_notify is not None:
            os.environ["FLEET_VAULT_NO_NOTIFY"] = self._old_no_notify
        vault_mod.invalidate_vault_cache()
        self._tmp.cleanup()

    def test_baseline_then_pending_to_done_and_denied_notifies_once(self) -> None:
        now = 1_800_000_000.0
        old_iso = datetime.fromtimestamp(now - 3600, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        cur_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat().replace("+00:00", "Z")

        sent: list[tuple[str, str, str]] = []

        def fake_find(name: str):
            return {"name": name} if name in ("vault", "lead-agent") else None

        def fake_send(target: str, text: str, sender: str = "fleet", interrupt: bool = False):
            sent.append((target, text, sender))
            return {"ok": True}

        with mock.patch("fleetd.messaging.find_exact_session", side_effect=fake_find), \
             mock.patch("fleetd.messaging.send_message", side_effect=fake_send):
            # Poll 1 (baseline): old history must NOT send; pending items are tracked
            pending_1 = [
                {
                    "id": "ap-rel1",
                    "kind": "release",
                    "requestedBy": "vault",
                    "status": "pending",
                    "summary": "Install Vault update: commit 3a8dea5",
                    "phoneOK": True,
                },
                {
                    "id": "ap-gr1",
                    "kind": "grant",
                    "requestedBy": "lead-agent",
                    "status": "pending",
                    "summary": "• Line one\n• Line two",
                    "phoneOK": True,
                },
            ]
            history_1 = [
                {
                    "id": "ap-old",
                    "kind": "push",
                    "requestedBy": "vault",
                    "status": "done",
                    "decidedBy": "owner (iPhone, Face ID)",
                    "decidedAt": old_iso,
                    "summary": "Old already decided approval",
                    "phoneOK": True,
                }
            ]
            r1 = vault_mod.notify_decided_vault_approvals(pending_1, history_1, now=now)
            self.assertEqual(r1, [])
            self.assertEqual(sent, [])

            # Poll 2: ap-rel1 approved on Deck, ap-gr1 denied on Mac
            history_2 = [
                {
                    "id": "ap-rel1",
                    "kind": "release",
                    "requestedBy": "vault",
                    "status": "done",
                    "decidedBy": "owner (iPhone, Face ID)",
                    "decidedAt": cur_iso,
                    "summary": "Install Vault update: commit 3a8dea5",
                    "phoneOK": True,
                },
                {
                    "id": "ap-gr1",
                    "kind": "grant",
                    "requestedBy": "lead-agent",
                    "status": "denied",
                    "decidedBy": "owner (Vault menu, Touch ID)",
                    "decidedAt": cur_iso,
                    "summary": "• Line one\n• Line two",
                    "phoneOK": True,
                },
                *history_1,
            ]
            r2 = vault_mod.notify_decided_vault_approvals([], history_2, now=now + 5)
            self.assertEqual(len(r2), 2)
            self.assertEqual(
                sent[0],
                ("vault", "ap-rel1 approved by owner (iPhone, Face ID): Install Vault update: commit 3a8dea5", "vault"),
            )
            self.assertEqual(
                sent[1],
                ("lead-agent", "ap-gr1 denied by owner (Vault menu, Touch ID): • Line one • Line two", "vault"),
            )

            # Poll 3: repeating same history must NOT duplicate
            r3 = vault_mod.notify_decided_vault_approvals([], history_2, now=now + 10)
            self.assertEqual(r3, [])
            self.assertEqual(len(sent), 2)

    def test_fast_approval_between_polls_notifies_while_ancient_history_does_not(self) -> None:
        now = 1_800_000_000.0
        fresh_iso = datetime.fromtimestamp(now + 2, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        ancient_iso = datetime.fromtimestamp(now - 3600, tz=timezone.utc).isoformat().replace("+00:00", "Z")

        sent: list[tuple[str, str]] = []

        def fake_find(name: str):
            return {"name": name}

        def fake_send(target: str, text: str, sender: str = "fleet", interrupt: bool = False):
            sent.append((target, text))
            return {"ok": True}

        with mock.patch("fleetd.messaging.find_exact_session", side_effect=fake_find), \
             mock.patch("fleetd.messaging.send_message", side_effect=fake_send):
            vault_mod.notify_decided_vault_approvals([], [], now=now)
            history = [
                {
                    "id": "ap-fast",
                    "kind": "service",
                    "requestedBy": "vault",
                    "status": "done",
                    "decidedBy": "owner (Vault menu, Touch ID)",
                    "decidedAt": fresh_iso,
                    "summary": "Fast Touch ID approval",
                },
                {
                    "id": "ap-ancient",
                    "kind": "grant",
                    "requestedBy": "vault",
                    "status": "done",
                    "decidedBy": "owner (Vault menu, Touch ID)",
                    "decidedAt": ancient_iso,
                    "summary": "Ancient resurfaced item",
                },
            ]
            vault_mod.notify_decided_vault_approvals([], history, now=now + 5)
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0][0], "vault")
            self.assertIn("ap-fast approved by owner (Vault menu, Touch ID): Fast Touch ID approval", sent[0][1])

    def test_phone_ok_honored_for_every_kind_without_allowlist(self) -> None:
        # Verify collect_vault_state preserves phoneOK verbatim across every Vault kind
        kinds_true = ["push", "grant", "policy", "rm", "unblock", "service", "release", "agent-mode"]
        raw_approvals = [
            {
                "id": f"ap-{k}",
                "kind": k,
                "requestedBy": "vault",
                "createdAt": "2026-12-07T20:00:00Z",
                "status": "pending",
                "summary": f"Test {k}",
                "phoneOK": True,
            }
            for k in kinds_true
        ] + [
            {
                "id": "ap-passkey",
                "kind": "passkey",
                "requestedBy": "vault",
                "createdAt": "2026-12-07T20:00:00Z",
                "status": "pending",
                "summary": "Passkey registration",
                "phoneOK": False,
            }
        ]

        def fake_run(args, timeout=6.0, stdin_text=None):
            cmd = args[0] if args else ""
            if cmd == "status":
                return 0, {"ok": True, "data": {"keys": 1, "projects": 1, "pendingApprovals": len(raw_approvals)}}
            if cmd == "approvals":
                return 0, {"ok": True, "data": raw_approvals}
            return 0, {"ok": True, "data": []}

        with mock.patch.object(vault_mod, "_run_vault", side_effect=fake_run):
            st = vault_mod.collect_vault_state(force_refresh=True)
        by_kind = {a["kind"]: a["phoneOK"] for a in st["approvals"]}
        for k in kinds_true:
            self.assertTrue(by_kind[k], f"kind {k!r} should have phoneOK=True")
        self.assertFalse(by_kind["passkey"])


if __name__ == "__main__":
    unittest.main()
