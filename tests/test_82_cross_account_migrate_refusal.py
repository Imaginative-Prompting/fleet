"""Tests for refusing cross-account Claude 2.1.337+ migrate/headless resume before stopping live sessions."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fleetd import spawner


class TestCrossAccountMigrateRefusal(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._root = Path(self._tmp.name)
        self._old_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = str(self._root / "fleet-state")

        self.cwd = self._root / "proj"
        self.cwd.mkdir(parents=True, exist_ok=True)
        self.slug = str(self.cwd.resolve()).replace("/", "-")

        self.c1_dir = self._root / "c1"
        self.c2_dir = self._root / "c2"
        (self.c1_dir / "projects" / self.slug).mkdir(parents=True, exist_ok=True)
        (self.c2_dir / "projects" / self.slug).mkdir(parents=True, exist_ok=True)

        (self.c1_dir / ".claude.json").write_text(
            json.dumps({"oauthAccount": {"accountUuid": "acct-1111", "organizationUuid": "org-1111"}}),
            encoding="utf-8",
        )
        (self.c2_dir / ".claude.json").write_text(
            json.dumps({"oauthAccount": {"accountUuid": "acct-2222", "organizationUuid": "org-2222"}}),
            encoding="utf-8",
        )

        # 2.1.337+ transcript owned by claude-1 (via: "login")
        self.rid_new = "00000000-0000-4000-8000-000000000081"
        (self.c1_dir / "projects" / self.slug / f"{self.rid_new}.jsonl").write_text(
            json.dumps({
                "type": "session-owner",
                "accountUuid": "acct-1111",
                "organizationUuid": "org-1111",
                "via": "login",
                "sessionId": self.rid_new,
            }) + "\n",
            encoding="utf-8",
        )

        # Legacy pre-2.1.337 transcript (no `via`)
        self.rid_legacy = "00000000-0000-4000-8000-000000000082"
        (self.c1_dir / "projects" / self.slug / f"{self.rid_legacy}.jsonl").write_text(
            json.dumps({
                "type": "session-owner",
                "accountUuid": "acct-1111",
                "organizationUuid": "org-1111",
                "sessionId": self.rid_legacy,
            }) + "\n",
            encoding="utf-8",
        )

        self.accounts = {
            "claude-1": {"id": "claude-1", "cli": "claude", "config_dir": str(self.c1_dir)},
            "claude-2": {"id": "claude-2", "cli": "claude", "config_dir": str(self.c2_dir)},
        }

    def tearDown(self) -> None:
        if self._old_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._old_state
        self._tmp.cleanup()

    def _patch_env(self):
        return (
            mock.patch.object(spawner, "get_account", side_effect=lambda aid: self.accounts.get(aid)),
            mock.patch.object(
                spawner,
                "list_claude_config_dirs",
                return_value=[("claude-1", self.c1_dir), ("claude-2", self.c2_dir)],
            ),
            mock.patch.object(
                spawner,
                "_claude_json_path_for_config_dir",
                side_effect=lambda p: p / ".claude.json",
            ),
        )

    def test_detect_cross_account_vs_same_legacy_and_approved(self) -> None:
        p1, p2, p3 = self._patch_env()
        with p1, p2, p3:
            is_cross, info = spawner.detect_cross_account_claude_resume("claude-2", str(self.cwd), self.rid_new)
            self.assertTrue(is_cross)
            self.assertEqual(info["owner_account"], "claude-1")
            self.assertEqual(info["target_account"], "claude-2")

            # Same account -> allowed
            self.assertFalse(spawner.detect_cross_account_claude_resume("claude-1", str(self.cwd), self.rid_new)[0])
            # Legacy transcript without `via` -> allowed
            self.assertFalse(spawner.detect_cross_account_claude_resume("claude-2", str(self.cwd), self.rid_legacy)[0])

            # Pre-approved pair in approvedAccountMoves -> allowed
            (self.c2_dir / ".claude.json").write_text(
                json.dumps({
                    "oauthAccount": {"accountUuid": "acct-2222", "organizationUuid": "org-2222"},
                    "approvedAccountMoves": {"login:acct-1111:org-1111>login:acct-2222:org-2222": True},
                }),
                encoding="utf-8",
            )
            self.assertFalse(spawner.detect_cross_account_claude_resume("claude-2", str(self.cwd), self.rid_new)[0])

    def test_migrate_from_refuses_before_stopping_live_session(self) -> None:
        p1, p2, p3 = self._patch_env()
        tok = spawner.get_or_create_auth_token()
        live_sess = {
            "name": "g-x56-c1v2-1",
            "cli": "claude",
            "account": "claude-1",
            "cwd": str(self.cwd),
            "session_id": self.rid_new,
            "state": "idle",
        }
        with p1, p2, p3, \
             mock.patch.object(spawner, "find_exact_session", return_value=live_sess), \
             mock.patch.object(spawner, "find_session", return_value=live_sess), \
             mock.patch.object(spawner, "_stop_migrated_session") as mock_stop:
            with self.assertRaises(ValueError) as ctx:
                spawner.spawn_session(
                    name="g-x56-c1v2-1",
                    cli="claude",
                    account="claude-2",
                    cwd=str(self.cwd),
                    migrate_from="g-x56-c1v2-1",
                    headless=False,
                    owner_token=tok,
                )
            msg = str(ctx.exception)
            self.assertIn("claude-1 → claude-2", msg)
            self.assertIn("fresh seat", msg)
            self.assertIn("visible iTerm2 tab", msg)
            mock_stop.assert_not_called()

    def test_headless_resume_refuses_while_visible_non_migrate_resume_proceeds(self) -> None:
        p1, p2, p3 = self._patch_env()
        tok = spawner.get_or_create_auth_token()
        with p1, p2, p3, \
             mock.patch.object(spawner, "find_exact_session", return_value=None):
            with self.assertRaises(ValueError) as ctx:
                spawner.spawn_session(
                    name="g-x56-c1v2-1",
                    cli="claude",
                    account="claude-2",
                    cwd=str(self.cwd),
                    resume_id=self.rid_new,
                    headless=True,
                    owner_token=tok,
                )
            self.assertIn("Refusing cross-account Claude resume/migrate", str(ctx.exception))

            # Visible non-headless, non-migrate resume (for the owner's interactive click) is allowed (dry_run proves guard passed)
            res = spawner.spawn_session(
                name="g-x56-c1v2-1",
                cli="claude",
                account="claude-2",
                cwd=str(self.cwd),
                resume_id=self.rid_new,
                headless=False,
                dry_run=True,
                owner_token=tok,
            )
            self.assertTrue(res.get("ok"))


if __name__ == "__main__":
    unittest.main()
