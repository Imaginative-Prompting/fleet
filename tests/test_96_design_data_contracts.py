"""Tests for Item 5 additive redesign data contracts (project_id/label/headline, idle_seconds/is_quiet, online_node_count, handoff/recovery_hint, Vault approval headline/target)."""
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
from unittest.mock import patch

from fleetd import nodes, server, vault


class TestDesignDataContracts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._saved = {k: os.environ.get(k) for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_NO_DAEMON", "FLEET_CHANNEL_DIR")}
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"

        # Synthetic workspace directory matching multi-project layout (.overview/projects + NN-* folders + SESSIONS.md)
        self._chan = Path(self._tmp.name) / "demo-workspace"
        (self._chan / "01-alpha-app").mkdir(parents=True)
        (self._chan / "01-alpha-app" / "README.md").write_text("# 01 · AlphaApp\n", encoding="utf-8")
        (self._chan / "02-beacon" / "docs").mkdir(parents=True)
        (self._chan / "02-beacon" / "README.md").write_text("# 02 · Beacon (working title): test\n", encoding="utf-8")
        (self._chan / "02-beacon" / "docs" / "SESSIONS.md").write_text(
            "| bc-thumb | worker | thumbnails |\n- lead-agent: shared infra\n",
            encoding="utf-8",
        )
        (self._chan / "41-astra-music-video").mkdir(parents=True)
        (self._chan / "41-astra-music-video" / "README.md").write_text("# 41 · Astra music video\n", encoding="utf-8")
        (self._chan / "41-astra-music-video" / "SESSIONS.md").write_text(
            "- `amv-flo`: motion pass\n- lead-agent: shared infra\n",
            encoding="utf-8",
        )
        # Configure Fleet's own `<state_dir>/projects.json` mapping
        (Path(self._tmp.name) / "projects.json").write_text(
            json.dumps([{"slug": "alpha-app", "title": "AlphaApp", "folder": "01-alpha-app"}]),
            encoding="utf-8",
        )
        os.environ["FLEET_CHANNEL_DIR"] = str(self._chan)

    def tearDown(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def test_project_resolution_matches_po_home_and_sets_project_headline(self) -> None:
        from fleetd.projects import enrich_sessions_for_deck, invalidate_project_index_cache

        invalidate_project_index_cache()
        now = time.time()
        sessions = [
            {
                "name": "beacon-director",
                "cli": "claude",
                "account": "claude-1",
                "role": "director",
                "cwd": str(self._chan / "02-beacon"),
                "project": "02-beacon",
                "state": "working",
                "activity_summary": "Checking Shot 4 blade render before export.",
                "last_active_at": now - 10,
            },
            {
                "name": "bc-thumb",
                "cli": "codex",
                "account": "codex",
                "role": "worker",
                "cwd": str(self._chan),
                "project": "channel",
                "state": "idle",
                "activity_summary": "Waiting for final keyframe.",
                "last_active_at": now - 300,
            },
            {
                "name": "alpha-api",
                "cli": "claude",
                "account": "claude-2",
                "role": "worker",
                "cwd": str(self._chan / "01-alpha-app"),
                "project": "01-alpha-app",
                "state": "idle",
                "activity_summary": "Updated booking route tests.",
                "last_active_at": now - 60,
            },
            {
                "name": "amv-flo",
                "cli": "agy",
                "account": "agy",
                "role": "worker",
                "cwd": str(self._chan),
                "project": "channel",
                "state": "idle",
                "activity_summary": "Tuning camera motion.",
                "last_active_at": now - 60,
            },
            {
                "name": "lead-agent",
                "cli": "claude",
                "account": "claude-1",
                "role": "director",
                "cwd": str(self._chan),
                "project": "channel",
                "state": "idle",
                "activity_summary": "Coordinating fleet lanes.",
                "last_active_at": now - 60,
            },
        ]

        enrich_sessions_for_deck(
            sessions,
            [],
            briefs=[],
            accounts=[],
            gpu_info={},
            now=now,
            channel_dir=self._chan,
        )
        by_name = {s["name"]: s for s in sessions}

        # Direct workspace folder + README title
        self.assertEqual(by_name["beacon-director"]["project_id"], "02-beacon")
        self.assertEqual(by_name["beacon-director"]["project_label"], "Beacon")
        # Unique SESSIONS.md owner joins bc-thumb into 02-beacon AND inherits director headline
        self.assertEqual(by_name["bc-thumb"]["project_id"], "02-beacon")
        self.assertEqual(by_name["bc-thumb"]["project_label"], "Beacon")
        self.assertEqual(by_name["bc-thumb"]["project_headline"], "Checking Shot 4 blade render before export.")
        # .overview/projects/alpha-app/project.json wins for 01-alpha-app
        self.assertEqual(by_name["alpha-api"]["project_id"], "alpha-app")
        self.assertEqual(by_name["alpha-api"]["project_label"], "AlphaApp")
        # Unique SESSIONS.md owner maps amv-flo -> 41-astra-music-video
        self.assertEqual(by_name["amv-flo"]["project_id"], "41-astra-music-video")
        self.assertEqual(by_name["amv-flo"]["project_label"], "Astra music video")
        # Multi-project infra seat (in 2 SESSIONS.md files) cancels out to its workspace folder (not either sub-project)
        self.assertNotIn(by_name["lead-agent"]["project_id"], ("02-beacon", "41-astra-music-video"))
        self.assertIn(by_name["lead-agent"]["project_id"], ("demo-workspace", "channel"))

    def test_idle_seconds_and_is_quiet_rules(self) -> None:
        from fleetd.projects import enrich_sessions_for_deck

        now = 2_000_000.0
        sessions = [
            # idle+bg > 25m -> MUST be quiet!
            {"name": "bg-sleeper", "cli": "claude", "state": "idle+bg", "bg_procs": [{"pid": 1}], "last_active_at": now - 2400},
            # working > 25m -> NEVER quiet
            {"name": "busy-worker", "cli": "claude", "state": "working", "last_active_at": now - 2400},
            # idle > 25m with open brief -> NEVER quiet (waiting on owner)
            {"name": "brief-waiter", "cli": "claude", "state": "idle", "last_active_at": now - 2400},
            # idle > 25m stalled -> NEVER quiet
            {"name": "stalled-seat", "cli": "claude", "state": "idle", "stalled": True, "last_active_at": now - 2400},
            # idle > 25m holding GPU exclusive ticket -> NEVER quiet
            {"name": "gpu-holder", "cli": "codex", "state": "idle+bg", "last_active_at": now - 2400},
            # idle > 25m queued for GPU ticket -> NEVER quiet
            {"name": "gpu-waiter", "cli": "agy", "state": "idle+bg", "last_active_at": now - 2400},
            # idle 10m (<25m) -> NOT quiet yet
            {"name": "recent-idle", "cli": "claude", "state": "idle", "last_active_at": now - 600},
        ]
        briefs = [{"id": "b1", "session": "brief-waiter", "status": "open", "stale": False}]
        gpu_info = {
            "available": True,
            "holder": {"who": "gpu-holder", "label": "render"},
            "queue": [{"who": "gpu-waiter", "label": "next"}],
            "parallel": {"running": [], "waiting": []},
        }

        enrich_sessions_for_deck(sessions, [], briefs=briefs, accounts=[], gpu_info=gpu_info, now=now, channel_dir=self._chan)
        by_name = {s["name"]: s for s in sessions}

        self.assertTrue(by_name["bg-sleeper"]["is_quiet"])
        self.assertEqual(by_name["bg-sleeper"]["idle_seconds"], 2400)
        self.assertFalse(by_name["busy-worker"]["is_quiet"])
        self.assertFalse(by_name["brief-waiter"]["is_quiet"])
        self.assertFalse(by_name["stalled-seat"]["is_quiet"])
        self.assertFalse(by_name["gpu-holder"]["is_quiet"])
        self.assertFalse(by_name["gpu-waiter"]["is_quiet"])
        self.assertFalse(by_name["recent-idle"]["is_quiet"])
        self.assertEqual(by_name["recent-idle"]["idle_seconds"], 600)

    def test_online_node_count_and_remote_node(self) -> None:
        nodes.init_self_node("studio", label="Mac Studio", role="hub")
        nodes.upsert_peer("macbook", base_url="http://127.0.0.1:19991", label="Travel Book")
        nodes.upsert_peer("offline-mac", base_url="http://127.0.0.1:19992", label="Offline Mac")
        local_state = {
            "sessions": [{"name": "local-seat", "state": "idle"}],
            "system": {"disk_free_gb": 500.0},
            "updated_at": time.time(),
        }
        peer_snaps = {
            "macbook": {
                "id": "macbook",
                "label": "Travel Book",
                "online": True,
                "sessions": [{"name": "remote-seat", "state": "working", "node": "macbook", "remote_node": True}],
                "system": {"disk_free_gb": 200.0},
            },
            "offline-mac": {
                "id": "offline-mac",
                "label": "Offline Mac",
                "online": False,
                "sessions": [],
                "system": {},
            },
        }
        merged = nodes.merge_federated_state(local_state, peer_snaps)
        self.assertEqual(merged["online_node_count"], 2)
        self.assertEqual(merged["system"]["online_node_count"], 2)
        by_name = {s["name"]: s for s in merged["sessions"]}
        self.assertFalse(by_name["local-seat"]["remote_node"])
        self.assertTrue(by_name["remote-seat"]["remote_node"])

        san = server.sanitize_deck_state_payload(merged)
        self.assertEqual(san["online_node_count"], 2)
        self.assertEqual(san["system"]["online_node_count"], 2)

    def test_honest_recovery_hint_and_handoff_links(self) -> None:
        from fleetd.projects import enrich_sessions_for_deck

        now = time.time()
        accounts = [
            {"id": "claude-1", "label": "Claude 1", "cli": "claude", "enabled": True, "logged_in": True, "five_hour_pct": 96.0, "seven_day_pct": 91.0},
            {"id": "claude-4", "label": "Claude 4", "cli": "claude", "enabled": True, "logged_in": True, "five_hour_pct": 12.0, "seven_day_pct": 17.0},
            {"id": "codex", "label": "Codex", "cli": "codex", "enabled": True, "logged_in": True, "five_hour_pct": 95.0, "seven_day_pct": 88.0},
            {"id": "codex-2", "label": "Codex 2", "cli": "codex", "enabled": True, "logged_in": True, "five_hour_pct": 10.0, "seven_day_pct": 22.0},
            {"id": "agy", "label": "Antigravity", "cli": "agy", "enabled": True, "logged_in": True, "five_hour_pct": 97.0, "seven_day_pct": 70.0},
            {"id": "agy-2", "label": "Antigravity 2", "cli": "agy", "enabled": True, "logged_in": True, "five_hour_pct": 5.0, "seven_day_pct": 14.0},
        ]
        sessions = [
            {
                "name": "solstice-flicker",
                "cli": "claude",
                "account": "claude-1",
                "state": "idle",
                "stalled": True,
                "stalled_reason": "rate limit reached",
                "last_active_at": now - 120,
            },
            {
                "name": "prism-audio",
                "cli": "codex",
                "account": "codex",
                "state": "idle",
                "stalled": True,
                "stalled_reason": "usage limit",
                "last_active_at": now - 120,
            },
            {
                "name": "agy-render",
                "cli": "agy",
                "account": "agy",
                "state": "idle",
                "stalled": True,
                "stalled_reason": "quota exhausted",
                "last_active_at": now - 120,
            },
            {
                "name": "fresh-seat",
                "cli": "claude",
                "account": "claude-4",
                "state": "working",
                "handoff_from": {
                    "account": "claude-1",
                    "account_label": "Claude 1",
                    "handoff_path": "/Users/demo/Documents/GitHub/foo/HANDOFF.md",
                    "at": now - 30,
                },
                "last_active_at": now - 5,
            },
        ]
        parked = [
            {
                "name": "fresh-seat--claude-1",
                "cli": "claude",
                "account": "claude-1",
                "state": "parked",
                "handoff_to": {"name": "fresh-seat", "account": "claude-4", "account_label": "Claude 4", "at": now - 30},
            }
        ]

        enrich_sessions_for_deck(sessions, parked, briefs=[], accounts=accounts, gpu_info={}, now=now, channel_dir=self._chan)
        by_name = {s["name"]: s for s in sessions}

        # Claude: fresh seat from handoff + old seat parked (NEVER "move/resume same session")
        cl_hint = str(by_name["solstice-flicker"].get("recovery_hint") or "")
        self.assertIn("Claude 4", cl_hint)
        self.assertIn("handoff", cl_hint.lower())
        self.assertIn("park", cl_hint.lower())

        # Codex & AGY: same-CLI account move
        cx_hint = str(by_name["prism-audio"].get("recovery_hint") or "")
        self.assertIn("Codex 2", cx_hint)
        self.assertIn("move", cx_hint.lower())

        agy_hint = str(by_name["agy-render"].get("recovery_hint") or "")
        self.assertIn("Antigravity 2", agy_hint)
        self.assertIn("move", agy_hint.lower())

        # handoff_from sanitized (basename only, no /Users/demo path!)
        san = server.sanitize_deck_state_payload({"sessions": sessions, "parked": parked})
        san_fresh = [s for s in san["sessions"] if s["name"] == "fresh-seat"][0]
        self.assertEqual(san_fresh["handoff_from"]["account"], "claude-1")
        self.assertEqual(san_fresh["handoff_from"]["handoff_name"], "HANDOFF.md")
        self.assertNotIn("/Users/demo", json.dumps(san))
        self.assertEqual(san["parked"][0]["handoff_to"]["account"], "claude-4")

    def test_vault_approval_plain_headline_and_target_never_leaks_secret_values(self) -> None:
        from fleetd.vault import format_vault_approval_plain

        keys_by_name = {
            "DEMO_SEALED_KEY": {"name": "DEMO_SEALED_KEY", "project": "demo-org", "hint": "…9f2a"},
            "OAUTH_CLIENT_SECRET": {"name": "OAUTH_CLIENT_SECRET", "project": "demo-app", "hint": "…4c10"},
        }

        rev = format_vault_approval_plain(
            {
                "id": "ap-1",
                "kind": "revoke",
                "requestedBy": "jam-harness",
                "summary": "Revoke grant gr-129f1af134 (jam-harness on demo-org/DEMO_SEALED_KEY)",
            },
            keys_by_name=keys_by_name,
        )
        self.assertFalse(rev["headline"].startswith("Revoke grant gr-"), rev)
        self.assertNotIn("gr-129f1af134", rev["headline"])
        self.assertIn("jam-harness", rev["headline"])
        self.assertIn("DEMO_SEALED_KEY", rev["target"])
        self.assertEqual(rev["grant_id"], "gr-129f1af134")

        push = format_vault_approval_plain(
            {
                "id": "ap-2",
                "kind": "push",
                "requestedBy": "jam-harness",
                "summary": "Push demo-app/OAUTH_CLIENT_SECRET to wrangler:demo-app-prod (wrangler games) — first time there for demo-app/OAUTH_CLIENT_SECRET",
            },
            keys_by_name=keys_by_name,
        )
        self.assertIn("first push", push["headline"].lower())
        self.assertIn("OAUTH_CLIENT_SECRET", push["headline"])
        self.assertIn("wrangler:demo-app-prod", push["target"])

        # Never expose any part of a secret value; hint is allowed
        fake_sk = "sk-proj-" + "FAKE_EXAMPLE_SECRET_VALUE_987654"
        secret_like = format_vault_approval_plain(
            {
                "id": "ap-3",
                "kind": "grant",
                "requestedBy": "worker-1",
                "summary": f"Let worker-1 use demo-org/DEMO_SEALED_KEY (value {fake_sk}) for 1 hour",
            },
            keys_by_name=keys_by_name,
        )
        self.assertNotIn("FAKE_EXAMPLE_SECRET_VALUE", secret_like["headline"])
        self.assertNotIn("FAKE_EXAMPLE_SECRET_VALUE", secret_like["target"])
        self.assertNotIn("sk-proj-", secret_like["headline"])


if __name__ == "__main__":
    unittest.main()
