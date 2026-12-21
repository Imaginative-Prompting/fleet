"""Tests for isolated side-port fleetd, Startup blocked normalization, and auto-superseding stale briefs."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import json
import os
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import briefs, config, mcp_server, messaging, server, spawner


class TestStaleBriefs(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._saved_env: dict[str, str | None] = {}
        for k in (
            "FLEET_STATE_DIR",
            "FLEET_NO_DAEMON",
            "FLEET_PORT",
            "FLEET_ISOLATED",
            "FLEET_DISABLE_USAGE_PROBES",
        ):
            self._saved_env[k] = os.environ.get(k)
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        os.environ["FLEET_NO_DAEMON"] = "1"
        os.environ["FLEET_DISABLE_USAGE_PROBES"] = "1"

    def tearDown(self) -> None:
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def test_startup_blocked_normalizes_to_blocker_on_read_and_write(self) -> None:
        # Legacy records on disk saved as kind="question" or missing kind must read as "blocker"
        legacy_path = Path(self._tmp.name) / "awaiting_briefs.json"
        legacy_path.write_text(
            json.dumps(
                [
                    {
                        "id": "brief-sb-1",
                        "session": "g-x56-c1v2-1",
                        "project": "g-x56-c1v2-1",
                        "kind": "question",
                        "title": "Startup blocked: Session belongs to another account",
                        "summary": "Opened tab but stuck on cross-account dialog.",
                        "status": "open",
                        "created_at": 1796694264.0,
                        "updated_at": 1796694264.0,
                    },
                    {
                        "id": "brief-sb-2",
                        "session": "site-neon",
                        "project": "wip",
                        "title": "Startup blocked: Antigravity login required",
                        "summary": "Opened tab but stuck on login.",
                        "status": "open",
                        "created_at": 1796540045.0,
                        "updated_at": 1796540045.0,
                    },
                ]
            ),
            encoding="utf-8",
        )
        b1 = briefs.get_brief("brief-sb-1")
        b2 = briefs.get_brief("brief-sb-2")
        self.assertIsNotNone(b1)
        self.assertIsNotNone(b2)
        self.assertEqual(b1["kind"], "blocker")
        self.assertEqual(b2["kind"], "blocker")
        self.assertEqual(len(briefs.list_briefs(kind="blocker")), 2)
        self.assertEqual(len(briefs.list_briefs(kind="question")), 0)

        # Posting a new Startup blocked brief without kind or with kind="question" normalizes to "blocker"
        posted = briefs.post_brief(
            session="worker-new",
            title="Startup blocked: Workspace trust prompt",
            summary="Waiting on trust prompt.",
            kind="question",
            replace_previous=False,
        )
        self.assertEqual(posted["kind"], "blocker")

        # Invalid kind still rejected strictly
        with self.assertRaises(ValueError):
            briefs.post_brief(
                session="worker-new",
                title="Startup blocked: Something",
                summary="Bad kind",
                kind="bogus",
            )

    def test_supersede_session_briefs_keeps_briefs_findable(self) -> None:
        b1 = briefs.post_brief(
            session="alpha-worker",
            title="Need a decision",
            summary="Pick A or B",
            replace_previous=False,
        )
        b2 = briefs.post_brief(
            session="alpha-worker",
            title="Startup blocked: Login needed",
            summary="Needs /login",
            replace_previous=False,
        )
        b_other = briefs.post_brief(
            session="beta-worker",
            title="Other session question",
            summary="Still open",
            replace_previous=False,
        )

        # only_startup_blocked=True supersedes only the startup blocker
        cleared_sb = briefs.supersede_session_briefs(
            "ALPHA-WORKER",
            reason="startup_recovered",
            only_startup_blocked=True,
        )
        self.assertEqual([x["id"] for x in cleared_sb], [b2["id"]])
        self.assertEqual(briefs.get_brief(b2["id"])["status"], "superseded")
        self.assertEqual(briefs.get_brief(b2["id"])["superseded_reason"], "startup_recovered")
        self.assertIsNotNone(briefs.get_brief(b2["id"])["superseded_at"])
        self.assertEqual(briefs.get_brief(b1["id"])["status"], "open")

        # Full supersede clears remaining open briefs for alpha-worker, keeps them findable
        cleared_all = briefs.supersede_session_briefs("alpha-worker", reason="session_parked")
        self.assertEqual([x["id"] for x in cleared_all], [b1["id"]])
        self.assertEqual([x["id"] for x in briefs.list_briefs(status="open")], [b_other["id"]])
        sup = briefs.list_briefs(status="superseded")
        self.assertEqual({x["id"] for x in sup}, {b1["id"], b2["id"]})
        self.assertEqual(len(briefs.list_briefs(status="all")), 3)

    def test_park_and_discard_auto_supersede_open_briefs(self) -> None:
        tok = config.get_or_create_auth_token()

        # Case 1: Normal park supersedes open briefs for that session
        b_park = briefs.post_brief(
            session="seat-to-park",
            title="Should we ship v2?",
            summary="Waiting on go/no-go",
            replace_previous=False,
        )
        b_keep = briefs.post_brief(
            session="seat-alive",
            title="Keep me open",
            summary="Still running",
            replace_previous=False,
        )
        fake_live = {
            "name": "seat-to-park",
            "cli": "claude",
            "account": "claude-1",
            "role": "worker",
            "cwd": self._tmp.name,
            "project": "demo",
            "state": "idle",
            "session_id": "11111111-1111-1111-1111-111111111111",
            "bg_procs": [],
            "cron_suspect": False,
        }
        with (
            patch.object(spawner, "find_exact_session", return_value=fake_live),
            patch.object(spawner, "_terminate_and_cleanup_session"),
        ):
            res = spawner.park_session("seat-to-park", owner_token=tok)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "parked")
        self.assertIn(b_park["id"], res.get("superseded_briefs") or [])
        self.assertEqual(briefs.get_brief(b_park["id"])["status"], "superseded")
        self.assertEqual(briefs.get_brief(b_park["id"])["superseded_reason"], "session_parked")
        self.assertEqual(briefs.get_brief(b_keep["id"])["status"], "open")

        # Case 2: Discard unstarted (blocked startup dialog, no session_id) supersedes open briefs
        b_disc = briefs.post_brief(
            session="seat-blocked",
            title="Startup blocked: Session belongs to another account",
            summary="Stuck on modal",
            replace_previous=False,
        )
        fake_blocked = {
            "name": "seat-blocked",
            "cli": "claude",
            "account": "claude-2",
            "role": "worker",
            "cwd": self._tmp.name,
            "project": "demo",
            "state": "blocked:dialog",
            "blocked_dialog": "Session belongs to another account",
            "session_id": None,
            "bg_procs": [],
        }
        with (
            patch.object(spawner, "find_exact_session", return_value=fake_blocked),
            patch.object(spawner, "_terminate_and_cleanup_session"),
        ):
            res2 = spawner.park_session("seat-blocked", owner_token=tok)
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["status"], "discarded_unstarted")
        self.assertIn(b_disc["id"], res2.get("superseded_briefs") or [])
        self.assertEqual(briefs.get_brief(b_disc["id"])["status"], "superseded")
        self.assertEqual(briefs.get_brief(b_disc["id"])["superseded_reason"], "session_discarded")
        self.assertEqual(briefs.get_brief(b_disc["id"])["kind"], "blocker")

    def test_resolve_in_one_app_clears_immediately_in_both_sse_streams(self) -> None:
        now = time.time()
        fake_sessions = [
            {
                "name": "beacon-director",
                "cli": "claude",
                "account": "claude-2",
                "role": "director",
                "state": "idle",
                "paused": False,
                "cwd": "/Users/demo/Documents/GitHub/demo-workspace/02-beacon",
                "project": "02-beacon",
                "last_activity_at": now,
            }
        ]

        async def _run() -> None:
            os.environ["FLEET_ISOLATED"] = "1"
            with (
                patch.object(server, "list_sessions", return_value=fake_sessions),
                patch.object(server, "list_parked_sessions", return_value=[]),
                patch.object(
                    server,
                    "collect_all_usage",
                    return_value={"accounts": [], "system": {}, "updated_at": now},
                ),
                patch.object(server, "agent_browser_status", return_value={}),
                patch.object(server, "collect_vault_state", return_value={}),
                patch.object(server, "collect_extension_state_fields", return_value={}),
                patch.object(server, "get_bug_reports_payload", return_value={}),
                patch.object(server, "load_project_metadata", return_value={}),
                patch.object(server, "list_unstarted_manifest_sessions", return_value=[]),
                patch.object(
                    server,
                    "send_message",
                    return_value={"ok": True, "delivered": True, "queued": False, "delivered_via": "claude-uds"},
                ),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                try:
                    os.environ["FLEET_NO_DAEMON"] = ""
                    os.environ["FLEET_PORT"] = str(port)
                    posted = await asyncio.to_thread(
                        briefs.post_brief_via_daemon_or_local,
                        session="beacon-director",
                        title="Sync test",
                        summary="Pick A or B",
                        options=["A", "B"],
                        replace_previous=False,
                    )
                    bid = posted["id"]

                    # Open BOTH Fleet Deck SSE (/api/events) and PO SSE (/api/sessions-provider/events)
                    r_deck, w_deck = await asyncio.open_connection("127.0.0.1", port)
                    w_deck.write(b"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    await w_deck.drain()

                    r_po, w_po = await asyncio.open_connection("127.0.0.1", port)
                    w_po.write(b"GET /api/sessions-provider/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    await w_po.drain()

                    async def _next_data(rdr: asyncio.StreamReader) -> dict[str, Any]:
                        while True:
                            line = await asyncio.wait_for(rdr.readline(), timeout=4.0)
                            if not line:
                                raise RuntimeError("SSE EOF")
                            txt = line.decode("utf-8", errors="replace").strip()
                            if txt.startswith("data: "):
                                return json.loads(txt[6:])

                    deck_1 = await _next_data(r_deck)
                    po_1 = await _next_data(r_po)
                    self.assertEqual([b["id"] for b in deck_1["briefs"] if b["status"] == "open"], [bid])
                    self.assertEqual([b["id"] for b in po_1["briefs"]], [bid])

                    # Resolve via daemon helper (simulating MCP / CLI / PO answering the brief)
                    resolved = await asyncio.to_thread(
                        briefs.resolve_brief_via_daemon_or_local,
                        bid,
                        resolution_note="Answered in PO",
                    )
                    self.assertEqual(resolved["status"], "resolved")

                    deck_2 = await _next_data(r_deck)
                    po_2 = await _next_data(r_po)
                    self.assertEqual([b["id"] for b in deck_2["briefs"] if b["status"] == "open"], [])
                    self.assertEqual([b["id"] for b in po_2["briefs"]], [])
                    self.assertEqual(po_2["recent_resolved_briefs"][0]["id"], bid)

                    w_deck.close()
                    w_po.close()
                    await w_deck.wait_closed()
                    await w_po.wait_closed()
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_reconcile_and_session_state_classification(self) -> None:
        now = 1797265000.0
        briefs_path = Path(self._tmp.name) / "awaiting_briefs.json"
        briefs_path.write_text(
            json.dumps(
                [
                    {
                        "id": "b-live-info",
                        "session": "alpha-director",
                        "project": "alpha-app",
                        "project_slug": "alpha-app",
                        "kind": "info",
                        "title": "Play Inside a Snowflake",
                        "summary": "Live info card",
                        "status": "open",
                        "created_at": now - 86400 * 2,
                        "updated_at": now - 86400 * 2,
                    },
                    {
                        "id": "b-parked-sb",
                        "session": "g-x56-c1v2-1",
                        "project": "g-x56-c1v2-1",
                        "kind": "question",
                        "title": "Startup blocked: Session belongs to another account",
                        "summary": "Old cross-account block",
                        "status": "open",
                        "created_at": now - 86400 * 6,
                        "updated_at": now - 86400 * 6,
                    },
                    {
                        "id": "b-gone-sb",
                        "session": "site-neon",
                        "project": "wip",
                        "kind": "question",
                        "title": "Startup blocked: Antigravity login required",
                        "summary": "Old agy login block",
                        "status": "open",
                        "created_at": now - 86400 * 8,
                        "updated_at": now - 86400 * 8,
                    },
                    {
                        "id": "b-recovered-sb",
                        "session": "recovered-worker",
                        "project": "fleet-deck",
                        "kind": "blocker",
                        "title": "Startup blocked: Trust folder",
                        "summary": "Session later recovered",
                        "status": "open",
                        "created_at": now - 300,
                        "updated_at": now - 300,
                    },
                    {
                        "id": "b-paused-proj",
                        "session": "beta-director",
                        "project": "beta-app",
                        "kind": "question",
                        "title": "Learner asks for Writing",
                        "summary": "Paused project question",
                        "status": "open",
                        "created_at": now - 86400 * 20,
                        "updated_at": now - 86400 * 20,
                    },
                    {
                        "id": "b-paused-sess",
                        "session": "paused-live-worker",
                        "project": "fleet-deck",
                        "kind": "question",
                        "title": "Paused session question",
                        "summary": "Live but paused",
                        "status": "open",
                        "created_at": now - 600,
                        "updated_at": now - 600,
                    },
                ]
            ),
            encoding="utf-8",
        )
        briefs.set_project_pause("beta-app", True, reason="paused", by="lead-agent")

        live_sessions = [
            {"name": "alpha-director", "cli": "codex", "state": "idle+bg", "paused": False, "cwd": "/tmp"},
            {"name": "recovered-worker", "cli": "claude", "state": "working", "paused": False, "blocked_dialog": None, "cwd": "/tmp"},
            {"name": "paused-live-worker", "cli": "agy", "state": "idle", "paused": True, "cwd": "/tmp"},
        ]
        parked_sessions = [
            {"name": "g-x56-c1v2-1", "cli": "claude", "state": "parked", "parked_at": now - 86400 * 6, "cwd": "/tmp"},
        ]

        sup = briefs.reconcile_stale_briefs(
            live_sessions=live_sessions,
            parked_sessions=parked_sessions,
            now=now,
            persist=True,
        )
        self.assertEqual({b["id"] for b in sup}, {"b-parked-sb", "b-gone-sb", "b-recovered-sb"})
        by_id = {b["id"]: b for b in briefs.list_briefs(status="all")}
        self.assertEqual(by_id["b-parked-sb"]["status"], "superseded")
        self.assertEqual(by_id["b-parked-sb"]["superseded_reason"], "session_parked")
        self.assertEqual(by_id["b-parked-sb"]["kind"], "blocker")
        self.assertEqual(by_id["b-gone-sb"]["status"], "superseded")
        self.assertEqual(by_id["b-gone-sb"]["superseded_reason"], "session_gone")
        self.assertEqual(by_id["b-gone-sb"]["kind"], "blocker")
        self.assertEqual(by_id["b-recovered-sb"]["status"], "superseded")
        self.assertEqual(by_id["b-recovered-sb"]["superseded_reason"], "startup_recovered")
        # Paused-project and paused-session briefs remain stored as open (non-destructive)
        self.assertEqual(by_id["b-paused-proj"]["status"], "open")
        self.assertEqual(by_id["b-paused-sess"]["status"], "open")

        annotated = briefs.annotate_briefs(
            briefs.list_briefs(status="all"),
            live_sessions=live_sessions,
            parked_sessions=parked_sessions,
            project_pauses=briefs.load_project_pauses(),
            now=now,
        )
        ann_by_id = {b["id"]: b for b in annotated}
        self.assertEqual(ann_by_id["b-live-info"]["session_state"], "live")
        self.assertFalse(ann_by_id["b-live-info"]["stale"])
        self.assertEqual(ann_by_id["b-parked-sb"]["session_state"], "parked")
        self.assertEqual(ann_by_id["b-gone-sb"]["session_state"], "gone")
        self.assertEqual(ann_by_id["b-paused-proj"]["session_state"], "gone")
        self.assertTrue(ann_by_id["b-paused-proj"]["project_paused"])
        self.assertTrue(ann_by_id["b-paused-proj"]["stale"])
        self.assertEqual(ann_by_id["b-paused-proj"]["stale_reason"], "project_paused")
        self.assertEqual(ann_by_id["b-paused-sess"]["session_state"], "paused")
        self.assertTrue(ann_by_id["b-paused-sess"]["stale"])
        self.assertEqual(ann_by_id["b-paused-sess"]["stale_reason"], "session_paused")

    def test_http_stale_brief_filtering_and_project_pause_toggle(self) -> None:
        now = time.time()
        briefs_path = Path(self._tmp.name) / "awaiting_briefs.json"
        briefs_path.write_text(
            json.dumps(
                [
                    {
                        "id": "b-active",
                        "session": "alpha-director",
                        "project": "alpha-app",
                        "project_slug": "alpha-app",
                        "kind": "question",
                        "title": "Pick snowflake color",
                        "summary": "Blue or white?",
                        "status": "open",
                        "created_at": now - 600,
                        "updated_at": now - 600,
                    },
                    {
                        "id": "b-parked",
                        "session": "old-parked-seat",
                        "project": "windmill",
                        "project_slug": "windmill",
                        "kind": "question",
                        "title": "Startup blocked: Session belongs to another account",
                        "summary": "Dead parked blocker",
                        "status": "open",
                        "created_at": now - 86400 * 6,
                        "updated_at": now - 86400 * 6,
                    },
                    {
                        "id": "b-paused",
                        "session": "gamma-director",
                        "project": "gamma",
                        "project_slug": "gamma-app",
                        "kind": "question",
                        "title": "Channel research ready",
                        "summary": "Paused project question",
                        "status": "open",
                        "created_at": now - 86400 * 16,
                        "updated_at": now - 86400 * 16,
                    },
                ]
            ),
            encoding="utf-8",
        )
        briefs.set_project_pause("gamma-app", True, reason="paused", by="lead-agent")

        fake_live = [
            {
                "name": "alpha-director",
                "cli": "codex",
                "account": "codex",
                "role": "director",
                "state": "idle",
                "paused": False,
                "cwd": "/Users/demo/Documents/GitHub/demo-workspace/01-alpha-app",
                "project": "01-alpha-app",
                "last_activity_at": now,
            }
        ]
        fake_parked = [
            {
                "name": "old-parked-seat",
                "cli": "claude",
                "account": "claude-2",
                "role": "worker",
                "state": "parked",
                "cwd": "/tmp",
                "project": "windmill",
                "parked_at": now - 86400 * 6,
            }
        ]

        async def _run() -> None:
            os.environ["FLEET_ISOLATED"] = "1"
            with (
                patch.object(server, "list_sessions", return_value=fake_live),
                patch.object(server, "list_parked_sessions", return_value=fake_parked),
                patch.object(
                    server,
                    "collect_all_usage",
                    return_value={"accounts": [], "system": {}, "updated_at": now},
                ),
                patch.object(server, "agent_browser_status", return_value={}),
                patch.object(server, "collect_vault_state", return_value={}),
                patch.object(server, "collect_extension_state_fields", return_value={}),
                patch.object(server, "get_bug_reports_payload", return_value={}),
                patch.object(server, "load_project_metadata", return_value={}),
                patch.object(server, "list_unstarted_manifest_sessions", return_value=[]),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _req(method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        data=data,
                        headers={"Content-Type": "application/json"} if data is not None else {},
                        method=method,
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                try:
                    # 1. /api/state: only b-active is open in briefs; b-paused is in stale_briefs; b-parked superseded
                    st_code, state = await asyncio.to_thread(_req, "GET", "/api/state")
                    self.assertEqual(st_code, 200)
                    self.assertEqual([b["id"] for b in state["briefs"] if b["status"] == "open"], ["b-active"])
                    self.assertEqual([b["id"] for b in state["stale_briefs"]], ["b-paused"])
                    sup_in_state = [b for b in state["briefs"] if b["id"] == "b-parked"]
                    self.assertEqual(len(sup_in_state), 1)
                    self.assertEqual(sup_in_state[0]["status"], "superseded")
                    self.assertEqual(sup_in_state[0]["kind"], "blocker")

                    # 2. /api/sessions-provider: exposes session_state, excludes stale from briefs, exposes stale_briefs
                    st_sp, sp = await asyncio.to_thread(_req, "GET", "/api/sessions-provider")
                    self.assertEqual(st_sp, 200)
                    self.assertEqual([b["id"] for b in sp["briefs"]], ["b-active"])
                    self.assertEqual(sp["briefs"][0]["session_state"], "live")
                    self.assertFalse(sp["briefs"][0]["project_paused"])
                    self.assertEqual([b["id"] for b in sp["stale_briefs"]], ["b-paused"])
                    self.assertEqual(sp["stale_briefs"][0]["session_state"], "gone")
                    self.assertTrue(sp["stale_briefs"][0]["project_paused"])
                    parked_sess_sp = next(s for s in sp["sessions"] if s["name"] == "old-parked-seat")
                    self.assertFalse(parked_sess_sp["has_brief"])
                    self.assertEqual(parked_sess_sp["open_brief_count"], 0)

                    # 3. /api/briefs filters: open (active only), open&include_stale=1, stale, superseded, all
                    _, b_open = await asyncio.to_thread(_req, "GET", "/api/briefs?status=open")
                    self.assertEqual([b["id"] for b in b_open["briefs"]], ["b-active"])
                    _, b_open_all = await asyncio.to_thread(_req, "GET", "/api/briefs?status=open&include_stale=1")
                    self.assertEqual({b["id"] for b in b_open_all["briefs"]}, {"b-active", "b-paused"})
                    _, b_stale = await asyncio.to_thread(_req, "GET", "/api/briefs?status=stale")
                    self.assertEqual([b["id"] for b in b_stale["briefs"]], ["b-paused"])
                    _, b_sup = await asyncio.to_thread(_req, "GET", "/api/briefs?status=superseded")
                    self.assertEqual([b["id"] for b in b_sup["briefs"]], ["b-parked"])
                    self.assertEqual(b_sup["briefs"][0]["kind"], "blocker")
                    _, b_all = await asyncio.to_thread(_req, "GET", "/api/briefs?status=all")
                    self.assertEqual(len(b_all["briefs"]), 3)

                    # 4. Pausing alpha-app moves b-active to stale_briefs; unpausing restores it
                    await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/projects/alpha-app/pause",
                        {"paused": True, "reason": "temp pause"},
                    )
                    _, sp_paused = await asyncio.to_thread(_req, "GET", "/api/sessions-provider")
                    self.assertEqual(sp_paused["briefs"], [])
                    self.assertIn("b-active", [b["id"] for b in sp_paused["stale_briefs"]])
                    b_act_paused = next(b for b in sp_paused["stale_briefs"] if b["id"] == "b-active")
                    self.assertEqual(b_act_paused["session_state"], "paused")

                    await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/projects/alpha-app/pause",
                        {"paused": False},
                    )
                    _, sp_resumed = await asyncio.to_thread(_req, "GET", "/api/sessions-provider")
                    self.assertEqual([b["id"] for b in sp_resumed["briefs"]], ["b-active"])
                    self.assertEqual(sp_resumed["briefs"][0]["session_state"], "live")
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_online_peer_session_brief_stays_active_and_startup_blocker_not_superseded(self) -> None:
        """Briefs for live sessions on online peer nodes must NOT be hidden as stale or superseded after 120s."""
        from fleetd import nodes

        now = time.time()
        briefs_path = Path(self._tmp.name) / "awaiting_briefs.json"
        briefs_path.write_text(
            json.dumps(
                [
                    {
                        "id": "b-peer-q",
                        "session": "macbook-worker",
                        "project": "02-beacon",
                        "project_slug": "beacon",
                        "kind": "question",
                        "title": "Pick render pass on MacBook",
                        "summary": "Pass A or Pass B",
                        "status": "open",
                        "created_at": now - 600.0,
                        "updated_at": now - 600.0,
                    },
                    {
                        "id": "b-peer-sb",
                        "session": "macbook-blocked",
                        "node": "macbook",
                        "project": "02-beacon",
                        "project_slug": "beacon",
                        "kind": "blocker",
                        "title": "Startup blocked: login required on peer",
                        "summary": "Peer needs login",
                        "status": "open",
                        "created_at": now - 600.0,
                        "updated_at": now - 600.0,
                    },
                ]
            ),
            encoding="utf-8",
        )
        peer_snaps = {
            "macbook": {
                "id": "macbook",
                "label": "Travel Book",
                "online": True,
                "sessions": [
                    {
                        "name": "macbook-worker",
                        "cli": "claude",
                        "account": "claude-1",
                        "state": "idle",
                        "paused": False,
                        "node": "macbook",
                        "remote_node": True,
                    },
                    {
                        "name": "macbook-blocked",
                        "cli": "claude",
                        "account": "claude-1",
                        "state": "blocked:dialog",
                        "blocked_dialog": "login",
                        "paused": False,
                        "node": "macbook",
                        "remote_node": True,
                    },
                ],
                "system": {},
            }
        }
        nodes.save_peer_cache(peer_snaps)

        # Even if local sessions=[] (the session lives ONLY on the peer), build_state_payload must keep both briefs active!
        os.environ.pop("FLEET_ISOLATED", None)
        try:
            with (
                patch.object(server, "list_sessions", return_value=[]),
                patch.object(server, "list_parked_sessions", return_value=[]),
                patch.object(server, "collect_all_usage", return_value={"accounts": [], "system": {}, "updated_at": now}),
                patch.object(server, "agent_browser_status", return_value={}),
                patch.object(server, "collect_vault_state", return_value={}),
                patch.object(server, "collect_extension_state_fields", return_value={}),
                patch.object(server, "get_bug_reports_payload", return_value={}),
                patch.object(server, "load_project_metadata", return_value={}),
                patch.object(server, "list_unstarted_manifest_sessions", return_value=[]),
                patch.object(nodes, "list_peers", return_value=[{"id": "macbook", "label": "Travel Book", "enabled": True}]),
            ):
                payload = server.build_state_payload(force_usage_refresh=False)
                active_ids = {b["id"] for b in payload["briefs"] if b["status"] == "open"}
                stale_ids = {b["id"] for b in payload["stale_briefs"]}
                self.assertEqual(active_ids, {"b-peer-q", "b-peer-sb"})
                self.assertEqual(stale_ids, set())

                # Also verify FleetHTTPServer._store_state_snapshot re-annotates peer briefs even if peer cache was empty at build time
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                srv._peer_snapshots = peer_snaps
                stale_local = dict(payload)
                stale_local["briefs"] = []
                stale_local["stale_briefs"] = [
                    {**b, "session_state": "gone", "stale": True, "stale_reason": "session_gone"}
                    for b in payload["briefs"]
                ]
                srv._store_state_snapshot(stale_local)
                merged_active = {b["id"] for b in srv._cached_state["briefs"] if b["status"] == "open"}
                self.assertEqual(merged_active, {"b-peer-q", "b-peer-sb"})
                self.assertEqual(srv._cached_state["stale_briefs"], [])
        finally:
            os.environ["FLEET_ISOLATED"] = "1"

    def test_reopen_set_aside_and_superseded_brief_with_remote_passkey_stepup(self) -> None:
        """POST /api/briefs/{id}/reopen puts stale/superseded briefs back to open and requires passkey step-up when remote."""
        from fleetd import config

        now = time.time()
        briefs_path = Path(self._tmp.name) / "awaiting_briefs.json"
        briefs_path.write_text(
            json.dumps(
                [
                    {
                        "id": "b-paused-q",
                        "session": "beta-director",
                        "project": "03-beta-app",
                        "project_slug": "beta-app",
                        "kind": "question",
                        "title": "BetaApp: add Writing mode?",
                        "summary": "Learner asked for a Writing tab.",
                        "status": "open",
                        "created_at": now - 86400 * 3,
                        "updated_at": now - 86400 * 3,
                    },
                    {
                        "id": "b-sup-parked",
                        "session": "old-parked-seat",
                        "project": "02-beacon",
                        "project_slug": "beacon",
                        "kind": "blocker",
                        "title": "Startup blocked: Session belongs to another account",
                        "summary": "Old cross-account block",
                        "status": "superseded",
                        "superseded_at": now - 7200,
                        "superseded_reason": "session_parked",
                        "created_at": now - 86400 * 6,
                        "updated_at": now - 7200,
                    },
                ]
            ),
            encoding="utf-8",
        )
        briefs.set_project_pause("beta-app", True, reason="Paused project")
        tok = config.get_or_create_auth_token()
        # Seed a passkey so remote reopen enforces 428 passkey step-up
        config.write_json_atomic(
            Path(self._tmp.name) / "passkeys.json",
            [
                {
                    "id": "pk-reopen-test-1",
                    "label": "Test iPhone",
                    "public_key_pem": "-----BEGIN PUBLIC KEY-----\nDUMMY\n-----END PUBLIC KEY-----\n",
                    "sign_count": 1,
                    "created_at": now - 3600,
                }
            ],
            mode=0o600,
        )

        fake_live = [{"name": "alpha-director", "state": "idle", "paused": False, "project": "alpha-app", "cwd": ""}]
        fake_parked = [{"name": "old-parked-seat", "state": "parked", "project": "02-beacon", "cwd": ""}]

        async def _run() -> None:
            with (
                patch.object(server, "list_sessions", return_value=fake_live),
                patch.object(server, "list_parked_sessions", return_value=fake_parked),
                patch.object(server, "collect_all_usage", return_value={"accounts": [], "system": {}, "updated_at": now}),
                patch.object(server, "agent_browser_status", return_value={}),
                patch.object(server, "collect_vault_state", return_value={}),
                patch.object(server, "collect_extension_state_fields", return_value={}),
                patch.object(server, "get_bug_reports_payload", return_value={}),
                patch.object(server, "load_project_metadata", return_value={}),
                patch.object(server, "list_unstarted_manifest_sessions", return_value=[]),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _req(
                    method: str, path: str, body: dict[str, Any] | None = None, headers: dict[str, str] | None = None
                ) -> tuple[int, dict[str, Any]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    hdrs = dict(headers or {})
                    if data is not None:
                        hdrs.setdefault("Content-Type", "application/json")
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs, method=method)
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read().decode("utf-8"))

                try:
                    # Initially: b-paused-q is in stale_briefs, b-sup-parked is superseded; 0 active open
                    _, st0 = await asyncio.to_thread(_req, "GET", "/api/state")
                    self.assertEqual([b["id"] for b in st0["briefs"] if b["status"] == "open"], [])
                    self.assertEqual([b["id"] for b in st0["stale_briefs"]], ["b-paused-q"])

                    # 1. Remote reopen WITHOUT passkey proof MUST return 428 and leave brief unchanged
                    st428, body428 = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs/b-paused-q/reopen",
                        {},
                        {"Cookie": f"fleet_auth={tok}", "X-Forwarded-For": "100.77.88.99", "X-Forwarded-Proto": "https"},
                    )
                    self.assertEqual(st428, 428, body428)
                    self.assertTrue(body428.get("passkey_required"))

                    # 2. Loopback owner "Ask again" on paused-project stale brief -> moves to active open & stays open!
                    st_ok1, res1 = await asyncio.to_thread(_req, "POST", "/api/briefs/b-paused-q/reopen", {})
                    self.assertEqual(st_ok1, 200, res1)
                    self.assertTrue(res1["ok"])
                    self.assertEqual(res1["brief"]["status"], "open")
                    self.assertTrue(res1["brief"]["force_open"])

                    # 3. Loopback owner "Ask again" on superseded parked brief -> moves back to active open!
                    st_ok2, res2 = await asyncio.to_thread(_req, "POST", "/api/briefs/b-sup-parked/reopen", {})
                    self.assertEqual(st_ok2, 200, res2)
                    self.assertEqual(res2["brief"]["status"], "open")
                    self.assertEqual(res2["brief"]["superseded_reason"], "")

                    # 4. Both stay active open even after a fresh build_state_payload() + reconcile_stale_briefs()!
                    fresh = server.build_state_payload(force_usage_refresh=False)
                    self.assertEqual(
                        {b["id"] for b in fresh["briefs"] if b["status"] == "open"},
                        {"b-paused-q", "b-sup-parked"},
                    )
                    self.assertEqual(fresh["stale_briefs"], [])

                    # 5. Unknown brief -> 404
                    st404, _ = await asyncio.to_thread(_req, "POST", "/api/briefs/brief-nope/reopen", {})
                    self.assertEqual(st404, 404)
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_briefs_set_aside_section_and_ask_again_in_quiet_browser(self) -> None:
        """Agents, Asking: a folded 'Set aside 3' with plain reasons and ages, and 'Ask again' brings one back."""
        import shutil
        import subprocess
        import sys

        qb_env = (os.environ.get("FLEET_QUIET_BROWSER_MJS") or "").strip()
        gpu_env = (os.environ.get("FLEET_GPU_PY") or "").strip()
        quiet_mjs = Path(qb_env).expanduser() if qb_env else Path("/dev/null/missing-quiet-browser.mjs")
        gpu_py = Path(gpu_env).expanduser() if gpu_env else Path("/dev/null/missing-gpu.py")
        node_bin = shutil.which("node")
        if not node_bin or not quiet_mjs.is_file():
            self.skipTest("node or FLEET_QUIET_BROWSER_MJS unavailable")

        now = time.time()
        briefs_path = Path(self._tmp.name) / "awaiting_briefs.json"
        briefs_path.write_text(
            json.dumps(
                [
                    {
                        "id": "b-ui-active",
                        "session": "beacon-director",
                        "project": "02-beacon",
                        "project_slug": "beacon",
                        "kind": "question",
                        "title": "Pick lighting preset for Scene 4",
                        "summary": "Golden hour vs overcast dusk.",
                        "options": ["Golden hour", "Overcast dusk"],
                        "status": "open",
                        "created_at": now - 900,
                        "updated_at": now - 900,
                    },
                    {
                        "id": "b-ui-paused",
                        "session": "beta-director",
                        "project": "03-beta-app",
                        "project_slug": "beta-app",
                        "kind": "question",
                        "title": "Add Writing practice mode to iPhone?",
                        "summary": "Learner feedback asks for a dedicated Writing tab alongside Flashcards.",
                        "status": "open",
                        "created_at": now - 86400 * 3,
                        "updated_at": now - 86400 * 3,
                    },
                    {
                        "id": "b-ui-parked",
                        "session": "beacon-shader-1",
                        "project": "02-beacon",
                        "project_slug": "beacon",
                        "kind": "blocker",
                        "title": "Startup blocked: Session belongs to another account",
                        "summary": "Previous seat hit quota before finishing bloom pass.",
                        "status": "superseded",
                        "superseded_at": now - 86400 * 2,
                        "superseded_reason": "session_parked",
                        "created_at": now - 86400 * 5,
                        "updated_at": now - 86400 * 2,
                    },
                    {
                        "id": "b-ui-gone",
                        "session": "site-neon",
                        "project": "04-sandbox",
                        "project_slug": "sandbox",
                        "kind": "blocker",
                        "title": "Startup blocked: Sign-in required",
                        "summary": "Session closed before sign-in finished.",
                        "status": "superseded",
                        "superseded_at": now - 86400 * 4,
                        "superseded_reason": "session_gone",
                        "created_at": now - 86400 * 6,
                        "updated_at": now - 86400 * 4,
                    },
                ]
            ),
            encoding="utf-8",
        )
        briefs.set_project_pause("beta-app", True, reason="Paused project")
        fake_live = [{"name": "beacon-director", "state": "idle", "paused": False, "project": "02-beacon", "cwd": ""}]
        fake_parked = [{"name": "beacon-shader-1", "state": "parked", "project": "02-beacon", "cwd": ""}]
        still_path = os.environ.get("FLEET_CAPTURE_SET_ASIDE_STILL", "").strip()

        async def _run() -> None:
            with (
                patch.object(server, "list_sessions", return_value=fake_live),
                patch.object(server, "list_parked_sessions", return_value=fake_parked),
                patch.object(server, "collect_all_usage", return_value={"accounts": [], "system": {}, "updated_at": now}),
                patch.object(server, "agent_browser_status", return_value={}),
                patch.object(server, "collect_vault_state", return_value={}),
                patch.object(server, "collect_extension_state_fields", return_value={}),
                patch.object(server, "get_bug_reports_payload", return_value={}),
                patch.object(server, "load_project_metadata", return_value={}),
                patch.object(server, "list_unstarted_manifest_sessions", return_value=[]),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                base_url = f"http://127.0.0.1:{port}"
                script_path = Path(self._tmp.name) / "check_set_aside.mjs"
                script_path.write_text(
                    f"""
import {{ pathToFileURL }} from "node:url";
const {{ chromium }} = await import(pathToFileURL({json.dumps(str(quiet_mjs))}).href);
const baseUrl = process.argv[2];
const stillPath = process.argv[3] || "";
const pageErrors = [];
const consoleErrors = [];
const failedHttp = [];
const browser = await chromium.launch({{ headless: true }});
try {{
  const context = await browser.newContext({{ viewport: {{ width: 390, height: 844 }}, deviceScaleFactor: 3 }});
  const page = await context.newPage();
  page.on("pageerror", (e) => pageErrors.push(String(e?.stack || e)));
  page.on("console", (m) => {{ if (m.type() === "error") consoleErrors.push(m.text()); }});
  page.on("response", (r) => {{ if (r.status() >= 400) failedHttp.push({{ status: r.status(), url: r.url() }}); }});

  await page.goto(baseUrl + "/?tab=agents", {{ waitUntil: "domcontentloaded", timeout: 15000 }});
  await page.locator(".asks-head").click();
  const aside = page.locator(".asks-list .disclosure", {{ hasText: "Set aside" }});
  const head = aside.locator(".disclosure-head");
  const rows = aside.locator(".row");
  await head.waitFor({{ timeout: 10000 }});
  const label = async () => (await head.innerText()).replace(/\\s+/g, " ").trim();
  const beforeLabel = await label();
  const collapsedCards = (await head.getAttribute("aria-expanded")) === "true" ? await rows.count() : 0;

  await head.click();
  await rows.first().waitFor({{ timeout: 5000 }});
  const expandedCards = await rows.evaluateAll((els) => els.map((el) => ({{
    text: (el.innerText || "").trim(),
    hasAskAgain: [...el.querySelectorAll("button")].some((b) => b.textContent.trim() === "Ask again"),
  }})));

  if (stillPath) {{
    await aside.scrollIntoViewIfNeeded();
    await page.waitForTimeout(400);
    await page.screenshot({{ path: stillPath, fullPage: false }});
  }}

  // Bring back the one whose project is paused.
  await rows.filter({{ hasText: "Add Writing practice mode" }}).getByRole("button", {{ name: "Ask again" }}).click();
  await page.locator(".asks-list > .ask", {{ hasText: "Add Writing practice mode" }}).waitFor({{ timeout: 5000 }});
  await page.waitForTimeout(500);
  const afterLabel = await label();
  const asked = await page.locator(".asks-list > .ask .ask-question").allInnerTexts();

  console.log(JSON.stringify({{
    beforeLabel,
    collapsedCards,
    expandedCards,
    afterLabel,
    asked,
    pageErrors,
    consoleErrors,
    failedHttp,
  }}));
}} finally {{
  await browser.close();
}}
""",
                    encoding="utf-8",
                )
                try:
                    cmd = (
                        [
                            sys.executable,
                            str(gpu_py),
                            "run",
                            "--who",
                            "fleet-test",
                            "--kind",
                            "parallel",
                            "--label",
                            "briefs-set-aside-ui",
                            "--",
                            node_bin,
                            str(script_path),
                            base_url,
                            still_path,
                        ]
                        if gpu_py.is_file()
                        else [node_bin, str(script_path), base_url, still_path]
                    )
                    proc = await asyncio.to_thread(
                        subprocess.run,
                        cmd,
                        capture_output=True,
                        text=True,
                        timeout=60.0,
                    )
                    self.assertEqual(proc.returncode, 0, f"Browser UI check failed:\n{proc.stdout}\n{proc.stderr}")
                    json_ln = next(
                        (ln.strip() for ln in reversed(proc.stdout.splitlines()) if ln.strip().startswith("{")),
                        "",
                    )
                    self.assertTrue(json_ln, f"No JSON line in stdout:\n{proc.stdout}\n{proc.stderr}")
                    rep = json.loads(json_ln)
                    self.assertEqual(rep["pageErrors"], [])
                    self.assertEqual(rep["consoleErrors"], [])
                    self.assertEqual(rep["failedHttp"], [])
                    self.assertEqual(rep["beforeLabel"], "Set aside 3")
                    self.assertEqual(rep["collapsedCards"], 0)
                    self.assertEqual(len(rep["expandedCards"]), 3)
                    all_txt = " | ".join(c["text"] for c in rep["expandedCards"]).lower()
                    self.assertIn("project paused", all_txt)
                    self.assertIn("session parked", all_txt)
                    self.assertIn("session ended", all_txt)
                    self.assertTrue(all(c["hasAskAgain"] for c in rep["expandedCards"]))
                    self.assertEqual(rep["afterLabel"], "Set aside 2")
                    self.assertIn("Add Writing practice mode to iPhone?", rep["asked"])
                finally:
                    await srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
