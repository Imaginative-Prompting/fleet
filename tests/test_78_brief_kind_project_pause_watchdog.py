"""Tests for brief.kind, project-level paused state, and watchdog parked/cancelled team guards."""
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
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import briefs, mcp_server, server, watchdog


class TestBriefKindProjectPauseAndWatchdog(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_state = os.environ.get("FLEET_STATE_DIR")
        self._old_no_daemon = os.environ.get("FLEET_NO_DAEMON")
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        os.environ["FLEET_NO_DAEMON"] = "1"

    def tearDown(self) -> None:
        if self._old_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._old_state
        if self._old_no_daemon is None:
            os.environ.pop("FLEET_NO_DAEMON", None)
        else:
            os.environ["FLEET_NO_DAEMON"] = self._old_no_daemon
        self._tmp.cleanup()

    def test_brief_kind_default_legacy_validation_and_filter(self) -> None:
        # Legacy brief on disk without `kind` reads as "question"
        legacy_path = Path(self._tmp.name) / "awaiting_briefs.json"
        legacy_path.write_text(
            json.dumps(
                [
                    {
                        "id": "brief-legacy01",
                        "session": "windmill-director",
                        "project": "windmill",
                        "title": "Old brief",
                        "summary": "No kind field stored",
                        "status": "open",
                        "created_at": 1796400000.0,
                        "updated_at": 1796400000.0,
                    }
                ]
            ),
            encoding="utf-8",
        )
        loaded = briefs.get_brief("brief-legacy01")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["kind"], "question")

        b_q = briefs.post_brief(
            session="windmill-director",
            title="Pick look",
            summary="A or B?",
            replace_previous=False,
        )
        self.assertEqual(b_q["kind"], "question")

        b_blk = briefs.post_brief(
            session="loop5-base",
            title="Login needed",
            summary="Session stuck on /login",
            kind="blocker",
            replace_previous=False,
        )
        self.assertEqual(b_blk["kind"], "blocker")

        b_info = mcp_server.handle_tool_call(
            "fleet_post_brief",
            {
                "session": "demo-director",
                "title": "Heads up",
                "summary": "Reload complete",
                "kind": "info",
                "replace_previous": False,
            },
        )["brief"]
        self.assertEqual(b_info["kind"], "info")

        with self.assertRaises(ValueError):
            briefs.post_brief(session="x", title="Bad", summary="Bad", kind="urgent")

        self.assertEqual([x["id"] for x in briefs.list_briefs(kind="blocker")], [b_blk["id"]])
        self.assertEqual([x["id"] for x in briefs.list_briefs(kind="info")], [b_info["id"]])
        self.assertEqual(len(briefs.list_briefs(kind="question")), 2)

    def test_http_project_pause_and_brief_kind_over_provider_and_sse(self) -> None:
        (Path(self._tmp.name) / "projects.json").write_text(
            json.dumps(
                [
                    {
                        "slug": "story-pipeline",
                        "title": "Story Pipeline",
                        "folder": "06-story-pipeline",
                    }
                ]
            ),
            encoding="utf-8",
        )
        fake_sessions = [
            {
                "name": "story-director",
                "cli": "claude",
                "account": "claude-2",
                "role": "director",
                "state": "idle",
                "cwd": "/Users/demo/Documents/GitHub/demo-workspace/06-story-pipeline",
                "project": "06-story-pipeline",
                "last_activity_at": 1796400000.0,
            }
        ]

        def _fake_build_state(_force: bool = False) -> dict[str, Any]:
            return {
                "sessions": [dict(s) for s in fake_sessions],
                "parked": [],
                "briefs": briefs.list_briefs(),
                "accounts": [],
                "updated_at": 1796400000.0,
            }

        async def _run() -> None:
            with (
                patch.object(server, "build_state_payload", side_effect=_fake_build_state),
                patch.object(server, "list_sessions", return_value=fake_sessions),
                patch.object(server, "list_parked_sessions", return_value=[]),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]

                def _req(
                    method: str,
                    path: str,
                    body: dict[str, Any] | None = None,
                    extra_headers: dict[str, str] | None = None,
                ) -> tuple[int, dict[str, Any]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    hdrs = {"Content-Type": "application/json"} if data is not None else {}
                    if extra_headers:
                        hdrs.update(extra_headers)
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs, method=method)
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read().decode("utf-8"))

                try:
                    # Post blocker + question briefs
                    st_b, pb = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {
                            "session": "loop5-base",
                            "project": "satisfying",
                            "title": "Blocked on login",
                            "summary": "Needs /login",
                            "kind": "blocker",
                            "replace_previous": False,
                        },
                    )
                    self.assertEqual(st_b, 200)
                    self.assertEqual(pb["brief"]["kind"], "blocker")

                    # Invalid kind -> 400
                    st_bad, _ = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {"session": "x", "title": "t", "summary": "s", "kind": "nonsense"},
                    )
                    self.assertEqual(st_bad, 400)

                    # Remote proxied call without owner token CANNOT flip project pause (403)
                    st_403, _ = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/projects/story-pipeline/pause",
                        {"paused": True},
                        {"X-Fleet-Remote-Client": "1"},
                    )
                    self.assertEqual(st_403, 403)

                    # Connect SSE before pausing project
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    writer.write(b"GET /api/sessions-provider/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    await writer.drain()

                    async def _next_sse() -> dict[str, Any]:
                        while True:
                            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                            if not line:
                                raise RuntimeError("SSE EOF")
                            txt = line.decode("utf-8", errors="replace").strip()
                            if txt.startswith("data: "):
                                return json.loads(txt[6:])

                    ev1 = await _next_sse()
                    p1 = {p["slug"]: p for p in ev1["projects"]}
                    self.assertFalse(p1["story-pipeline"]["paused"])
                    self.assertIsNone(p1["story-pipeline"]["paused_at"])
                    self.assertEqual(ev1["briefs"][0]["kind"], "blocker")

                    # Local loopback pause sets paused + paused_at and pushes SSE immediately
                    st_p, pres = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/projects/06-story-pipeline/pause",
                        {"paused": True, "reason": "paused on owner's word", "by": "chief-of-staff"},
                    )
                    self.assertEqual(st_p, 200)
                    self.assertEqual(pres["slug"], "story-pipeline")
                    self.assertTrue(pres["paused"])
                    self.assertIsNotNone(pres["paused_at"])

                    ev2 = await _next_sse()
                    p2 = {p["slug"]: p for p in ev2["projects"]}
                    self.assertTrue(p2["story-pipeline"]["paused"])
                    self.assertIsNotNone(p2["story-pipeline"]["paused_at"])
                    self.assertEqual(p2["story-pipeline"]["paused_reason"], "paused on owner's word")
                    self.assertEqual(p2["story-pipeline"]["paused_by"], "chief-of-staff")

                    # Resume clears pause cleanly
                    st_r, rres = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/projects/story-pipeline/pause",
                        {"paused": False, "by": "chief-of-staff"},
                    )
                    self.assertEqual(st_r, 200)
                    self.assertFalse(rres["paused"])
                    self.assertIsNone(rres["paused_at"])

                    ev3 = await _next_sse()
                    p3 = {p["slug"]: p for p in ev3["projects"]}
                    self.assertFalse(p3["story-pipeline"]["paused"])
                    self.assertIsNone(p3["story-pipeline"]["paused_at"])

                    writer.close()
                    await writer.wait_closed()
                finally:
                    await srv.close()

        asyncio.run(_run())

    def test_watchdog_skips_project_paused_sessions_md_and_parked_teams(self) -> None:
        now = 1796500000.0
        doc_dir = Path(self._tmp.name) / "demo-job" / "docs"
        doc_dir.mkdir(parents=True, exist_ok=True)
        empty_usage_md = Path(self._tmp.name) / "usage-manager.md"
        empty_usage_md.write_text("# Usage\n", encoding="utf-8")

        team_specs = [
            {
                "slug": "demo-video",
                "title": "Demo Video",
                "director": "demo-video-director",
                "worker_prefixes": ("dv-",),
                "state_globs": (
                    str(doc_dir / "SESSIONS.md"),
                    str(doc_dir / "director.md"),
                ),
            }
        ]
        sessions = [
            {
                "name": "demo-video-director",
                "role": "director",
                "state": "idle",
                "cwd": str(doc_dir.parent),
                "last_active_at": now - 3600,
                "last_snippet": "Waiting for next milestone",
            },
            {
                "name": "dv-kit",
                "role": "worker",
                "state": "idle",
                "cwd": str(doc_dir.parent),
                "last_active_at": now - 3000,
                "last_snippet": "Handoff refreshed, waiting on the director.",
            },
        ]

        # Sanity: with no pause, no SESSIONS.md, no parked workers, watchdog WOULD flag stalled
        ev_active = watchdog.evaluate_watchdog(
            sessions,
            [],
            {},
            now=now,
            team_specs=team_specs,
            lock_globs=(),
            usage_manager_path=empty_usage_md,
            project_pauses={},
            parked_sessions=[],
        )
        self.assertEqual(len(ev_active["heartbeats_due"]), 1)

        # (A) Project-level pause skips watchdog completely
        briefs.set_project_pause("demo-video", True, reason="film cancelled", by="lead-agent")
        ev_proj_paused = watchdog.evaluate_watchdog(
            sessions,
            [],
            {},
            now=now,
            team_specs=team_specs,
            lock_globs=(),
            usage_manager_path=empty_usage_md,
            parked_sessions=[],
        )
        self.assertEqual(ev_proj_paused["heartbeats_due"], [])
        self.assertEqual(ev_proj_paused["stalled_teams"], [])
        briefs.set_project_pause("demo-video", False)

        # (B) docs/SESSIONS.md marking team cancelled/parked skips watchdog
        sessions_md = doc_dir / "SESSIONS.md"
        sessions_md.write_text(
            "# Sessions\nThe film was cancelled on 1 Dec. All five are closed (parked).\n",
            encoding="utf-8",
        )
        ev_sessions_md = watchdog.evaluate_watchdog(
            sessions,
            [],
            {},
            now=now,
            team_specs=team_specs,
            lock_globs=(),
            usage_manager_path=empty_usage_md,
            project_pauses={},
            parked_sessions=[],
        )
        self.assertEqual(ev_sessions_md["heartbeats_due"], [])
        sessions_md.unlink()

        # (C) Large append-only director.md (>16 KB) with cancellation at the tail skips watchdog
        dir_md = doc_dir / "director.md"
        dir_md.write_text(
            "# Director log\n## Open\n- [ ] Old open item\n"
            + ("filler line\n" * 2000)
            + "\n- **Tue 1 Dec: THE FILM IS CANCELLED — team is parked.**\n",
            encoding="utf-8",
        )
        ev_tail = watchdog.evaluate_watchdog(
            sessions,
            [],
            {},
            now=now,
            team_specs=team_specs,
            lock_globs=(),
            usage_manager_path=empty_usage_md,
            project_pauses={},
            parked_sessions=[],
        )
        self.assertEqual(ev_tail["heartbeats_due"], [])
        dir_md.unlink()

        # (D) Director live + open doc item, but all workers are in parked_sessions -> skips watchdog
        dir_md.write_text("# Director\n## Open\n- [ ] Stale checklist item\n", encoding="utf-8")
        ev_parked_workers = watchdog.evaluate_watchdog(
            [sessions[0]],  # only director live; no live dv-* workers
            [],
            {},
            now=now,
            team_specs=team_specs,
            lock_globs=(),
            usage_manager_path=empty_usage_md,
            project_pauses={},
            parked_sessions=[{"name": "dv-capture"}, {"name": "dv-craft"}, {"name": "dv-kit"}],
        )
        self.assertEqual(ev_parked_workers["heartbeats_due"], [])

    def test_watchdog_blocker_brief_uses_kind_blocker(self) -> None:
        now = 1796500000.0
        posted: list[dict[str, Any]] = []

        def _cap_brief(**kw: Any) -> dict[str, Any]:
            posted.append(kw)
            return briefs.post_brief(**kw)

        empty_usage_md = Path(self._tmp.name) / "usage-manager.md"
        empty_usage_md.write_text("# Usage\n", encoding="utf-8")
        # Pre-seed an already-retried session that hit a second transient API error -> triggers escalate_due brief
        wd_state = {
            "api_retries": {
                "worker-a": {"error_ts": now - 400, "retried_at": now - 300, "count": 1, "escalated": False}
            }
        }
        watchdog.save_watchdog_state(wd_state)
        sessions = [
            {
                "name": "worker-a",
                "role": "worker",
                "state": "idle",
                "last_active_at": now - 120,
                "last_snippet": "API Error: 529 Overloaded",
            }
        ]
        watchdog.run_watchdog_tick(
            now=now,
            sessions=sessions,
            briefs=[],
            team_specs=[],
            lock_globs=(),
            enable_auto_probe=False,
            send_fn=lambda *a, **kw: {"ok": True},
            brief_fn=_cap_brief,
        )
        self.assertEqual(len(posted), 1)
        self.assertEqual(posted[0].get("kind"), "blocker")
        self.assertNotIn("priority", posted[0])


if __name__ == "__main__":
    unittest.main()
