"""Tests for Sessions Provider API v1 additions on Fleet briefs (choices, refs, SSE, resolve)."""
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

from fleetd import briefs, mcp_server, server


class TestBriefsPoV1(unittest.TestCase):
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

    def test_choices_options_sync_and_url_sanitization(self) -> None:
        raw_choices = [
            {"label": "A — Warm", "image_url": "/api/v2/media/windmill-a.webp"},
            {"label": "B — Cool", "image_url": "po://windmill/renders/post-9#f=1575"},
            {"label": "C — HTTPS", "image_url": "https://example.com/pic.png"},
            {"label": "D — XSS", "image_url": "javascript:alert(1)"},
            {"label": "E — Data", "image_url": "data:image/svg+xml,<svg/>"},
            {"label": "F — ProtoRel", "image_url": "//evil.example/x.png"},
            {"label": "G — Plain"},
            {"label": "H — Eighth"},
            {"label": "I — Dropped Ninth"},
        ]
        b = briefs.post_brief(
            session="windmill-director",
            title="Pick lighting",
            summary="A or B?",
            choices=raw_choices,
            replace_previous=False,
        )
        self.assertEqual(len(b["choices"]), 8)
        self.assertEqual(b["options"], [c["label"] for c in b["choices"]])
        self.assertEqual(b["choices"][0]["image_url"], "/api/v2/media/windmill-a.webp")
        # Legacy po:// scheme is no longer accepted as an image_url
        self.assertNotIn("image_url", b["choices"][1])
        self.assertEqual(b["choices"][2]["image_url"], "https://example.com/pic.png")
        self.assertNotIn("image_url", b["choices"][3])
        self.assertNotIn("image_url", b["choices"][4])
        self.assertNotIn("image_url", b["choices"][5])
        self.assertNotIn("image_url", b["choices"][6])

        # Legacy options-only post derives choices automatically
        b_legacy = briefs.post_brief(
            session="windmill-director",
            title="Legacy options",
            summary="Pick one",
            options=["Yes", "No"],
            replace_previous=False,
        )
        self.assertEqual(b_legacy["options"], ["Yes", "No"])
        self.assertEqual(b_legacy["choices"], [{"label": "Yes"}, {"label": "No"}])

    def test_refs_verbatim_cap_16_and_project_slug(self) -> None:
        refs = [f"po://windmill/renders/post-{i}#f={1500 + i}" for i in range(20)]
        refs.insert(1, refs[0])  # duplicate should be deduped
        b = briefs.post_brief(
            session="worker-1",
            title="Check grain",
            summary="Inspect frame 1500",
            refs=refs,
            replace_previous=False,
        )
        self.assertEqual(len(b["refs"]), 16)
        self.assertEqual(b["refs"][0], "po://windmill/renders/post-0#f=1500")
        self.assertEqual(b["refs"][1], "po://windmill/renders/post-1#f=1501")
        # po_link is stripped; project_slug still derived cleanly from ref scheme
        self.assertNotIn("po_link", b)
        self.assertEqual(b["project_slug"], "windmill")
        self.assertEqual(b["project"], "windmill")

        # Filtering list_briefs by project slug matches
        found = briefs.list_briefs(status="open", project="windmill")
        self.assertEqual([x["id"] for x in found], [b["id"]])

        # Explicit new project slug is preserved
        b_custom = briefs.post_brief(
            session="custom-worker",
            project="new-project-30",
            title="New project check",
            summary="Check slug preservation",
            replace_previous=False,
        )
        self.assertEqual(b_custom["project_slug"], "new-project-30")

    def test_format_brief_answer_message(self) -> None:
        b = {
            "id": "brief-aabbccdd",
            "title": "Pick look A or B",
            "refs": ["po://windmill/renders/post-42#f=1575", "po://windmill/boards/lighting"],
        }
        msg = briefs.format_brief_answer_message(b, "A — Warm — Use this for final")
        self.assertEqual(
            msg,
            '[Brief brief-aabbccdd answered: "Pick look A or B"] A — Warm — Use this for final\n'
            "Refs: po://windmill/renders/post-42#f=1575, po://windmill/boards/lighting",
        )

    def test_mcp_post_brief_carries_choices_refs_and_replace_previous(self) -> None:
        res1 = mcp_server.handle_tool_call(
            "fleet_post_brief",
            {
                "session": "windmill-director",
                "project": "windmill",
                "title": "Q1: Blade angle",
                "summary": "Pick A or B",
                "choices": [
                    {"label": "A", "image_url": "/api/v2/media/a.webp"},
                    {"label": "B", "image_url": "/api/v2/media/b.webp"},
                ],
                "refs": ["po://windmill/renders/post-1#f=120"],
                "replace_previous": False,
            },
        )
        res2 = mcp_server.handle_tool_call(
            "fleet_post_brief",
            {
                "session": "windmill-director",
                "project": "windmill",
                "title": "Q2: Millstone color",
                "summary": "Keep pale grey?",
                "options": ["Yes", "Darker"],
                "refs": ["po://windmill/renders/post-2#f=240"],
                "replace_previous": False,
            },
        )
        self.assertTrue(res1["ok"] and res2["ok"])
        open_list = briefs.list_briefs(status="open", session="windmill-director")
        self.assertEqual(len(open_list), 2)
        b1 = next(x for x in open_list if x["id"] == res1["brief"]["id"])
        self.assertEqual(b1["choices"][0]["image_url"], "/api/v2/media/a.webp")
        self.assertEqual(b1["options"], ["A", "B"])
        self.assertEqual(b1["refs"], ["po://windmill/renders/post-1#f=120"])
        self.assertEqual(b1["project_slug"], "windmill")

    def test_http_provider_sse_and_resolve_with_refs_and_choices(self) -> None:
        # Configure optional user project mapping via projects.json
        (Path(self._tmp.name) / "projects.json").write_text(
            json.dumps([{"slug": "beacon", "title": "Beacon", "folder": "02-beacon"}]),
            encoding="utf-8",
        )
        sent_messages: list[tuple[str, str, str, bool]] = []

        def _fake_send(name: str, msg: str, sender: str = "owner", interrupt: bool = False) -> dict[str, Any]:
            sent_messages.append((name, msg, sender, interrupt))
            return {"ok": True, "delivered": True, "to": name}

        fake_sessions = [
            {
                "name": "windmill-director",
                "cli": "claude",
                "account": "claude-2",
                "role": "director",
                "state": "idle",
                "cwd": "/Users/demo/Documents/GitHub/demo-workspace/02-beacon",
                "project": "02-beacon",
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
                patch.object(server, "send_message", side_effect=_fake_send),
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
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read().decode("utf-8"))

                try:
                    st1, p1 = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {
                            "session": "windmill-director",
                            "project": "beacon",
                            "title": "Sky look",
                            "summary": "Pick morning or dusk",
                            "choices": [
                                {"label": "A: Morning", "image_url": "/api/v2/media/sky-a.webp"},
                                {"label": "B: Dusk", "image_url": "/api/v2/media/sky-b.webp"},
                            ],
                            "refs": ["po://windmill/renders/r12#f=1575"],
                            "replace_previous": False,
                        },
                    )
                    self.assertEqual(st1, 200)
                    self.assertNotIn("state", p1)
                    b1_id = p1["brief"]["id"]
                    self.assertEqual(p1["brief"]["project_slug"], "beacon")
                    self.assertEqual(p1["brief"]["options"], ["A: Morning", "B: Dusk"])
                    self.assertEqual(p1["brief"]["choices"][0]["image_url"], "/api/v2/media/sky-a.webp")
                    self.assertEqual(p1["brief"]["refs"], ["po://windmill/renders/r12#f=1575"])

                    # Second concurrent question from same session with replace_previous: false
                    st2, p2 = await asyncio.to_thread(
                        _req,
                        "POST",
                        "/api/briefs",
                        {
                            "session": "windmill-director",
                            "project": "beacon",
                            "title": "Sail speed",
                            "summary": "Faster or slower?",
                            "options": ["Faster", "Slower"],
                            "refs": ["po://windmill/renders/r12#f=200"],
                            "replace_previous": False,
                        },
                    )
                    self.assertEqual(st2, 200)
                    b2_id = p2["brief"]["id"]

                    # Verify provider snapshot exposes both with choices, refs, project_slug, and configured project folders
                    st_prov, prov = await asyncio.to_thread(_req, "GET", "/api/sessions-provider")
                    self.assertEqual(st_prov, 200)
                    proj_by_slug = {p["slug"]: p for p in prov["projects"]}
                    self.assertEqual(proj_by_slug["beacon"]["folder"], "02-beacon")
                    self.assertEqual(set(proj_by_slug.keys()), {"beacon"})
                    # Ensure no two projects share the same non-empty folder
                    non_empty_folders = [p["folder"] for p in prov["projects"] if p.get("folder")]
                    self.assertEqual(len(non_empty_folders), len(set(non_empty_folders)))
                    # Verify generic project classification (configured projects.json + repo cwd + fallback)
                    self.assertEqual(briefs.classify_project_slug(name="bc-director", project="beacon"), "beacon")
                    self.assertEqual(briefs.classify_project_slug(name="api-worker", cwd="/tmp/workspaces/my-app"), "my-app")
                    self.assertEqual(briefs.classify_project_slug(name="unscoped-worker"), "general")
                    self.assertEqual(len(prov["briefs"]), 2)
                    pb1 = next(x for x in prov["briefs"] if x["id"] == b1_id)
                    self.assertEqual(pb1["project_slug"], "beacon")
                    self.assertEqual(pb1["choices"][1]["image_url"], "/api/v2/media/sky-b.webp")
                    self.assertEqual(pb1["refs"], ["po://windmill/renders/r12#f=1575"])

                    # Connect SSE and verify choices/refs stream and resolve pushes immediately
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
                    self.assertEqual(len(ev1["briefs"]), 2)
                    sb1 = next(x for x in ev1["briefs"] if x["id"] == b1_id)
                    self.assertEqual(sb1["refs"], ["po://windmill/renders/r12#f=1575"])
                    self.assertEqual(sb1["choices"][0]["image_url"], "/api/v2/media/sky-a.webp")

                    # Resolve brief 1: must deliver contextual message with refs to windmill-director
                    st_res, res = await asyncio.to_thread(
                        _req,
                        "POST",
                        f"/api/briefs/{b1_id}/resolve",
                        {
                            "chosen_option": "A: Morning",
                            "answer": "Go warm",
                            "source": "deck-ui",
                        },
                    )
                    self.assertEqual(st_res, 200)
                    self.assertNotIn("state", res)
                    self.assertTrue(res["delivered"])
                    self.assertEqual(len(sent_messages), 1)
                    self.assertEqual(sent_messages[0][0], "windmill-director")
                    self.assertEqual(
                        sent_messages[0][1],
                        f'[Brief {b1_id} answered: "Sky look"] A: Morning — Go warm\n'
                        "Refs: po://windmill/renders/r12#f=1575",
                    )

                    ev2 = await _next_sse()
                    self.assertEqual([x["id"] for x in ev2["briefs"]], [b2_id])
                    self.assertEqual(ev2["recent_resolved_briefs"][0]["id"], b1_id)
                    self.assertEqual(ev2["recent_resolved_briefs"][0]["refs"], ["po://windmill/renders/r12#f=1575"])

                    writer.close()
                    await writer.wait_closed()
                finally:
                    await srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
