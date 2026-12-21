"""Tests for Item 5: companion app decoupling, generic opt-in LocalAppProxy, clean sessions-provider."""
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
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import briefs, config, mcp_server, owner, projects, server, trip


class TestItem5PoStripAndGenericProxy(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-item5-")
        self._root = Path(self._tmp.name)
        os.chmod(self._root, 0o700)
        self._state_dir = self._root / "state"
        self._state_dir.mkdir(mode=0o700)
        self._prev_env = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_ISOLATED",
                "FLEET_NO_DAEMON",
                "FLEET_INPROCESS_STATE_REFRESH",
                "FLEET_VAULT_NO_NOTIFY",
                "FLEET_WORKSPACES_DIR",
                "FLEET_CHANNEL_DIR",
            )
        }
        os.environ["FLEET_STATE_DIR"] = str(self._state_dir)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
        os.environ["FLEET_VAULT_NO_NOTIFY"] = "1"

    async def asyncTearDown(self) -> None:
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    async def test_no_po_link_in_briefs_mcp_state_or_sessions_provider(self) -> None:
        """po_link is stripped from post_brief, list_briefs, mcp_server schema, /api/state, and /api/sessions-provider."""
        # 1. MCP fleet_post_brief schema no longer advertises po_link
        post_tool = next(t for t in mcp_server.TOOLS if t["name"] == "fleet_post_brief")
        props = post_tool["inputSchema"]["properties"]
        self.assertNotIn("po_link", props)
        self.assertNotIn("po_link", post_tool["description"])

        # 2. post_brief never emits po_link (even if an old caller passes po_link or refs)
        b = briefs.post_brief(
            session="demo-worker",
            project="my-app",
            title="Pick deploy target",
            summary="Ready to deploy",
            refs=["app://my-app/build/42"],
            replace_previous=False,
        )
        self.assertNotIn("po_link", b)
        self.assertEqual(b["project_slug"], "my-app")

        # 3. Sessions provider payload emits zero po_link and zero hardcoded personal project catalog
        with patch.object(server, "list_sessions", return_value=[]), patch.object(
            server, "list_parked_sessions", return_value=[]
        ):
            prov = server.build_sessions_provider_payload(port=7399)
        self.assertEqual(len(prov["briefs"]), 1)
        self.assertNotIn("po_link", prov["briefs"][0])
        proj_slugs = {p["slug"] for p in prov["projects"]}
        self.assertEqual(proj_slugs, set(), f"No unconfigured personal projects should appear by default: {proj_slugs}")

    async def test_projects_module_does_not_read_po_overview_dir_and_groups_by_workspace(self) -> None:
        """projects.py ignores .overview/projects/ and groups sessions generically by workspace folder / projects.json."""
        ws = self._root / "workspaces"
        (ws / "01-alpha-app").mkdir(parents=True)
        (ws / "01-alpha-app" / "README.md").write_text("# 01 · Alpha App\n", encoding="utf-8")
        # Plant a PO .overview/projects/ dir — MUST be ignored!
        ov = ws / ".overview" / "projects" / "secret-po-id"
        ov.mkdir(parents=True)
        (ov / "project.json").write_text(
            json.dumps({"title": "PO Override Title", "folder": "01-alpha-app"}), encoding="utf-8"
        )

        os.environ["FLEET_CHANNEL_DIR"] = str(ws)
        os.environ["FLEET_WORKSPACES_DIR"] = str(ws)
        projects.invalidate_project_index_cache()
        sessions = [
            {
                "name": "alpha-worker",
                "cli": "claude",
                "account": "claude-1",
                "role": "worker",
                "cwd": str(ws / "01-alpha-app"),
                "project": "01-alpha-app",
                "state": "idle",
                "activity_summary": "Standing by.",
            }
        ]
        projects.enrich_sessions_for_deck(sessions, [])
        self.assertEqual(sessions[0]["project_id"], "01-alpha-app")
        self.assertEqual(sessions[0]["project_label"], "Alpha App")
        self.assertNotEqual(sessions[0]["project_id"], "secret-po-id")
        self.assertNotEqual(sessions[0]["project_label"], "PO Override Title")

    async def test_local_app_proxies_off_by_default_and_generic_when_configured(self) -> None:
        """LocalAppProxy is OFF unless configured in settings.json; no PO/WIP names or default ports in host_links/trip."""
        # 1. Default settings -> 0 local proxies, no PO/WIP host links
        self.assertEqual(config.get_local_proxies(), [])
        self.assertEqual(server.build_configured_local_proxies(fleet_port=7399, owner_token="tok"), [])

        with patch.object(trip, "collect_system_health", return_value={"tailscale_ip": None, "tailscale_dns": "box.tail00000.ts.net", "tailscale_https_capable": True, "tailscale_https_active": True}):
            st = trip.tailscale_https_status(fleet_port=7399)
        self.assertEqual(list(st["urls"].keys()), ["fleet_deck"])
        self.assertNotIn("wip", st["urls"])

        # 2. Configuring a generic app in settings.json starts ONE generic LocalAppProxy on loopback
        #    with custom upstream_host and enforces f1ae342 CSRF/rebinding guard!
        received: list[tuple[str, dict[str, str]]] = []

        async def _fake_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                req_line = (await asyncio.wait_for(reader.readline(), timeout=3.0)).decode("latin-1").strip()
                hdrs: dict[str, str] = {}
                while True:
                    ln = await asyncio.wait_for(reader.readline(), timeout=3.0)
                    if not ln or ln in (b"\r\n", b"\n"):
                        break
                    if b":" in ln:
                        k, v = ln.decode("latin-1").split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                clen = int(hdrs.get("content-length") or "0")
                if clen > 0:
                    await asyncio.wait_for(reader.readexactly(clen), timeout=3.0)
                received.append((req_line, hdrs))
                body = b'{"ok":true}'
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                    + body
                )
                await writer.drain()
            finally:
                writer.close()

        up_srv = await asyncio.start_server(_fake_upstream, "127.0.0.1", 0)
        up_port = int(up_srv.sockets[0].getsockname()[1])
        try:
            config.write_json_atomic(
                self._state_dir / "settings.json",
                {
                    "local_proxies": [
                        {
                            "id": "custom-tool",
                            "label": "Custom Tool",
                            "listen_port": 0,
                            "upstream_port": up_port,
                            "upstream_host": "custom.localhost",
                            "https_port": 8499,
                        }
                    ]
                },
                mode=0o600,
            )
            proxies = server.build_configured_local_proxies(fleet_port=7399, owner_token="tok-1")
            self.assertEqual(len(proxies), 1)
            px = proxies[0]
            self.assertEqual(px.host, "127.0.0.1")
            self.assertEqual(px.upstream_host, "custom.localhost")
            await px.start()
            try:
                assert px.server is not None and px.server.sockets
                px_port = int(px.server.sockets[0].getsockname()[1])

                async def _send(hdrs: dict[str, str], body: bytes) -> int:
                    r, w = await asyncio.open_connection("127.0.0.1", px_port)
                    try:
                        h = {"Content-Length": str(len(body)), "Connection": "close", **hdrs}
                        lines = ["POST /api/ping HTTP/1.1"] + [f"{k}: {v}" for k, v in h.items()]
                        w.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
                        await w.drain()
                        st_line = await asyncio.wait_for(r.readline(), timeout=3.0)
                        return int(st_line.decode("latin-1").split(" ", 2)[1])
                    finally:
                        w.close()

                # Cross-site POST -> 403, 0 upstream hits
                c_bad = await _send(
                    {
                        "Host": f"127.0.0.1:{px_port}",
                        "Origin": "https://evil.example",
                        "Sec-Fetch-Site": "cross-site",
                        "Content-Type": "application/json",
                    },
                    b"{}",
                )
                self.assertEqual(c_bad, 403)
                self.assertEqual(received, [])

                # Same-origin JSON POST -> 200, Origin translated to configured upstream_host
                c_ok = await _send(
                    {
                        "Host": f"127.0.0.1:{px_port}",
                        "Origin": f"http://127.0.0.1:{px_port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                    },
                    b"{}",
                )
                self.assertEqual(c_ok, 200)
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0][1]["host"], f"custom.localhost:{up_port}")
                self.assertEqual(received[0][1]["origin"], f"http://custom.localhost:{up_port}")
                self.assertEqual(received[0][1]["x-forwarded-origin"], f"http://127.0.0.1:{px_port}")
            finally:
                if px.server:
                    px.server.close()
                    await px.server.wait_closed()
        finally:
            up_srv.close()
            await up_srv.wait_closed()

    async def test_sessions_provider_doc_exists_with_security_rules_and_no_po_names(self) -> None:
        """docs/sessions-provider-api.md stays concise, states f1ae342/local-caller rules, and omits PO names."""
        doc = (Path(__file__).resolve().parents[1] / "docs" / "sessions-provider-api.md").read_text(encoding="utf-8")
        self.assertIn("/api/sessions-provider", doc)
        self.assertIn("Host", doc)
        self.assertIn("Sec-Fetch-Site", doc)
        self.assertIn("127.0.0.1", doc)
        for forbidden in ("po_link", "po://", "overview.localhost", "7780", "7380"):
            self.assertNotIn(forbidden, doc, f"docs/sessions-provider-api.md must not mention {forbidden!r}")

    async def test_classify_project_slug_synthetic_rules_and_generic_guards(self) -> None:
        """Synthetic public tests for project slug rules: name-prefix/regex with root cwd, shared-folder priority,
        verbatim numbered folders, nested jam-run folders, and rejection of generic/OS-username leaves."""
        ws_root = self._root / "synth-workspace"
        ws_root.mkdir()
        config.write_json_atomic(
            self._state_dir / "settings.json",
            {"channel_dir": str(ws_root)},
            mode=0o600,
        )
        config.write_json_atomic(
            self._state_dir / "projects.json",
            [
                {
                    "slug": "alpha-video",
                    "title": "Alpha Video",
                    "folder": "05-alpha-app",
                    "map_folder": False,
                    "match_priority": 1,
                    "match_regexes": [r"(^|[\s/])(av-|alpha-video)"],
                    "substrings": ["2026-12-alpha-film"],
                },
                {
                    "slug": "alpha-app",
                    "title": "Alpha App",
                    "folder": "05-alpha-app",
                    "map_folder": False,
                    "match_priority": 2,
                    "match_regexes": [r"(^|[\s/])(al-|al2-|alpha-app|05-alpha-app)"],
                    "exact_names": ["alpha-director-root"],
                },
                {
                    "slug": "jam-run",
                    "title": "Jam Run",
                    "folder": "09-jam-run",
                    "map_folder": False,
                    "match_priority": 3,
                    "match_regexes": [r"(^|[\s/])(jr-|09-jam-run|jam-run)"],
                },
                {
                    "slug": "beta-tool",
                    "title": "Beta Tool",
                    "folder": "06-beta-tool",
                    "map_folder": True,
                },
            ],
            mode=0o600,
        )

        # 1. Name prefix / exact name with a generic root cwd (must NOT collapse to workspace root or general)
        self.assertEqual(
            briefs.classify_project_slug(name="al-worker-1", project="", cwd=str(ws_root)),
            "alpha-app",
        )
        self.assertEqual(
            briefs.classify_project_slug(name="alpha-director-root", project="", cwd=str(ws_root)),
            "alpha-app",
        )
        # 2. Priority + map_folder=False: alpha-video shares folder 05-alpha-app with alpha-app at higher priority,
        #    so al2-board inside 05-alpha-app/lanes/al2-board MUST resolve to alpha-app (NOT stolen by alpha-video!),
        #    while av-editor resolves to alpha-video.
        self.assertEqual(
            briefs.classify_project_slug(
                name="al2-board",
                project="05-alpha-app/al2-board",
                cwd=str(ws_root / "05-alpha-app" / "lanes" / "al2-board"),
            ),
            "alpha-app",
        )
        self.assertEqual(
            briefs.classify_project_slug(
                name="av-editor",
                project="05-alpha-app/av-editor",
                cwd=str(ws_root / "05-alpha-app" / "jobs" / "2026-12-alpha-film"),
            ),
            "alpha-video",
        )
        # map_folder=True entry still maps its folder cleanly when no higher-priority rule matches
        self.assertEqual(
            briefs.classify_project_slug(
                name="worker-9",
                project="",
                cwd=str(ws_root / "06-beta-tool" / "lanes" / "ui"),
            ),
            "beta-tool",
        )

        # 3. Unlisted numbered folder kept VERBATIM (never stripped to "synth-music")
        self.assertEqual(
            briefs.classify_project_slug(
                name="music-director",
                project="41-synth-music",
                cwd=str(ws_root / "41-synth-music"),
            ),
            "41-synth-music",
        )
        self.assertEqual(
            briefs.classify_project_slug(
                name="music-lane-1",
                project="41-synth-music/audio",
                cwd=str(ws_root / "41-synth-music" / "lanes" / "audio"),
            ),
            "41-synth-music",
        )

        # 4. Nested jam-run style folders: both configured rule AND unlisted numbered parent must beat leaf agent dirs
        self.assertEqual(
            briefs.classify_project_slug(
                name="a-claude-2",
                project="",
                cwd=str(ws_root / "09-jam-run" / "runs" / "r5" / "a-claude-2"),
            ),
            "jam-run",
        )
        self.assertEqual(
            briefs.classify_project_slug(
                name="b-gemini-1",
                project="",
                cwd=str(ws_root / "12-other-jam" / "runs" / "r5" / "b-gemini-1"),
            ),
            "12-other-jam",
        )

        # 5. Generic leaf dirs, workspace root, and local OS username are NEVER emitted as project slugs
        local_user = owner.local_owner_username() or "testuser"
        for bad_cwd in (
            str(ws_root),
            str(self._root / "misc" / "team"),
            str(self._root / "misc" / "claude"),
            str(self._root / "misc" / "gemini"),
            str(self._root / "misc" / "codex"),
            str(self._root / "users" / local_user),
        ):
            got = briefs.classify_project_slug(name="orphan-seat", project="", cwd=bad_cwd)
            self.assertEqual(got, "general", f"Generic cwd {bad_cwd!r} must resolve to 'general', got {got!r}")
        self.assertEqual(
            briefs.classify_project_slug(name="orphan-seat", project=local_user, cwd=str(ws_root)),
            "general",
        )
        self.assertEqual(
            briefs.classify_project_slug(name="orphan-seat", project="team", cwd=str(ws_root)),
            "general",
        )


if __name__ == "__main__":
    unittest.main()
