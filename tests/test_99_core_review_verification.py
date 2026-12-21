"""Failing-first adversarial verification tests for daemon core review findings #2-#6 and park handoff fields.

Covers exact gaps not already exercised by core's own unit tests:
- Finding #2: Two real `build_state_payload()` idle rebuilds with ticking `time.time()` produce identical `_compute_state_sig` (zero SSE churn).
- Finding #3: Real `fleetd.state_worker.run_worker_once()` paused mid-build stamps `built_started_at` before a newer `_patch_cached_briefs()` and is skipped by `_load_snapshot_from_disk()`.
- Finding #4: `_remerge_cached_state()` restores a previously stale peer brief into active `GET /api/state` `briefs` when the peer comes online, and an offline peer's `Startup blocked:` brief (`node != self`) is never superseded on disk.
- Finding #5: `GET /api/nodes` strips tailnet/base_url; `GET /api/sessions-provider` scrubs `recent_resolved_briefs` (`answer` & `resolution_note`); `GET /api/bugs` scrubs Deck callers while preserving loopback Bearer CLI; dead `_DECK_PRIVATE_DETAIL_KEYS` removed.
- Finding #6: the Deck (`web/projects.js`, `web/crew.js`) groups a session and picks its character's prop by `project_id`/`project_label`, never by `cwd`, which is stripped before it reaches a phone.
- Park handoff fields: `spawner.park_session()` deduplicates manifest case-insensitively and preserves `prompt`, `handoff_from`, AND `handoff_to`.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from fleetd import briefs, config, server, spawner, state_worker


class TestCoreReviewVerification(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-core-verify-")
        self._state_dir = Path(self._tmp.name)
        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_ISOLATED",
                "FLEET_NO_DAEMON",
                "FLEET_DISABLE_PEERS",
                "FLEET_DISABLE_USAGE_PROBES",
            )
        }
        os.environ["FLEET_STATE_DIR"] = str(self._state_dir)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"
        os.environ["FLEET_DISABLE_PEERS"] = "1"
        os.environ["FLEET_DISABLE_USAGE_PROBES"] = "1"

    def tearDown(self) -> None:
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def test_finding_2_real_build_state_payload_sse_sig_stable_over_two_idle_rebuilds(self) -> None:
        """Two real `build_state_payload()` rebuilds 2s apart with ticking clock keep identical SSE sig."""
        t0 = 1800000100.0
        clock = {"now": t0}

        def _fake_sessions() -> list[dict[str, Any]]:
            return [
                {
                    "name": "idle-verify-worker",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "worker",
                    "state": "idle",
                    "cwd": "/Users/demo/Documents/GitHub/demo-workspace/02-beacon",
                    "project": "02-beacon",
                    "last_active_at": t0 - 60.0,
                    "started_at": t0 - 600.0,
                }
            ]

        def _fake_usage(force_refresh: bool = False) -> dict[str, Any]:
            return {
                "accounts": [
                    {
                        "id": "claude-1",
                        "cli": "claude",
                        "enabled": True,
                        "logged_in": True,
                        "five_hour_pct": 25.0,
                        "seven_day_pct": 10.0,
                    }
                ],
                "system": {"disk_free_gb": 500.0, "caffeinate_running": True, "gpu": {}},
                "updated_at": clock["now"],
            }

        def _fake_vault(force_refresh: bool = False) -> dict[str, Any]:
            return {"ok": True, "available": True, "updated_at": clock["now"], "approvals": []}

        with (
            patch.object(server, "list_sessions", side_effect=_fake_sessions),
            patch.object(server, "list_parked_sessions", return_value=[]),
            patch.object(server, "list_proposals", return_value=[]),
            patch.object(server, "collect_all_usage", side_effect=_fake_usage),
            patch.object(server, "annotate_sessions_with_watchdog", return_value={}),
            patch.object(server, "load_project_metadata", return_value={}),
            patch.object(server, "list_unstarted_manifest_sessions", return_value=[]),
            patch.object(server, "agent_browser_status", return_value={"running": False}),
            patch.object(server, "collect_vault_state", side_effect=_fake_vault),
            patch.object(server, "collect_extension_state_fields", return_value={}),
            patch.object(server, "get_bug_reports_payload", return_value={"reports": []}),
            patch("fleetd.projects.time.time", side_effect=lambda: clock["now"]),
            patch("fleetd.server.time.time", side_effect=lambda: clock["now"]),
        ):
            raw1 = server.build_state_payload(force_usage_refresh=False)
            clock["now"] = t0 + 2.5
            raw2 = server.build_state_payload(force_usage_refresh=False)

        self.assertEqual(raw1["sessions"][0]["idle_seconds"], 60)
        self.assertEqual(raw2["sessions"][0]["idle_seconds"], 62)
        self.assertNotEqual(raw1["vault"]["updated_at"], raw2["vault"]["updated_at"])

        srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        srv._store_state_snapshot(raw1)
        sig1 = srv._cached_state_sig
        srv._store_state_snapshot(raw2)
        sig2 = srv._cached_state_sig
        self.assertEqual(
            sig1,
            sig2,
            "Two idle build_state_payload() rebuilds with ticking idle_seconds/vault.updated_at must keep identical SSE sig",
        )

    def test_finding_3_real_state_worker_run_worker_once_stale_snapshot_does_not_clobber_patch(self) -> None:
        """Real `state_worker.run_worker_once()` started before `_patch_cached_briefs()` must be skipped on disk load."""
        started_evt = threading.Event()
        release_evt = threading.Event()

        def _slow_build_state(*, force_usage_refresh: bool = False) -> dict[str, Any]:
            started_evt.set()
            release_evt.wait(timeout=5.0)
            return {
                "sessions": [],
                "parked": [],
                "briefs": [{"id": "b-real-worker", "status": "open", "session": "s1", "title": "Q", "summary": "S"}],
                "stale_briefs": [],
                "accounts": [],
                "updated_at": time.time(),
            }

        srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        srv._store_state_snapshot(
            {
                "sessions": [],
                "parked": [],
                "briefs": [{"id": "b-real-worker", "status": "open", "session": "s1", "title": "Q", "summary": "S"}],
                "stale_briefs": [],
                "accounts": [],
                "updated_at": time.time() - 1.0,
            }
        )

        worker_err: list[BaseException] = []

        def _run_worker() -> None:
            try:
                with patch.object(state_worker, "build_state_payload", side_effect=_slow_build_state):
                    state_worker.run_worker_once(force_usage_refresh=False)
            except BaseException as exc:  # pragma: no cover
                worker_err.append(exc)

        th = threading.Thread(target=_run_worker, daemon=True)
        th.start()
        self.assertTrue(started_evt.wait(timeout=3.0), "state_worker.run_worker_once did not enter build_state_payload")

        # Pause slightly so _last_patch_at is strictly greater than built_started_at, then resolve brief in server cache
        time.sleep(0.03)
        srv._patch_cached_briefs(
            [{"id": "b-real-worker", "status": "resolved", "session": "s1", "title": "Q", "summary": "S"}]
        )
        self.assertEqual(srv._cached_state["briefs"][0]["status"], "resolved")

        # Let the real state_worker finish writing its stale snapshot to disk
        release_evt.set()
        th.join(timeout=5.0)
        self.assertEqual(worker_err, [])

        snap_file = self._state_dir / "state-snapshot.json"
        self.assertTrue(snap_file.is_file())
        written = json.loads(snap_file.read_text(encoding="utf-8"))
        self.assertIn(
            "built_started_at",
            written,
            "state_worker.run_worker_once() must stamp built_started_at before build_state_payload()",
        )

        loaded = srv._load_snapshot_from_disk()
        self.assertFalse(loaded, "Stale snapshot written by real state_worker must be rejected after newer patch")
        self.assertEqual(srv._cached_state["briefs"][0]["status"], "resolved")

    def test_finding_4_peer_briefs_recovered_on_remerge_and_offline_peer_blocker_not_superseded(self) -> None:
        """Peer brief recovers from stale_briefs on `_remerge_cached_state()`; offline peer blocker stays open on disk."""
        now = time.time()
        b_peer_q = {
            "id": "b-peer-remerge",
            "session": "macbook-render",
            "node": "macbook",
            "project": "02-beacon",
            "project_slug": "beacon",
            "kind": "question",
            "title": "Keep render seed 42?",
            "summary": "Waiting on MacBook",
            "status": "open",
            "created_at": now - 600.0,
            "updated_at": now - 600.0,
        }
        b_peer_sb = {
            "id": "b-peer-offline-sb",
            "session": "macbook-offline-seat",
            "node": "macbook",
            "project": "02-beacon",
            "project_slug": "beacon",
            "kind": "blocker",
            "title": "Startup blocked: login required",
            "summary": "MacBook temporarily sleeping",
            "status": "open",
            "created_at": now - 600.0,
            "updated_at": now - 600.0,
        }
        (self._state_dir / "awaiting_briefs.json").write_text(
            json.dumps([b_peer_q, b_peer_sb]), encoding="utf-8"
        )

        # (a) Local build_state_payload() with empty peer cache MUST NOT supersede node="macbook" startup blocker!
        os.environ.pop("FLEET_ISOLATED", None)
        try:
            with (
                patch.object(server, "list_sessions", return_value=[]),
                patch.object(server, "list_parked_sessions", return_value=[]),
                patch.object(server, "list_proposals", return_value=[]),
                patch.object(server, "collect_all_usage", return_value={"accounts": [], "system": {}, "updated_at": now}),
                patch.object(server, "annotate_sessions_with_watchdog", return_value={}),
                patch.object(server, "load_project_metadata", return_value={}),
                patch.object(server, "list_unstarted_manifest_sessions", return_value=[]),
                patch.object(server, "agent_browser_status", return_value={}),
                patch.object(server, "collect_vault_state", return_value={}),
                patch.object(server, "collect_extension_state_fields", return_value={}),
                patch.object(server, "get_bug_reports_payload", return_value={}),
            ):
                server.build_state_payload(force_usage_refresh=False)
        finally:
            os.environ["FLEET_ISOLATED"] = "1"
        after_sb = briefs.get_brief("b-peer-offline-sb")
        self.assertIsNotNone(after_sb)
        self.assertEqual(
            after_sb["status"],
            "open",
            "Offline peer-owned Startup blocked brief must NOT be auto-superseded by local build_state_payload",
        )

        # (b) Local build initially classifies b_peer_q as stale before peer poll completes;
        # once peer comes online and _remerge_cached_state() runs, GET /api/state must show it in active briefs!
        async def _run() -> None:
            srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
            local_payload = {
                "sessions": [],
                "parked": [],
                "briefs": [],
                "stale_briefs": [
                    {**b_peer_q, "session_state": "gone", "stale": True, "stale_reason": "session_gone"}
                ],
                "accounts": [],
                "updated_at": now,
            }
            srv._store_state_snapshot(local_payload)
            self.assertEqual([b["id"] for b in srv._cached_state["stale_briefs"]], ["b-peer-remerge"])

            srv._peer_snapshots = {
                "macbook": {
                    "id": "macbook",
                    "label": "MacBook",
                    "online": True,
                    "sessions": [
                        {
                            "name": "macbook-render",
                            "cli": "claude",
                            "account": "claude-1",
                            "state": "idle",
                            "node": "macbook",
                            "remote_node": True,
                        }
                    ],
                    "system": {},
                }
            }
            srv._remerge_cached_state()

            await srv.start()
            port = srv.server.sockets[0].getsockname()[1]
            try:
                def _get_state() -> dict[str, Any]:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5.0) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                st = await asyncio.to_thread(_get_state)
                active_ids = [b["id"] for b in st["briefs"] if b.get("status") == "open"]
                stale_ids = [b["id"] for b in st["stale_briefs"]]
                self.assertIn("b-peer-remerge", active_ids)
                self.assertNotIn("b-peer-remerge", stale_ids)
            finally:
                await srv.close()

        asyncio.run(_run())

    def test_finding_5_provider_recent_resolved_and_bugs_and_nodes_scrubbed(self) -> None:
        """Verify /api/nodes, /api/sessions-provider recent_resolved_briefs, /api/bugs, and dead detail keys removal."""
        now = time.time()
        resolved_brief = {
            "id": "b-res-priv",
            "session": "worker-1",
            "project": "01-alpha-app",
            "kind": "question",
            "title": "Check /Users/demo/secret.txt",
            "summary": "From owner.private@example.com",
            "status": "resolved",
            "answer": "Approved from /Users/demo/Desktop/notes.md by owner.private@example.com",
            "resolution_note": "Saved to /Users/demo/.ip-fleet/out.json for owner.private@example.com",
            "created_at": now - 120.0,
            "updated_at": now - 30.0,
            "resolved_at": now - 30.0,
        }
        (self._state_dir / "awaiting_briefs.json").write_text(json.dumps([resolved_brief]), encoding="utf-8")

        raw_state = {
            "sessions": [{"name": "worker-1", "cli": "claude", "account": "claude-1", "state": "idle"}],
            "parked": [],
            "briefs": [resolved_brief],
            "stale_briefs": [],
            "accounts": [],
            "nodes": [
                {
                    "id": "macbook",
                    "label": "MacBook",
                    "online": True,
                    "base_url": "http://100.77.66.55:7399",
                    "tailscale_ip": "100.77.66.55",
                    "tailscale_dns": "macbook.tail55555.ts.net",
                    "system": {"tailscale_ip": "100.77.66.55", "tailscale_owner_login": "owner.private@example.com"},
                }
            ],
            "updated_at": now,
        }
        raw_bugs = {
            "reports": [
                {
                    "id": "bug-1",
                    "title": "Crash in /Users/demo/Documents/app.py",
                    "reporter": "owner.private@example.com",
                    "host": "macbook.tail55555.ts.net",
                }
            ]
        }

        async def _run() -> None:
            with (
                patch.object(server, "build_state_payload", return_value=raw_state),
                patch.object(server, "get_bug_reports_payload", return_value=raw_bugs),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                tok = config.get_or_create_auth_token()

                def _get(path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers or {}, method="GET")
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                try:
                    # 1. GET /api/nodes scrubbed
                    st_n, n_body = await asyncio.to_thread(_get, "/api/nodes")
                    self.assertEqual(st_n, 200)
                    self.assertNotIn("100.77.66.55", json.dumps(n_body))
                    self.assertNotIn("tail55555.ts.net", json.dumps(n_body))
                    self.assertNotIn("base_url", n_body["nodes"][0])

                    # 2. GET /api/sessions-provider recent_resolved_briefs scrubbed (answer + resolution_note!)
                    st_sp, sp_body = await asyncio.to_thread(_get, "/api/sessions-provider")
                    self.assertEqual(st_sp, 200)
                    recent = sp_body.get("recent_resolved_briefs") or []
                    self.assertEqual(len(recent), 1)
                    recent_blob = json.dumps(recent)
                    self.assertNotIn("/Users/demo", recent_blob)
                    self.assertNotIn("owner.private@example.com", recent_blob)

                    # 3. GET /api/bugs scrubbed for Deck caller, un-scrubbed for loopback Bearer CLI
                    st_b_deck, b_deck = await asyncio.to_thread(_get, "/api/bugs")
                    self.assertEqual(st_b_deck, 200)
                    self.assertNotIn("/Users/demo", json.dumps(b_deck))
                    self.assertNotIn("owner.private@example.com", json.dumps(b_deck))
                    self.assertNotIn("tail55555.ts.net", json.dumps(b_deck))

                    st_b_cli, b_cli = await asyncio.to_thread(_get, "/api/bugs", {"Authorization": f"Bearer {tok}"})
                    self.assertEqual(st_b_cli, 200)
                    self.assertIn("/Users/demo/Documents/app.py", b_cli["reports"][0]["title"])
                finally:
                    await srv.close()

        asyncio.run(_run())

        # Dead constant must be gone
        self.assertFalse(
            hasattr(server, "_DECK_PRIVATE_DETAIL_KEYS"),
            "Dead constant _DECK_PRIVATE_DETAIL_KEYS should be removed from fleetd.server",
        )

    def test_finding_6_projects_js_and_crew_js_classify_by_project_id_without_cwd(self) -> None:
        """A session is grouped, named and drawn by its project, the same with its folder, without it, or with a misleading one."""
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node binary unavailable")

        web_dir = REPO_ROOT / "web"
        script = f"""
import {{ registerHooks }} from "node:module";
import path from "node:path";
import {{ pathToFileURL }} from "node:url";

const webDir = {json.dumps(str(web_dir))};
registerHooks({{
  resolve(specifier, context, nextResolve) {{
    if (specifier.startsWith("/")) {{
      const clean = specifier.split("?")[0].replace(/^\\/+/, "");
      return {{ url: pathToFileURL(path.join(webDir, clean)).href, shortCircuit: true }};
    }}
    return nextResolve(specifier, context);
  }},
}});

const {{ resolveSessionApp, groupSessionsByProject }} = await import(pathToFileURL(path.join(webDir, "projects.js")).href);
const {{ propForSession }} = await import(pathToFileURL(path.join(webDir, "crew.js")).href);

const film = {{ name: "editor-a", role: "worker", project: "07-quarry", project_id: "quarry-film", project_label: "Quarry film" }};
const lab = {{ name: "site-builder", role: "worker", project: "sandbox-app", project_id: "lab", project_label: "Lab" }};
const folders = [undefined, "", "/srv/example/quarry-film", "/srv/example/lab", "/srv/example/video-studio"];
const seen = (s) => {{
  const {{ id, name }} = resolveSessionApp(s);
  return {{ id, name, prop: propForSession(s) }};
}};
const shared = "/srv/example/video-studio";
const {{ groups }} = groupSessionsByProject([
  {{ ...film, cwd: shared }},
  {{ ...film, name: "editor-b", project: "sandbox-app", cwd: "/srv/example/lab" }},
  {{ ...lab, cwd: shared }},
], () => "working");

console.log(JSON.stringify({{
  film: folders.map((cwd) => seen({{ ...film, cwd }})),
  lab: folders.map((cwd) => seen({{ ...lab, cwd }})),
  groups: Object.fromEntries(groups.map((g) => [g.id, g.all.map((i) => i.session.name).sort()])),
}}));
"""
        proc = subprocess.run(
            [node_bin, "--input-type=module", "-e", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        self.assertEqual(proc.returncode, 0, f"node projects.js check failed:\n{proc.stderr}")
        out = json.loads(proc.stdout)

        for got in out["film"]:
            self.assertEqual(got, {"id": "quarry-film", "name": "Quarry film", "prop": "clapper"})
        for got in out["lab"]:
            self.assertEqual(got, {"id": "lab", "name": "Lab", "prop": "none"}, "a folder must not change what a session looks like")
        self.assertEqual(
            out["groups"],
            {"quarry-film": ["editor-a", "editor-b"], "lab": ["site-builder"]},
            "sessions group by project_id: not by a shared folder, nor by their project slug",
        )

    def test_park_session_preserves_handoff_from_and_handoff_to_and_prompt(self) -> None:
        """`park_session()` deduplicates manifest case-insensitively and preserves prompt, handoff_from, and handoff_to."""
        tok = config.get_or_create_auth_token()
        cwd = str(self._state_dir / "work")
        Path(cwd).mkdir(parents=True, exist_ok=True)
        config.write_json_atomic(
            self._state_dir / "manifest.json",
            {
                "sessions": [
                    {
                        "name": "Solstice-Park",
                        "cli": "claude",
                        "account": "claude-4",
                        "role": "worker",
                        "cwd": cwd,
                        "project": "02-beacon",
                        "model": "claude-opus-4-6",
                        "effort": "high",
                        "session_id": "aaaa1111-2222-3333-4444-bbbb55556666",
                        "prompt": "Continue scene 4 lighting pass.",
                        "handoff_from": {"account": "claude-1", "mode": "handoff"},
                        "handoff_to": {"name": "solstice-park", "account": "claude-2", "handoff_name": "solstice.md"},
                        "status": "active",
                        "created_at": time.time() - 300.0,
                    }
                ]
            },
            mode=0o600,
        )
        live_sess = {
            "name": "solstice-park",
            "cli": "claude",
            "account": "claude-4",
            "role": "worker",
            "cwd": cwd,
            "project": "02-beacon",
            "model": "claude-opus-4-6",
            "effort": "high",
            "session_id": "aaaa1111-2222-3333-4444-bbbb55556666",
            "state": "idle",
        }

        with (
            patch.object(spawner, "find_exact_session", return_value=live_sess),
            patch.object(spawner, "find_session", return_value=live_sess),
            patch.object(spawner, "_terminate_and_cleanup_session"),
        ):
            res = spawner.park_session("solstice-park", owner_token=tok, force=True)

        self.assertTrue(res.get("ok"))
        man = config.read_json(self._state_dir / "manifest.json", {}) or {}
        entries = man.get("sessions") or []
        self.assertEqual(len(entries), 1, f"Expected 1 deduped manifest entry, got: {entries}")
        rec = entries[0]
        self.assertEqual(rec["status"], "parked")
        self.assertEqual(rec.get("prompt"), "Continue scene 4 lighting pass.")
        self.assertEqual(rec.get("handoff_from"), {"account": "claude-1", "mode": "handoff"})
        self.assertEqual(
            rec.get("handoff_to"),
            {"name": "solstice-park", "account": "claude-2", "handoff_name": "solstice.md"},
        )


if __name__ == "__main__":
    unittest.main()
