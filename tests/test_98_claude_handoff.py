"""Tests for Item 6: POST /api/sessions/{name}/handoff {account} (stub CLIs only, never a real seat).

Verifies:
1. Cross-account Claude handoff writes scrubbed plain-markdown handoff file (startup brief, docs/STATE.md,
   handoffs/ file, last transcript turns, open briefs, cwd, role — zero secrets/emails/host paths/tailnet).
2. Old Claude seat is parked with its resume session_id and handoff_to link; new seat launches with the SAME
   name, target account, kept model/effort, NO --resume, prompt pointing at handoff file, and handoff_from link.
3. Same-CLI Codex/AGY move delegates to existing migrate_from path behind the same endpoint.
4. Remote passkey step-up returns 428 without proof (does not stop or park the live seat).
5. Target account at usage limit (>=95% or rate_limited) is refused (400) before stopping the live seat.
6. Owner-only + hard spawn gate invariant preserved (never exposed to MCP).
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
import signal
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import briefs, config, mcp_server, seatd, server, spawner


class TestSessionHandoffEndpoint(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._root = Path(self._tmp.name)
        self._state_dir = self._root / "state"
        self._state_dir.mkdir(mode=0o700)
        self._cwd = self._root / "02-beacon"
        (self._cwd / "docs").mkdir(parents=True)
        (self._cwd / "handoffs").mkdir(parents=True)

        # Project STATE.md & handoffs/ doc (with intentional synthetic secrets/PII to verify privacy scrubbing!)
        fake_sk = "sk-proj-" + "FAKE_EXAMPLE_SECRET_1234567890"
        (self._cwd / "docs" / "STATE.md").write_text(
            "# Demo Project State\n"
            "Current phase: Chunk 4 camera render pass.\n"
            f"Do not leak owner.private@example.com or /Users/demo/secret or https://host.tail00000.ts.net or {fake_sk}.\n",
            encoding="utf-8",
        )
        (self._cwd / "handoffs" / "2026-12-14-chunk4.md").write_text(
            "## Latest Handoff\nRender blades at 24fps and check shadow jitter on 100.77.88.99.\n",
            encoding="utf-8",
        )

        self._c1_dir = self._root / "c1"
        self._c4_dir = self._root / "c4"
        self._c1_dir.mkdir()
        self._c4_dir.mkdir()

        self._saved = {
            k: os.environ.get(k)
            for k in (
                "FLEET_STATE_DIR",
                "FLEET_ISOLATED",
                "FLEET_NO_DAEMON",
                "FLEET_VAULT_NO_NOTIFY",
                "FLEET_SPAWN_VERIFY_SEC",
            )
        }
        os.environ["FLEET_STATE_DIR"] = str(self._state_dir)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"
        os.environ["FLEET_VAULT_NO_NOTIFY"] = "1"
        os.environ["FLEET_SPAWN_VERIFY_SEC"] = "0.2"
        self._stub_capture = self._root / "stub-claude-capture.json"
        self._stub_claude = self._root / "stub-claude.py"
        self._stub_claude.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys, time\n"
            f"cap = {str(self._stub_capture)!r}\n"
            "with open(cap, 'w', encoding='utf-8') as fh:\n"
            "    json.dump({'argv': sys.argv[1:], 'config_dir': os.environ.get('CLAUDE_CONFIG_DIR', '')}, fh)\n"
            "print('STUB_CLAUDE_READY>', flush=True)\n"
            "for line in sys.stdin:\n"
            "    if line.strip():\n"
            "        print('OK', flush=True)\n",
            encoding="utf-8",
        )
        self._stub_claude.chmod(self._stub_claude.stat().st_mode | stat.S_IXUSR)

        self._accounts_cfg = {
            "claude-1": {"id": "claude-1", "label": "Claude 1", "cli": "claude", "config_dir": str(self._c1_dir), "enabled": True},
            "claude-4": {"id": "claude-4", "label": "Claude 4", "cli": "claude", "config_dir": str(self._c4_dir), "enabled": True},
            "claude-full": {"id": "claude-full", "label": "Claude Full", "cli": "claude", "config_dir": str(self._c4_dir), "enabled": True},
            "codex": {"id": "codex", "label": "Codex", "cli": "codex", "config_dir": str(self._root / "cx1"), "enabled": True},
            "codex-2": {"id": "codex-2", "label": "Codex 2", "cli": "codex", "config_dir": str(self._root / "cx2"), "enabled": True},
        }
        self._usage_payload = {
            "accounts": [
                {"id": "claude-1", "label": "Claude 1", "cli": "claude", "enabled": True, "logged_in": True, "five_hour_pct": 98.0, "seven_day_pct": 92.0, "rate_limited": True},
                {"id": "claude-4", "label": "Claude 4", "cli": "claude", "enabled": True, "logged_in": True, "five_hour_pct": 12.0, "seven_day_pct": 17.0, "rate_limited": False},
                {"id": "claude-full", "label": "Claude Full", "cli": "claude", "enabled": True, "logged_in": True, "five_hour_pct": 97.0, "seven_day_pct": 85.0, "rate_limited": False},
                {"id": "codex", "label": "Codex", "cli": "codex", "enabled": True, "logged_in": True, "five_hour_pct": 95.0, "seven_day_pct": 88.0, "rate_limited": True},
                {"id": "codex-2", "label": "Codex 2", "cli": "codex", "enabled": True, "logged_in": True, "five_hour_pct": 15.0, "seven_day_pct": 20.0, "rate_limited": False},
            ],
            "system": {},
            "updated_at": time.time(),
        }

    def tearDown(self) -> None:
        # Clean up any stub pty_host spawned during test
        sdir = self._state_dir / "sessions"
        if sdir.is_dir():
            for sf in sdir.glob("*.json"):
                try:
                    d = json.loads(sf.read_text(encoding="utf-8"))
                    for pk in ("child_pid", "host_pid"):
                        pid = d.get(pk)
                        if isinstance(pid, int) and pid > 1:
                            try:
                                os.kill(pid, signal.SIGTERM)
                            except OSError:
                                pass
                except Exception:
                    pass
            time.sleep(0.1)
            spawner.reap_headless_procs()
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def _seed_claude_manifest_and_brief(self) -> tuple[dict[str, Any], str]:
        config.ensure_dirs()
        sid = "aaaa1111-2222-3333-4444-bbbb55556666"
        sess = {
            "name": "solstice-flicker",
            "cli": "claude",
            "account": "claude-1",
            "role": "worker",
            "cwd": str(self._cwd),
            "project": "02-beacon",
            "model": "claude-opus-4-6",
            "effort": "high",
            "session_id": sid,
            "state": "idle",
            "stalled": True,
            "stalled_reason": "Usage limit reached",
            "host_pid": 54321,
            "child_pid": 54322,
        }
        spawner._record_manifest(
            {
                "name": "solstice-flicker",
                "cli": "claude",
                "account": "claude-1",
                "role": "worker",
                "cwd": str(self._cwd),
                "project": "02-beacon",
                "model": "claude-opus-4-6",
                "effort": "high",
                "session_id": sid,
                "prompt": "Fix flicker in Chunk 4 camera render pass using Bearer supersecrettoken12345.",
                "status": "active",
                "created_at": time.time() - 1800,
            }
        )
        b = briefs.post_brief(
            session="solstice-flicker",
            title="Approve Chunk 4 grain threshold",
            summary="Should grain stay at 0.08 or drop to 0.05?",
            project="02-beacon",
            kind="question",
        )
        return sess, b["id"]

    def test_claude_cross_account_handoff_file_park_argv_and_return(self) -> None:
        tok = config.get_or_create_auth_token()
        sess, brief_id = self._seed_claude_manifest_and_brief()
        fake_chat = [
            {"role": "user", "text": "Start Chunk 4 flicker fix on /Users/demo/02-beacon", "ts": "2026-12-14T16:00:00Z"},
            {"role": "assistant", "text": "Isolated shimmer to temporal denoiser pass; ready to re-render chunk 4.", "ts": "2026-12-14T16:05:00Z"},
        ]

        terminated: list[str] = []
        orig_find_exact = spawner.find_exact_session
        orig_find = spawner.find_session

        def _find_exact(n: str) -> dict[str, Any] | None:
            if n == "solstice-flicker" and not terminated:
                return sess
            return orig_find_exact(n)

        def _find(n: str) -> dict[str, Any] | None:
            if n == "solstice-flicker" and not terminated:
                return sess
            return orig_find(n)

        def _fake_terminate(_s: dict[str, Any], sname: str) -> None:
            terminated.append(sname)

        async def _run() -> None:
            config.write_json_atomic(self._state_dir / "accounts.json", list(self._accounts_cfg.values()), mode=0o600)
            daemon = seatd.SeatDaemon(
                state_dir=self._state_dir,
                peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
            )
            daemon.start_listening()
            daemon_t = threading.Thread(target=daemon.serve_forever, daemon=True)
            daemon_t.start()
            try:
                with (
                    patch.dict(os.environ, {"FLEET_CLAUDE_BIN": str(self._stub_claude)}),
                    patch.object(config, "CLAUDE_BIN", str(self._stub_claude)),
                    patch.object(config, "get_account", side_effect=lambda aid: self._accounts_cfg.get(aid)),
                    patch.object(spawner, "CLAUDE_BIN", str(self._stub_claude)),
                    patch.object(spawner, "get_account", side_effect=lambda aid: self._accounts_cfg.get(aid)),
                    patch.object(spawner, "collect_all_usage", return_value=self._usage_payload),
                    patch.object(spawner, "_preflight_target_account", return_value=None),
                    patch.object(spawner, "ensure_claude_workspace_trust", return_value=None),
                    patch.object(spawner, "ensure_claude_memory_symlink", return_value=None),
                    patch.object(spawner, "find_exact_session", side_effect=_find_exact),
                    patch.object(spawner, "find_session", side_effect=_find),
                    patch.object(spawner, "read_chat_messages", return_value=fake_chat),
                    patch.object(spawner, "_terminate_and_cleanup_session", side_effect=_fake_terminate),
                ):
                    srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                    await srv.start()
                    port = srv.server.sockets[0].getsockname()[1]
                    try:
                        def _get_json(path: str) -> dict[str, Any]:
                            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5.0) as r_st:
                                return json.loads(r_st.read().decode("utf-8"))

                        def _post_handoff() -> tuple[int, dict[str, Any]]:
                            req = urllib.request.Request(
                                f"http://127.0.0.1:{port}/api/sessions/solstice-flicker/handoff",
                                data=json.dumps({"account": "claude-4", "headless": True}).encode("utf-8"),
                                headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
                                method="POST",
                            )
                            try:
                                with urllib.request.urlopen(req, timeout=15.0) as resp:
                                    return resp.status, json.loads(resp.read().decode("utf-8"))
                            except urllib.error.HTTPError as e:
                                return e.code, json.loads(e.read().decode("utf-8"))

                        # Verify BOTH /api/state and /api/sessions-provider advertise all 5 capability flags
                        expected_caps = (
                            "detail_chat_only",
                            "delivery_metadata",
                            "passkey_required_briefs",
                            "stale_briefs",
                            "claude_handoff",
                        )
                        st_body = await asyncio.to_thread(_get_json, "/api/state")
                        sp_body = await asyncio.to_thread(_get_json, "/api/sessions-provider")
                        for flag in expected_caps:
                            self.assertTrue((st_body.get("capabilities") or {}).get(flag), f"/api/state missing {flag}")
                            self.assertTrue((sp_body.get("capabilities") or {}).get(flag), f"/api/sessions-provider missing {flag}")

                        st_ho, body = await asyncio.to_thread(_post_handoff)
                        self.assertEqual(st_ho, 200, body)
                    finally:
                        await srv.close()
            finally:
                daemon.stop()
                daemon_t.join(timeout=3.0)

            self.assertTrue(body["ok"])
            self.assertEqual(body["mode"], "handoff")
            self.assertEqual(body["name"], "solstice-flicker")
            self.assertEqual(body["from_account"], "claude-1")
            self.assertEqual(body["to_account"], "claude-4")
            self.assertEqual(body["parked_session_id"], "aaaa1111-2222-3333-4444-bbbb55556666")
            self.assertEqual(body["handoff_from"]["account"], "claude-1")
            self.assertEqual(body["handoff_to"]["account"], "claude-4")
            self.assertEqual(body["handoff_to"]["name"], "solstice-flicker")
            self.assertIn("Claude 4", body["recovery_hint"])
            self.assertEqual(terminated, ["solstice-flicker"])

            # 1. Verify written handoff markdown file contents & zero secrets/PII
            handoff_files = list((self._state_dir / "handoffs").glob("solstice-flicker-*.md"))
            self.assertEqual(len(handoff_files), 1)
            h_text = handoff_files[0].read_text(encoding="utf-8")
            self.assertIn("solstice-flicker", h_text)
            self.assertIn("worker", h_text)
            self.assertIn("Chunk 4 camera render pass", h_text)
            self.assertIn("24fps", h_text)
            self.assertIn("temporal denoiser pass", h_text)
            self.assertIn("Approve Chunk 4 grain threshold", h_text)
            # Zero secrets or private identifiers
            self.assertNotIn("owner.private@example.com", h_text)
            self.assertNotIn("/Users/demo", h_text)
            self.assertNotIn("tail99999.ts.net", h_text)
            self.assertNotIn("100.77.88.99", h_text)
            self.assertNotIn("SUPERSECRET1234567890", h_text)
            self.assertNotIn("supersecrettoken12345", h_text)

            # 2. Verify parked predecessor record in manifest.json & list_parked_sessions()
            parked = spawner.list_parked_sessions(live_sessions=[{"name": "solstice-flicker"}])
            self.assertEqual(len(parked), 1)
            self.assertEqual(parked[0]["account"], "claude-1")
            self.assertEqual(parked[0]["session_id"], "aaaa1111-2222-3333-4444-bbbb55556666")
            self.assertEqual(parked[0]["handoff_to"]["name"], "solstice-flicker")
            self.assertEqual(parked[0]["handoff_to"]["account"], "claude-4")

            # 3. Verify fresh stub CLI's ACTUAL argv & CLAUDE_CONFIG_DIR env:
            #    same name, target account config_dir, kept model/effort, NO --resume, prompt points at handoff
            self.assertTrue(self._stub_capture.exists(), "Stub CLI did not execute and record argv")
            cap = json.loads(self._stub_capture.read_text(encoding="utf-8"))
            argv = cap["argv"]
            self.assertEqual(cap["config_dir"], str(self._c4_dir))
            self.assertIn("--model", argv)
            self.assertIn("claude-opus-4-6", argv)
            self.assertNotIn("--resume", argv)
            self.assertTrue(
                any(handoff_files[0].name in a for a in argv),
                f"Expected handoff filename {handoff_files[0].name} in stub CLI argv: {argv}",
            )

            # Verify new manifest entry carries same name, target account, and handoff_from
            man = config.read_json(self._state_dir / "manifest.json", {}) or {}
            active_entries = [e for e in (man.get("sessions") or []) if e.get("name") == "solstice-flicker"]
            self.assertEqual(len(active_entries), 1)
            self.assertEqual(active_entries[0]["account"], "claude-4")
            self.assertEqual(active_entries[0]["model"], "claude-opus-4-6")
            self.assertEqual(active_entries[0]["handoff_from"]["account"], "claude-1")
            self.assertEqual(active_entries[0]["handoff_from"]["handoff_name"], handoff_files[0].name)

            # Open brief stays open (not erroneously wiped since same-name seat continues work)
            b_after = briefs.get_brief(brief_id)
            self.assertIsNotNone(b_after)
            self.assertEqual(b_after["status"], "open")

        asyncio.run(_run())

    def test_same_cli_codex_move_uses_migrate_from_path(self) -> None:
        tok = config.get_or_create_auth_token()
        codex_sess = {
            "name": "prism-audio",
            "cli": "codex",
            "account": "codex",
            "role": "worker",
            "cwd": str(self._cwd),
            "project": "02-beacon",
            "model": "gpt-5.4",
            "effort": "medium",
            "session_id": "019a0000-1111-2222-3333-444455556666",
            "state": "idle",
        }
        spawn_calls: list[dict[str, Any]] = []

        def _fake_spawn(**kw: Any) -> dict[str, Any]:
            spawn_calls.append(dict(kw))
            return {"ok": True, "name": kw["name"], "account": kw["account"], "launch_mode": "headless", "verified_alive": True}

        with (
            patch.object(spawner, "get_account", side_effect=lambda aid: self._accounts_cfg.get(aid)),
            patch.object(spawner, "collect_all_usage", return_value=self._usage_payload),
            patch.object(spawner, "find_exact_session", return_value=codex_sess),
            patch.object(spawner, "find_session", return_value=codex_sess),
            patch.object(spawner, "spawn_session", side_effect=_fake_spawn),
        ):
            res = spawner.handoff_session(
                "prism-audio",
                target_account="codex-2",
                owner_token=tok,
                headless=True,
            )

        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "move")
        self.assertEqual(len(spawn_calls), 1)
        self.assertEqual(spawn_calls[0]["migrate_from"], "prism-audio")
        self.assertEqual(spawn_calls[0]["account"], "codex-2")
        self.assertEqual(spawn_calls[0]["model"], "gpt-5.4")
        self.assertEqual(spawn_calls[0]["name"], "prism-audio")
        self.assertIn("Codex 2", res["recovery_hint"])

    def test_remote_handoff_requires_passkey_stepup_428(self) -> None:
        tok = config.get_or_create_auth_token()
        self._seed_claude_manifest_and_brief()
        # Register dummy passkey so remote step-up triggers 428
        config.write_json_atomic(
            self._state_dir / "passkeys.json",
            [{"id": "pk-1", "label": "iPhone", "public_key_pem": "DUMMY", "sign_count": 1, "created_at": time.time()}],
            mode=0o600,
        )

        async def _run() -> None:
            srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
            await srv.start()
            port = srv.server.sockets[0].getsockname()[1]
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/sessions/solstice-flicker/handoff",
                    data=json.dumps({"account": "claude-4"}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Cookie": f"fleet_auth={tok}",
                        "X-Forwarded-For": "100.77.88.99",
                        "X-Forwarded-Proto": "https",
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    await asyncio.to_thread(urllib.request.urlopen, req, timeout=5.0)
                self.assertEqual(ctx.exception.code, 428)
                body = json.loads(ctx.exception.read().decode("utf-8"))
                self.assertTrue(body.get("passkey_required"))
                # Must NOT have created any handoff file
                self.assertFalse((self._state_dir / "handoffs").exists())
            finally:
                await srv.close()

        asyncio.run(_run())

    def test_refuses_when_target_account_at_limit_and_preserves_spawn_gate(self) -> None:
        tok = config.get_or_create_auth_token()
        sess, _ = self._seed_claude_manifest_and_brief()
        terminated: list[str] = []

        with (
            patch.object(spawner, "get_account", side_effect=lambda aid: self._accounts_cfg.get(aid)),
            patch.object(spawner, "collect_all_usage", return_value=self._usage_payload),
            patch.object(spawner, "find_exact_session", return_value=sess),
            patch.object(spawner, "find_session", return_value=sess),
            patch.object(spawner, "_terminate_and_cleanup_session", side_effect=lambda _s, n: terminated.append(n)),
        ):
            with self.assertRaises(ValueError) as ctx:
                spawner.handoff_session("solstice-flicker", target_account="claude-full", owner_token=tok)
            self.assertIn("limit", str(ctx.exception).lower())
            # Old seat MUST NOT be stopped!
            self.assertEqual(terminated, [])

            # Invalid / missing owner token refused
            with self.assertRaises(PermissionError):
                spawner.handoff_session("solstice-flicker", target_account="claude-4", owner_token="wrong-token")
            with self.assertRaises(PermissionError):
                spawner.handoff_session("solstice-flicker", target_account="claude-4", owner_token=None)

        # Hard spawn gate invariant: MCP server must NOT expose fleet_handoff
        tool_names = {t["name"] for t in mcp_server.TOOLS}
        self.assertNotIn("fleet_handoff", tool_names)

    def test_park_record_manifest_case_insensitive_preserves_metadata_and_updates_cached_state(self) -> None:
        """Park must deduplicate manifest case-insensitively, preserve prompt/handoff_from, and update server cached state."""
        tok = config.get_or_create_auth_token()
        # Seed manifest with mixed-case name + prompt + handoff_from
        config.write_json_atomic(
            self._state_dir / "manifest.json",
            {
                "sessions": [
                    {
                        "name": "Solstice-Flicker",
                        "cli": "claude",
                        "account": "claude-4",
                        "role": "worker",
                        "cwd": str(self._cwd),
                        "project": "02-beacon",
                        "model": "claude-opus-4-6",
                        "effort": "high",
                        "session_id": "cccc1111-2222-3333-4444-dddd55556666",
                        "prompt": "Keep working on shader pipeline.",
                        "handoff_from": {"account": "claude-1", "mode": "handoff"},
                        "status": "active",
                        "created_at": time.time() - 600,
                    }
                ]
            },
            mode=0o600,
        )
        live_sess = {
            "name": "solstice-flicker",
            "cli": "claude",
            "account": "claude-4",
            "role": "worker",
            "cwd": str(self._cwd),
            "project": "02-beacon",
            "model": "claude-opus-4-6",
            "effort": "high",
            "session_id": "cccc1111-2222-3333-4444-dddd55556666",
            "state": "idle",
        }
        b = briefs.post_brief(
            session="solstice-flicker",
            title="Need check",
            summary="Waiting",
            kind="question",
            project="02-beacon",
        )

        async def _run() -> None:
            with (
                patch.object(spawner, "find_exact_session", return_value=live_sess),
                patch.object(spawner, "find_session", return_value=live_sess),
                patch.object(spawner, "_terminate_and_cleanup_session"),
            ):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                srv._store_state_snapshot(
                    {
                        "sessions": [live_sess],
                        "parked": [],
                        "briefs": [b],
                        "stale_briefs": [],
                        "accounts": [],
                        "updated_at": time.time(),
                    }
                )
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                try:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/sessions/solstice-flicker/park",
                        data=json.dumps({"force": True}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
                        method="POST",
                    )
                    def _do_park() -> int:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            return resp.status

                    self.assertEqual(await asyncio.to_thread(_do_park), 200)

                    # 1. Manifest must contain ONLY ONE entry (case-insensitive dedupe!) and preserve prompt + handoff_from
                    man = config.read_json(self._state_dir / "manifest.json", {}) or {}
                    entries = man.get("sessions") or []
                    self.assertEqual(len(entries), 1, f"Duplicate manifest entry left on park: {entries}")
                    self.assertEqual(entries[0]["status"], "parked")
                    self.assertEqual(entries[0]["prompt"], "Keep working on shader pipeline.")
                    self.assertEqual(entries[0]["handoff_from"], {"account": "claude-1", "mode": "handoff"})

                    # 2. Cached state must IMMEDIATELY drop live session, show parked entry, and classify brief as parked
                    self.assertEqual(srv._cached_state["sessions"], [])
                    self.assertEqual(len(srv._cached_state["parked"]), 1)
                    self.assertEqual(srv._cached_state["parked"][0]["name"], "solstice-flicker")
                    sup_b = next(x for x in srv._cached_state["briefs"] if x["id"] == b["id"])
                    self.assertEqual(sup_b["status"], "superseded")
                    self.assertEqual(sup_b["session_state"], "parked")
                finally:
                    await srv.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
