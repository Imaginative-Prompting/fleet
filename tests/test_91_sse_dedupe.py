"""Dedicated failing-first test for /api/events SSE content-signature deduplication."""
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
from typing import Any
from unittest.mock import patch

from fleetd import server


class TestSSEDedupe(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._saved = {k: os.environ.get(k) for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED")}
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        os.environ["FLEET_ISOLATED"] = "1"

    def tearDown(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def test_events_sse_skips_unchanged_rebuilds_and_pushes_real_changes(self) -> None:
        state_holder = {"session_state": "idle"}

        def _fake_build_state(_force: bool = False) -> dict[str, Any]:
            return {
                "sessions": [{"name": "worker-1", "state": state_holder["session_state"]}],
                "parked": [],
                "briefs": [],
                "accounts": [],
                "updated_at": time.time(),
            }

        async def _run() -> None:
            with patch.object(server, "build_state_payload", side_effect=_fake_build_state):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                port = srv.server.sockets[0].getsockname()[1]
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    writer.write(b"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    await writer.drain()

                    async def _next_data(timeout: float = 2.0) -> dict[str, Any]:
                        while True:
                            line = await asyncio.wait_for(reader.readline(), timeout=timeout)
                            if not line:
                                raise RuntimeError("SSE EOF")
                            txt = line.decode("utf-8", errors="replace").strip()
                            if txt.startswith("data: "):
                                return json.loads(txt[6:])

                    ev1 = await _next_data(timeout=3.0)
                    self.assertEqual(ev1["sessions"][0]["state"], "idle")

                    # Force a no-op rebuild (only updated_at & nodes[].last_seen_at/checked_at differ)
                    srv._store_state_snapshot(_fake_build_state())
                    async with srv._cond:
                        srv._cond.notify_all()

                    # Must NOT emit a duplicate data frame for identical state content
                    with self.assertRaises(asyncio.TimeoutError):
                        dup = await _next_data(timeout=0.3)
                        self.fail(f"Unexpected duplicate SSE frame emitted for unchanged state: {dup}")

                    # Now mutate real session state -> MUST push immediately
                    state_holder["session_state"] = "working"
                    srv._store_state_snapshot(_fake_build_state())
                    async with srv._cond:
                        srv._cond.notify_all()

                    ev2 = await _next_data(timeout=2.0)
                    self.assertEqual(ev2["sessions"][0]["state"], "working")
                finally:
                    writer.close()
                    await writer.wait_closed()
                    await srv.close()

        asyncio.run(_run())

    def test_sse_sig_ignores_ticking_idle_seconds_and_vault_updated_at(self) -> None:
        """Real enrich_sessions_for_deck() ticking idle_seconds & vault.updated_at must not defeat SSE dedupe."""
        from fleetd.projects import enrich_sessions_for_deck

        srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        t0 = 1800000000.0

        def _make_payload(now_ts: float, vault_updated_at: float) -> dict[str, Any]:
            sessions = [
                {
                    "name": "worker-1",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "worker",
                    "state": "idle",
                    "last_active_at": t0 - 60.0,
                }
            ]
            enrich_sessions_for_deck(sessions, [], briefs=[], accounts=[], gpu_info={}, now=now_ts)
            return server.sanitize_deck_state_payload(
                {
                    "sessions": sessions,
                    "parked": [],
                    "briefs": [],
                    "stale_briefs": [],
                    "accounts": [],
                    "vault": {"ok": True, "updated_at": vault_updated_at, "approvals": []},
                    "updated_at": now_ts,
                }
            )

        p1 = _make_payload(t0, t0)
        p2 = _make_payload(t0 + 2.0, t0 + 2.0)
        self.assertEqual(p1["sessions"][0]["idle_seconds"], 60)
        self.assertEqual(p2["sessions"][0]["idle_seconds"], 62)
        self.assertFalse(p1["sessions"][0]["is_quiet"])
        self.assertFalse(p2["sessions"][0]["is_quiet"])

        # Pure time-ticking idle_seconds & vault.updated_at MUST produce identical SSE signature
        self.assertEqual(srv._compute_state_sig(p1), srv._compute_state_sig(p2))

        # Once is_quiet flips False -> True (past 1500s), signature MUST change so UI updates immediately
        p3 = _make_payload(t0 + 1600.0, t0 + 1600.0)
        self.assertTrue(p3["sessions"][0]["is_quiet"])
        self.assertNotEqual(srv._compute_state_sig(p1), srv._compute_state_sig(p3))

        # Also prove over a live /api/events SSE connection: p1 -> p2 emits NO duplicate frame, p3 DOES emit!
        async def _run_sse() -> None:
            with patch.object(server, "build_state_payload", return_value=p1):
                srv2 = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv2.start()
                port = srv2.server.sockets[0].getsockname()[1]
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    writer.write(b"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    await writer.drain()

                    async def _next_data(timeout: float = 2.0) -> dict[str, Any]:
                        while True:
                            line = await asyncio.wait_for(reader.readline(), timeout=timeout)
                            if not line:
                                raise RuntimeError("SSE EOF")
                            txt = line.decode("utf-8", errors="replace").strip()
                            if txt.startswith("data: "):
                                return json.loads(txt[6:])

                    ev1 = await _next_data(timeout=3.0)
                    self.assertFalse(ev1["sessions"][0]["is_quiet"])

                    # Store rebuild p2 (ticking idle_seconds + vault.updated_at only) -> NO SSE push!
                    srv2._store_state_snapshot(p2)
                    async with srv2._cond:
                        srv2._cond.notify_all()
                    with self.assertRaises(asyncio.TimeoutError):
                        dup = await _next_data(timeout=0.3)
                        self.fail(f"Unexpected SSE push for ticking idle_seconds/vault.updated_at: {dup}")

                    # Store rebuild p3 (is_quiet flips True) -> MUST push immediately!
                    srv2._store_state_snapshot(p3)
                    async with srv2._cond:
                        srv2._cond.notify_all()
                    ev3 = await _next_data(timeout=2.0)
                    self.assertTrue(ev3["sessions"][0]["is_quiet"])
                finally:
                    writer.close()
                    await writer.wait_closed()
                    await srv2.close()

        asyncio.run(_run_sse())


if __name__ == "__main__":
    unittest.main()
