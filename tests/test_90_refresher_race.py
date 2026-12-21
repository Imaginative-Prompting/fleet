"""Dedicated failing-first test for _state_refresher_loop cache-clobber race."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import os
import tempfile
import threading
import time
import unittest
from typing import Any
from unittest.mock import patch

from fleetd import server


class TestRefresherCacheRace(unittest.TestCase):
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

    def test_in_flight_refresh_does_not_clobber_newer_patched_brief(self) -> None:
        call_num = 0
        call2_started = threading.Event()
        allow_call2_finish = threading.Event()
        call3_done = threading.Event()
        current_status = {"value": "open"}

        def _controlled_build_state(_force: bool = False) -> dict[str, Any]:
            nonlocal call_num
            call_num += 1
            n = call_num
            snap_status = current_status["value"]
            if n == 2:
                # Simulate a slow snapshot that already read stale "open" before a resolve arrived
                call2_started.set()
                allow_call2_finish.wait(timeout=5.0)
            payload = {
                "sessions": [],
                "parked": [],
                "briefs": [{"id": "b-race", "status": snap_status, "session": "s1", "title": "T", "summary": "S"}],
                "accounts": [],
                "updated_at": time.time(),
            }
            if n >= 3:
                call3_done.set()
            return payload

        async def _run() -> None:
            observed_statuses: list[str] = []
            with patch.object(server, "build_state_payload", side_effect=_controlled_build_state):
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                orig_store = srv._store_state_snapshot

                def _spy_store(payload: dict[str, Any]) -> bytes:
                    bs = payload.get("briefs") or []
                    if bs:
                        observed_statuses.append(str(bs[0].get("status")))
                    return orig_store(payload)

                srv._store_state_snapshot = _spy_store  # type: ignore[method-assign]
                await srv.start()
                try:
                    # Wait for call 1 to finish populating cache
                    for _ in range(50):
                        if call_num >= 1 and srv._cached_state is not None:
                            break
                        await asyncio.sleep(0.02)
                    self.assertEqual(srv._cached_state["briefs"][0]["status"], "open")

                    # Trigger call 2 (a background refresh that starts while status is still "open")
                    srv._refresh_event.set()
                    ok_started = await asyncio.to_thread(call2_started.wait, 3.0)
                    self.assertTrue(ok_started, "second refresh did not start")

                    # While call 2 is in flight, resolve arrives and patches cache + bumps _seq
                    current_status["value"] = "resolved"
                    srv._patch_cached_briefs([{"id": "b-race", "status": "resolved", "session": "s1", "title": "T", "summary": "S"}])
                    srv.bump()
                    self.assertEqual(srv._cached_state["briefs"][0]["status"], "resolved")

                    # Let stale call 2 finish; it must NEVER clobber cache back to "open"
                    allow_call2_finish.set()
                    await asyncio.to_thread(call3_done.wait, 3.0)
                    await asyncio.sleep(0.05)

                    # Once "resolved" was stored, "open" must never appear again in _store_state_snapshot
                    first_resolved = observed_statuses.index("resolved")
                    self.assertNotIn(
                        "open",
                        observed_statuses[first_resolved:],
                        f"Stale in-flight refresh clobbered resolved cache back to open: {observed_statuses}",
                    )
                    self.assertEqual(srv._cached_state["briefs"][0]["status"], "resolved")
                finally:
                    allow_call2_finish.set()
                    await srv.close()

        asyncio.run(_run())

    def test_external_worker_stale_snapshot_does_not_clobber_patched_briefs(self) -> None:
        """Production _use_external_worker=True must reject state-snapshot.json started before _patch_cached_briefs."""
        import json
        from pathlib import Path

        srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        now = time.time()
        srv._store_state_snapshot(
            {
                "sessions": [],
                "parked": [],
                "briefs": [{"id": "b-worker-race", "status": "open", "session": "s1", "title": "T", "summary": "S"}],
                "stale_briefs": [],
                "accounts": [],
                "updated_at": now - 2.0,
            }
        )

        # User resolves brief -> in-memory patch updates cache immediately
        srv._patch_cached_briefs(
            [{"id": "b-worker-race", "status": "resolved", "session": "s1", "title": "T", "summary": "S"}]
        )
        self.assertEqual(srv._cached_state["briefs"][0]["status"], "resolved")

        # Now external state_worker finishes writing an older snapshot that started BEFORE the resolve!
        snap_path = Path(self._tmp.name) / "state-snapshot.json"
        stale_payload = {
            "sessions": [],
            "parked": [],
            "briefs": [{"id": "b-worker-race", "status": "open", "session": "s1", "title": "T", "summary": "S"}],
            "stale_briefs": [],
            "accounts": [],
            "built_started_at": now - 5.0,
            "updated_at": time.time(),
        }
        snap_path.write_text(json.dumps(stale_payload), encoding="utf-8")

        loaded_stale = srv._load_snapshot_from_disk()
        self.assertFalse(loaded_stale, "Stale disk snapshot started before _patch_cached_briefs must be skipped")
        self.assertEqual(srv._cached_state["briefs"][0]["status"], "resolved")

        # A fresh snapshot started AFTER the patch MUST be loaded cleanly
        time.sleep(0.02)
        fresh_payload = {
            "sessions": [],
            "parked": [],
            "briefs": [
                {
                    "id": "b-worker-race",
                    "status": "resolved",
                    "session": "s1",
                    "title": "T",
                    "summary": "S",
                    "resolution_note": "from fresh worker",
                }
            ],
            "stale_briefs": [],
            "accounts": [],
            "built_started_at": time.time() + 1.0,
            "updated_at": time.time() + 1.0,
        }
        snap_path.write_text(json.dumps(fresh_payload), encoding="utf-8")
        # Ensure mtime_ns differs even on coarse filesystems
        st = snap_path.stat()
        os.utime(snap_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

        loaded_fresh = srv._load_snapshot_from_disk()
        self.assertTrue(loaded_fresh, "Fresh disk snapshot started after patch should load")
        self.assertEqual(srv._cached_state["briefs"][0]["resolution_note"], "from fresh worker")


if __name__ == "__main__":
    unittest.main()
