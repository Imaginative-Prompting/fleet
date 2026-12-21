"""Tests for hermetic FLEET_ISOLATED=1 mode (zero child processes, zero live touches)."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import json
import os
import subprocess
import tempfile
import unittest
import urllib.request
from typing import Any
from unittest.mock import patch

from fleetd import agent_browser, messaging, server, usage, vault


class TestSidePortIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_DISABLE_USAGE_PROBES")
        }
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        os.environ["FLEET_ISOLATED"] = "1"

    def tearDown(self) -> None:
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def test_isolated_state_and_http_spawn_zero_subprocesses_and_leak_zero_sessions(self) -> None:
        def _forbid_subproc(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError(f"Subprocess forbidden in FLEET_ISOLATED mode: {args!r}")

        def _forbid_cdp(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError(f"Live CDP probe forbidden in FLEET_ISOLATED mode: {args!r}")

        with (
            patch.object(subprocess, "run", side_effect=_forbid_subproc),
            patch.object(subprocess, "Popen", side_effect=_forbid_subproc),
            patch.object(agent_browser, "_cdp_get_json", side_effect=_forbid_cdp),
        ):
            self.assertEqual(messaging._discover_claude_sessions(), [])
            self.assertTrue(usage._usage_probes_disabled())
            sys_h = usage.collect_system_health()
            self.assertEqual(sys_h["gpu_status"], "isolated")
            self.assertIsNone(sys_h["tailscale_ip"])
            self.assertFalse(vault.collect_vault_state()["available"])
            self.assertFalse(agent_browser.agent_browser_status()["running"])

            payload = server.build_state_payload(force_usage_refresh=False)
            self.assertEqual(payload["sessions"], [])

            async def _run() -> None:
                srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
                await srv.start()
                try:
                    self.assertFalse(srv._use_external_worker)
                    self.assertIsNone(srv._watchdog_task)
                    self.assertIsNone(srv._sweeper_task)
                    self.assertIsNone(srv._peer_task)
                    self.assertIsNone(getattr(srv, "_bug_watcher_task", None))
                    self.assertIsNone(getattr(srv, "_boot_relaunch_task", None))

                    port = srv.server.sockets[0].getsockname()[1]

                    def _get(path: str) -> tuple[int, dict[str, Any]]:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5.0) as r:
                            return r.status, json.loads(r.read().decode("utf-8"))

                    st_h, health = await asyncio.to_thread(_get, "/health")
                    self.assertEqual(st_h, 200)
                    self.assertTrue(health["ok"])
                    st_s, state = await asyncio.to_thread(_get, "/api/state")
                    self.assertEqual(st_s, 200)
                    self.assertEqual(state["sessions"], [])
                    st_p, prov = await asyncio.to_thread(_get, "/api/sessions-provider")
                    self.assertEqual(st_p, 200)
                    self.assertEqual(prov["sessions"], [])
                finally:
                    await srv.close()

            asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
