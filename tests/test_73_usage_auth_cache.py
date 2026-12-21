"""Test 73: Prevent transient timeout / non-Aqua Keychain failures from clobbering Claude auth cache."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import importlib.machinery
import importlib.util
import json
import os
import subprocess
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import fleetd.usage as usage


class TestUsageAuthCacheResilience(unittest.TestCase):
    def _write_prev_auth(self, state_dir: Path, aid: str = "claude-1") -> Path:
        udir = state_dir / "usage"
        udir.mkdir(parents=True, exist_ok=True)
        p = udir / f"auth-{aid}.json"
        p.write_text(
            json.dumps(
                {
                    "checked_at": time.time() - 600,  # stale (>300s) so probe runs
                    "logged_in": True,
                    "email": "user1@example.com",
                    "plan": "max_20x",
                    "auth_checked": True,
                    "email_hint": "user1@example.com",
                }
            ),
            encoding="utf-8",
        )
        return p

    def test_timeout_preserves_previously_verified_auth_and_does_not_clobber_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            cache_path = self._write_prev_auth(tdir)
            acc = {"id": "claude-1", "cli": "claude", "config_dir": str(tdir / ".claude"), "is_default": True}
            with mock.patch.dict(os.environ, {"FLEET_STATE_DIR": str(tdir)}, clear=False), \
                 mock.patch.object(usage, "_usage_probes_disabled", return_value=False), \
                 mock.patch("os.path.exists", return_value=True), \
                 mock.patch.object(usage.subprocess, "run", side_effect=subprocess.TimeoutExpired("claude", 10)):
                res = usage._auth_cache_check(acc, force_refresh=False)
            self.assertTrue(res["logged_in"])
            self.assertEqual(res["email"], "user1@example.com")
            self.assertEqual(res["plan"], "max_20x")
            on_disk = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertTrue(on_disk["logged_in"])

    def test_background_session_keychain_false_negative_preserves_verified_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            cache_path = self._write_prev_auth(tdir)
            acc = {"id": "claude-1", "cli": "claude", "config_dir": str(tdir / ".claude"), "is_default": True}
            fake_proc = types.SimpleNamespace(returncode=1, stdout='{"loggedIn": false, "authMethod": "none"}', stderr="")
            with mock.patch.dict(os.environ, {"FLEET_STATE_DIR": str(tdir)}, clear=False), \
                 mock.patch.object(usage, "_usage_probes_disabled", return_value=False), \
                 mock.patch.object(usage, "_is_non_aqua_macos_session", return_value=True), \
                 mock.patch("os.path.exists", return_value=True), \
                 mock.patch.object(usage.subprocess, "run", return_value=fake_proc):
                res = usage._auth_cache_check(acc, force_refresh=False)
            self.assertTrue(res["logged_in"])
            self.assertEqual(res["email"], "user1@example.com")
            on_disk = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertTrue(on_disk["logged_in"])

    def test_aqua_session_real_logout_updates_cache_to_false(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            cache_path = self._write_prev_auth(tdir)
            acc = {"id": "claude-1", "cli": "claude", "config_dir": str(tdir / ".claude"), "is_default": True}
            fake_proc = types.SimpleNamespace(returncode=1, stdout='{"loggedIn": false, "authMethod": "none"}', stderr="")
            with mock.patch.dict(os.environ, {"FLEET_STATE_DIR": str(tdir)}, clear=False), \
                 mock.patch.object(usage, "_usage_probes_disabled", return_value=False), \
                 mock.patch.object(usage, "_is_non_aqua_macos_session", return_value=False), \
                 mock.patch("os.path.exists", return_value=True), \
                 mock.patch.object(usage.subprocess, "run", return_value=fake_proc):
                res = usage._auth_cache_check(acc, force_refresh=False)
            self.assertFalse(res["logged_in"])
            self.assertTrue(res["auth_checked"])
            on_disk = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertFalse(on_disk["logged_in"])

    def test_bin_fleet_usage_prefers_daemon_state_when_available(self) -> None:
        fleet_bin = Path(__file__).resolve().parent.parent / "bin" / "fleet"
        loader = importlib.machinery.SourceFileLoader("fleet_cli_test73", str(fleet_bin))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        fake_state = {
            "updated_at": 1234.5,
            "browser_account": "claude-1",
            "browser_account_changed_at": 1000.0,
            "accounts": [{"id": "claude-1", "cli": "claude", "enabled": True, "logged_in": True, "email": "a@b.c", "plan": "max_20x"}],
            "system": {"disk_free_gb": 100.0, "caffeinate_running": True, "tailscale_ip": "100.1.2.3", "gpu_status": "idle"},
        }

        class _FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return json.dumps(fake_state).encode("utf-8")

        with mock.patch.dict(os.environ, {}, clear=False), \
             mock.patch("urllib.request.urlopen", return_value=_FakeResp()), \
             mock.patch.object(mod, "collect_all_usage", side_effect=AssertionError("should read daemon state")), \
             mock.patch.object(mod, "_print_json") as m_print:
            os.environ.pop("FLEET_NO_DAEMON", None)
            rc = mod.cmd_usage(types.SimpleNamespace(json=True, probe=False, refresh=False, account=None))
            self.assertEqual(rc, 0)
            m_print.assert_called_once()
            printed = m_print.call_args[0][0]
            self.assertEqual(printed["accounts"][0]["id"], "claude-1")
            self.assertTrue(printed["accounts"][0]["logged_in"])


if __name__ == "__main__":
    unittest.main()
