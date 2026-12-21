"""Tests for Codex auth-expired detection in fleetd.usage."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import os
import tempfile
import unittest
from unittest import mock

from fleetd import usage


class CodexAuthExpiredTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-codex-auth-")
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = self._td.name
        self._acc = {"id": "codex", "label": "Codex", "cli": "codex", "enabled": True}

    def tearDown(self) -> None:
        if self._prev_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_state
        self._td.cleanup()

    def test_requires_openai_auth_and_401_reports_auth_expired(self) -> None:
        acct_res = {"account": None, "userId": None, "requiresOpenaiAuth": True}
        rl_res = {
            "_error": {
                "code": -32603,
                "message": "failed to fetch codex rate limits: GET https://chatgpt.com/backend-api/wham/usage failed: 401 Unauthorized ... token_expired",
            }
        }
        with mock.patch("fleetd.usage._query_codex_app_server", return_value=(acct_res, rl_res)), \
             mock.patch("fleetd.usage._auth_cache_check", return_value={"logged_in": True}) as m_auth:
            res = usage._codex_usage(self._acc, force_refresh=True)

        self.assertFalse(res["logged_in"])
        self.assertEqual(res["source"], "auth-expired")
        self.assertEqual(res["auth_error"], "token_expired")
        self.assertIsNone(res["credits_balance"])
        self.assertIn("codex logout && codex login", res["note"] or "")
        self.assertEqual(m_auth.call_count, 0)

    def test_401_only_error_reports_auth_expired(self) -> None:
        rl_res = {"_error": {"code": -32603, "message": "401 Unauthorized: Provided authentication token is expired"}}
        with mock.patch("fleetd.usage._query_codex_app_server", return_value=(None, rl_res)), \
             mock.patch("fleetd.usage._auth_cache_check", return_value={"logged_in": True}):
            res = usage._codex_usage(self._acc, force_refresh=True)

        self.assertFalse(res["logged_in"])
        self.assertEqual(res["source"], "auth-expired")
        self.assertEqual(res["auth_error"], "token_expired")

    def test_healthy_app_server_response_preserved(self) -> None:
        acct_res = {"account": {"email": "a@example.com", "planType": "pro"}}
        rl_res = {
            "rateLimits": {
                "planType": "pro",
                "credits": {"balance": "53041.18"},
                "secondary": {"windowDurationMins": 10080, "usedPercent": 22, "resetsAt": 2000000000},
            }
        }
        with mock.patch("fleetd.usage._query_codex_app_server", return_value=(acct_res, rl_res)):
            res = usage._codex_usage(self._acc, force_refresh=True)

        self.assertTrue(res["logged_in"])
        self.assertEqual(res["source"], "app-server")
        self.assertIsNone(res["auth_error"])
        self.assertEqual(res["seven_day_pct"], 22.0)
        self.assertEqual(res["credits_balance"], 53041.18)


if __name__ == "__main__":
    unittest.main()
