"""Verify Agent Browser show/hide/restart sandbox guards and open-tab restoration."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fleetd import agent_browser  # noqa: E402


FAKE_VER = {
    "Browser": "Chrome/156.0.8078.80",
    "User-Agent": "Mozilla/5.0 Chrome/156.0.0.0",
    "webSocketDebuggerUrl": "ws://127.0.0.1:9922/devtools/browser/fake",
}

FAKE_TABS = [
    {"id": "1", "title": "Stripe", "url": "https://dashboard.stripe.com/settings/branding", "site": "dashboard.stripe.com"},
    {"id": "2", "title": "Cloudflare", "url": "https://dash.cloudflare.com/", "site": "dash.cloudflare.com"},
    {"id": "3", "title": "Pineapple", "url": "http://127.0.0.1:7425/", "site": "127.0.0.1:7425"},
    {"id": "4", "title": "Audio Studio", "url": "https://audio.example.com/create", "site": "audio.example.com"},
]


class TestBrowserSandboxGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self._old_sd = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = self._td.name

    def tearDown(self) -> None:
        if self._old_sd is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._old_sd
        self._td.cleanup()

    def test_show_refuses_when_ps_cannot_see_browser_and_never_closes_cdp(self) -> None:
        with (
            mock.patch.object(agent_browser, "_cdp_get_json", return_value=FAKE_VER),
            mock.patch.object(agent_browser, "_find_cft_pid_for_port", return_value=None),
            mock.patch.object(agent_browser, "stop_agent_browser") as m_stop,
            mock.patch.object(agent_browser, "restart_agent_browser") as m_restart,
            mock.patch.object(agent_browser, "_cdp_send_commands") as m_cdp,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                agent_browser.show_agent_browser(port=9922, for_owner="Inspect Stripe branding")
            self.assertIn("run with the sandbox off", str(ctx.exception).lower())
            m_stop.assert_not_called()
            m_restart.assert_not_called()
            m_cdp.assert_not_called()

    def test_hide_refuses_when_ps_cannot_see_browser(self) -> None:
        with (
            mock.patch.object(agent_browser, "_cdp_get_json", return_value=FAKE_VER),
            mock.patch.object(agent_browser, "_find_cft_pid_for_port", return_value=None),
            mock.patch.object(agent_browser, "stop_agent_browser") as m_stop,
            mock.patch.object(agent_browser, "_jxa_cft_visibility") as m_jxa,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                agent_browser.hide_agent_browser(port=9922)
            self.assertIn("run with the sandbox off", str(ctx.exception).lower())
            m_stop.assert_not_called()
            m_jxa.assert_not_called()

    def test_show_hide_restart_refuse_when_profile_unwritable_and_never_close_browser(self) -> None:
        ro_prof = Path(self._td.name) / "ro-profile"
        ro_prof.mkdir(parents=True, exist_ok=True)
        with (
            mock.patch.object(agent_browser, "_cdp_get_json", return_value=FAKE_VER),
            mock.patch.object(agent_browser, "_find_cft_pid_for_port", return_value=42424),
            mock.patch.object(agent_browser, "_probe_dir_writable", side_effect=RuntimeError("Refusing to modify Agent Browser: cannot write profile — run with the sandbox off")),
            mock.patch.object(agent_browser, "stop_agent_browser") as m_stop,
            mock.patch.object(agent_browser, "_cdp_send_commands") as m_cdp,
        ):
            for fn in (
                lambda: agent_browser.show_agent_browser(port=9922, for_owner="test", profile_root=ro_prof),
                lambda: agent_browser.hide_agent_browser(port=9922, profile_root=ro_prof),
                lambda: agent_browser.restart_agent_browser(port=9922, profile_root=ro_prof),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    fn()
                self.assertIn("run with the sandbox off", str(ctx.exception).lower())
            m_stop.assert_not_called()
            m_cdp.assert_not_called()

    def test_restart_refuses_before_closing_if_cft_binary_unverifiable(self) -> None:
        with (
            mock.patch.object(agent_browser, "_cdp_get_json", return_value=FAKE_VER),
            mock.patch.object(agent_browser, "_find_cft_pid_for_port", return_value=42424),
            mock.patch.object(agent_browser, "verify_cft_binary", side_effect=FileNotFoundError("missing cft")),
            mock.patch.object(agent_browser, "stop_agent_browser") as m_stop,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                agent_browser.restart_agent_browser(port=9922)
            self.assertIn("run with the sandbox off", str(ctx.exception).lower())
            m_stop.assert_not_called()

    def test_show_forced_restart_from_legacy_headless_restores_all_open_tabs_and_merges_urls(self) -> None:
        headless_ver = dict(FAKE_VER, **{"User-Agent": "Mozilla/5.0 HeadlessChrome/156.0.0.0"})
        # Simulate Chrome launch bringing up only the first tab, so _ensure_tabs_restored must reopen the rest via CDP.
        tabs_calls = [
            list(FAKE_TABS),  # before restart
            [FAKE_TABS[0]],  # immediately after launch (3 tabs + extra url missing)
            list(FAKE_TABS) + [{"id": "5", "title": "Mixamo", "url": "https://www.mixamo.com/", "site": "www.mixamo.com"}],
        ]

        def fake_start(*, urls=None, port=9922, hidden=False, activate=True, profile_root=None):
            return {
                "ok": True,
                "already_running": False,
                "restarted": False,
                "pid": 55555,
                "mode": "visible",
                "cdp_url": f"http://127.0.0.1:{port}",
                "tabs": [FAKE_TABS[0]],
                "launch_urls": list(urls or []),
            }

        with (
            mock.patch.object(agent_browser, "_cdp_get_json", return_value=headless_ver),
            mock.patch.object(agent_browser, "_find_cft_pid_for_port", return_value=42424),
            mock.patch.object(agent_browser, "_is_pid_headless", return_value=True),
            mock.patch.object(agent_browser, "verify_cft_binary", return_value="/fake/cft"),
            mock.patch.object(agent_browser, "get_active_cdp_tabs", side_effect=tabs_calls),
            mock.patch.object(agent_browser, "stop_agent_browser", return_value={"ok": True, "was_running": True}) as m_stop,
            mock.patch.object(agent_browser, "start_agent_browser", side_effect=fake_start) as m_start,
            mock.patch.object(agent_browser, "_cdp_open_urls") as m_open_urls,
        ):
            res = agent_browser.show_agent_browser(
                urls=["https://www.mixamo.com/"],
                port=9922,
                for_owner="Owner needs to inspect",
                post_notice=False,
            )

        m_stop.assert_called_once_with(port=9922)
        expected_urls = [t["url"] for t in FAKE_TABS] + ["https://www.mixamo.com/"]
        self.assertEqual(m_start.call_args.kwargs["urls"], expected_urls)
        self.assertEqual(res["restored_tabs"], expected_urls)
        self.assertTrue(res["restarted"])
        # _ensure_tabs_restored reopened the tabs that Chrome didn't open on launch
        m_open_urls.assert_called_once_with(
            headless_ver["webSocketDebuggerUrl"],
            [t["url"] for t in FAKE_TABS[1:]] + ["https://www.mixamo.com/"],
        )
        self.assertEqual(len(res["tabs"]), 5)


if __name__ == "__main__":
    unittest.main()
