"""The pages the daemon writes itself: sign-in, waiting to be let in, and adding a phone. Served signed out, they must arrive whole."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import asyncio
import os
import re
import tempfile
import unittest
from unittest.mock import patch

from fleetd import server
from fleetd.config import WEB_DIR


def _links(page: str) -> set[str]:
    return {u for u in re.findall(r'(?:href|src)="(/[^"]*\.[a-z0-9]+)"', page)}


class TestGatePages(unittest.TestCase):
    def test_every_marker_is_filled(self) -> None:
        for page in (
            server._login_screen_html(),
            server._login_screen_html("code"),
            server._pair_page_html("https://deck.example/auth?token=a&b", "<svg></svg>", None),
            server._waiting_page_html({"host_name": "New laptop"}),
        ):
            self.assertNotRegex(page, r"\{\{\w+\}\}")

    def test_what_went_wrong_is_one_of_two_words(self) -> None:
        self.assertIn('data-error="code"', server._login_screen_html("code"))
        self.assertIn('data-error="device"', server._login_screen_html("device"))
        self.assertIn('data-error=""', server._login_screen_html('"><script>'))

    def test_the_link_is_escaped_and_only_the_button_holds_it(self) -> None:
        page = server._pair_page_html('https://deck.example/auth?token=a"b&c', "<svg></svg>", "on")
        self.assertEqual(page.count("token=a"), 1)
        self.assertIn('data-link="https://deck.example/auth?token=a&quot;b&amp;c"', page)
        self.assertIn('data-warning=""', page)
        self.assertIn('data-warning="network"', server._pair_page_html("x", "", None))

    def test_a_waiting_device_is_named_but_never_by_its_id(self) -> None:
        self.assertIn("<strong>&lt;b&gt;laptop</strong>", server._waiting_page_html({"host_name": "<b>laptop", "stable_id": "n1"}))
        page = server._waiting_page_html({"stable_id": "nSecretId"})
        self.assertIn("<strong></strong>", page)
        self.assertNotIn("nSecretId", page)

    def test_signed_out_files_are_exactly_what_these_pages_load(self) -> None:
        needs = _links(server._login_screen_html())
        self.assertEqual(_links(server._waiting_page_html({})), needs)
        for sheet in [n for n in needs if n.endswith(".css")]:
            css = (WEB_DIR / sheet.lstrip("/")).read_text(encoding="utf-8")
            needs |= {f"/{u.removeprefix('../')}" for u in re.findall(r'url\("?(\.\./[^")]+)', css)}
        already = {"/icon.svg", "/icon-180.png", "/manifest.webmanifest"}
        self.assertEqual(needs - already, set(server._SIGN_IN_ASSETS))
        for path in server._SIGN_IN_ASSETS:
            self.assertTrue((WEB_DIR / path.lstrip("/")).is_file(), path)


class TestSignedOut(unittest.IsolatedAsyncioTestCase):
    """A real server on a spare loopback port, asked as a signed-out device on the private network would ask."""

    async def asyncSetUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="fleet-gate-")
        self.addCleanup(tmp.cleanup)
        env = {"FLEET_STATE_DIR": tmp.name, "FLEET_ISOLATED": "1", "FLEET_INPROCESS_STATE_REFRESH": "1"}
        # Loopback counts as signed in, so the server is told this caller comes from elsewhere on the private network.
        for p in (
            patch.dict(os.environ, env),
            patch.object(server, "is_allowed_ip", return_value=(True, False)),
            patch.object(server, "_is_allowed_host", return_value=True),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.srv.start()
        # Runs after close: a refresh already in a worker thread still writes to the folder that is deleted next.
        self.addAsyncCleanup(asyncio.get_running_loop().shutdown_default_executor, 20)
        self.addAsyncCleanup(self.srv.close)
        self.port = self.srv.server.sockets[0].getsockname()[1]

    async def _get(self, path: str, more: str = "") -> tuple[int, str, bytes]:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n{more}Connection: close\r\n\r\n".encode())
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), 10)
        writer.close()
        head, _, body = raw.partition(b"\r\n\r\n")
        kind = re.search(rb"(?i)content-type: ([^\r;]+)", head)
        return int(head.split()[1]), (kind.group(1).decode() if kind else ""), body

    async def test_sign_in_arrives_with_its_styles_and_fonts(self) -> None:
        _, kind, page = await self._get("/")
        self.assertEqual(kind, "text/html")
        self.assertIn(b"Sign in to Fleet Deck", page)
        for path in server._SIGN_IN_ASSETS:
            status, kind, body = await self._get(path)
            self.assertEqual((status, body), (200, (WEB_DIR / path.lstrip("/")).read_bytes()), path)
            self.assertIn(kind, ("text/css", "font/woff2"), path)

    async def test_nothing_else_is_served_signed_out(self) -> None:
        for path in ("/app.js", "/ds/views.css", "/copy.js", "/ds/../app.js", "/ds/tokens.css/../../app.js", "/api/state", "/pair"):
            _, _, body = await self._get(path)
            self.assertTrue(b"Sign in to Fleet Deck" in body or b'"error"' in body or b"Forbidden" in body, (path, body[:80]))

    async def test_a_device_not_let_in_yet_is_told_to_wait(self) -> None:
        refusal = {"ok": False, "status": 403, "reason": "device_not_enrolled", "device": {"host_name": "New laptop", "stable_id": "n1"}}
        with patch.object(server, "verify_tailscale_serve_request", return_value=refusal) as check:
            status, kind, page = await self._get("/", "Tailscale-User-Login: someone@example.com\r\n")
            self.assertTrue(check.called)
        self.assertEqual((status, kind), (403, "text/html"))
        self.assertIn(b"<strong>New laptop</strong>", page)
        self.assertNotIn(b"someone", page)

    async def test_a_wrong_code_says_so(self) -> None:
        status, _, page = await self._get("/auth?token=nope")
        self.assertEqual(status, 401)
        self.assertIn(b'data-error="code"', page)


if __name__ == "__main__":
    unittest.main()
