"""Loopback-only One Tap service. No Fleet worker, proxies, spawn routes or browser startup."""
from __future__ import annotations

import asyncio
import hashlib
import json
import signal
from typing import Any

from .browser_tap import HTTPS_PORT, TAP_PORT, TapError, TapRelay
from .config import WEB_DIR, get_or_create_auth_token
from .pins import pin_self
from .security import is_fleetd_server_process, verify_tailscale_serve_request
from .server import (
    FleetHTTPServer,
    _active_https_dns,
    _is_allowed_host,
    _owner_tailscale_login,
    check_request_auth,
    is_effective_loopback,
)

PREFIX = "/api/agent-browser/tap/"
_JS, _CSS = "text/javascript; charset=utf-8", "text/css; charset=utf-8"
# Everything /tap may load, and nothing else. tests/test_tap_assets.py keeps it equal to what the page asks for.
ASSETS = {
    "/tap": ("tap.html", "text/html; charset=utf-8"),
    **{f"/{name}.js": (f"{name}.js", _JS) for name in (
        "tap", "copy", "ds/icons", "lib/dom", "lib/format", "lib/motion", "lib/screen", "lib/tap", "lib/theme",
        "parts/icon", "parts/stage", "parts/tapface", "parts/toast",
    )},
    **{f"/ds/{name}.css": (f"ds/{name}.css", _CSS) for name in ("tokens", "base", "parts", "shell", "views", "motion")},
    "/tap.webmanifest": ("tap.webmanifest", "application/manifest+json"),
    "/icon-180.png": ("icon-180.png", "image/png"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    **{f"/fonts/{name}.woff2": (f"fonts/{name}.woff2", "font/woff2") for name in (
        "instrument-sans-var", "instrument-sans-var-latin-ext", "instrument-sans-var-symbols",
        "bricolage-grotesque-var", "geist-mono-var-latin",
    )},
}
PRIVATE = [
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
     "base-uri 'none'; form-action 'none'"),
]


class TapServer:
    # Reuse Fleet's no-store, single-response HTTP writer without exposing the daemon's routes.
    _send_response = FleetHTTPServer._send_response
    _send_json = FleetHTTPServer._send_json

    def __init__(self):
        self.owner_token = get_or_create_auth_token()
        self.taps = TapRelay()
        # The iOS app can stay suspended across a deploy. Let a resumed client detect a new UI.
        version = hashlib.sha256()
        for name, mime in ASSETS.values():
            if not mime.startswith(("image/", "font/")):
                version.update((WEB_DIR / name).read_bytes())
        self.ui_version = version.hexdigest()[:16]

    async def _route(self, writer: asyncio.StreamWriter, method: str, path: str,
                     headers: dict[str, str], data: dict[str, Any]) -> None:
        peer, local = writer.get_extra_info("peername"), writer.get_extra_info("sockname")
        if not peer or peer[0] != "127.0.0.1":
            raise TapError(403, "Forbidden.")
        dns = _active_https_dns()
        has_browser_hdrs = "origin" in headers or any(k.startswith("sec-fetch-") for k in headers)
        if path == PREFIX + "request" and method == "POST":
            bearer = {"authorization": headers.get("authorization", "")}
            if (has_browser_hdrs or not is_effective_loopback(True, headers)
                    or not check_request_auth(bearer, False, self.owner_token)):
                raise TapError(403, "Use the local Fleet CLI.")
            if headers.get("host") and not _is_allowed_host(
                headers["host"], is_loopback=True, via_tailscale_serve=False, https_dns=dns
            ):
                raise TapError(403, "Forbidden.")
            await self._send_json(writer, 200, await self.taps.create(data, dns))
            return

        # Authenticated Deck-to-TapServer relay (fleetd.server PID verified by kernel; raw CLI bearer stays refused!)
        if (
            method == "POST"
            and path.startswith(PREFIX)
            and headers.get("x-fleet-deck-relay") == "1"
            and not has_browser_hdrs
            and is_effective_loopback(True, headers)
        ):
            action = path[len(PREFIX) :]
            if action not in ("pending", "frame", "input", "type", "done"):
                raise TapError(404, "Unknown action.")
            if headers.get("host") and not _is_allowed_host(
                headers["host"], is_loopback=True, via_tailscale_serve=False, https_dns=dns
            ):
                raise TapError(403, "Forbidden.")
            bearer = {"authorization": headers.get("authorization", "")}
            if not check_request_auth(bearer, False, self.owner_token):
                raise TapError(403, "Forbidden.")
            is_deck_proc, _, _ = await asyncio.to_thread(is_fleetd_server_process, peer[1], local[1])
            if not is_deck_proc:
                raise TapError(403, "Relay allowed from Fleet Deck server only.")
            result = await self.taps.handle(action, data)
            await self._send_json(writer, 200, {**result, "ui_version": self.ui_version})
            return

        if not dns or headers.get("x-forwarded-proto") != "https" or not headers.get("tailscale-user-login"):
            raise TapError(403, "Open Fleet Deck over Tailscale HTTPS.")
        # Require an enrolled device and a real Serve connection. The CLI bearer alone cannot send input.
        verified = await asyncio.to_thread(
            verify_tailscale_serve_request, is_loopback=True, peer_port=peer[1], local_port=local[1],
            headers=headers, owner_login=_owner_tailscale_login(),
        )
        if not verified.get("ok"):
            raise TapError(403, "Use a trusted Fleet Deck device.")
        if headers.get("host") and not _is_allowed_host(
            headers["host"], is_loopback=True, via_tailscale_serve=True, https_dns=dns
        ):
            raise TapError(403, "Forbidden.")
        if method == "GET" and path in ASSETS:
            name, mime = ASSETS[path]
            body = (WEB_DIR / name).read_bytes()
            if path == "/tap":
                body = body.replace(b"__BUILD__", self.ui_version.encode())
            await self._send_response(writer, 200, "OK", body, mime, PRIVATE)
            return
        origin = headers.get("origin")
        if method == "GET" and path == "/cards" and origin == f"https://{dns}":
            await self._send_response(
                writer, 200, "OK", json.dumps(self.taps.cards()).encode(), "application/json",
                [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true"),
                 ("Vary", "Origin")],
            )
            return
        if method == "POST" and path.startswith(PREFIX) and origin == f"https://{dns}:{HTTPS_PORT}":
            if headers.get("x-fleet-tap") == "1":
                result = await self.taps.handle(path[len(PREFIX):], data)
                await self._send_json(writer, 200, {**result, "ui_version": self.ui_version})
                return
        raise TapError(403, "Open the original tap link.")

    async def _request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        first, *lines = head[:-4].decode("latin-1").split("\r\n")
        method, path, _ = first.split()
        headers = {}
        for field in lines:
            name, value = field.split(":", 1)
            name = name.strip().lower()
            if name in headers or name == "transfer-encoding":
                raise TapError(400, "Invalid headers.")
            headers[name] = value.strip()
        size = int(headers.get("content-length", "0"))
        if not 0 <= size <= 16384:
            raise TapError(413, "Invalid request size.")
        data = json.loads(await reader.readexactly(size)) if size else {}
        if not isinstance(data, dict):
            raise TapError(400, "Invalid request.")
        await self._route(writer, method, path.split("?", 1)[0], headers, data)

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            try:
                await asyncio.wait_for(self._request(reader, writer), timeout=18)
            except TapError as e:
                err_payload: dict[str, Any] = {"error": str(e)}
                if e.reason:
                    err_payload["reason"] = e.reason
                await self._send_json(writer, e.status, err_payload)
            except (ValueError, asyncio.LimitOverrunError):
                await self._send_json(writer, 400, {"error": "Invalid request."})
            except (ConnectionError, asyncio.IncompleteReadError):
                pass
            except Exception:
                # Never expose CDP/transport exceptions or request bodies.
                from .owner import role_name

                await self._send_json(
                    writer, 503, {"error": f"Tap unavailable. Check the tab and {role_name('supervisor')}."}
                )
        except ConnectionError:
            pass
        finally:
            writer.close()

    async def run(self) -> None:
        pin_self()
        stopped = asyncio.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            asyncio.get_running_loop().add_signal_handler(sig, stopped.set)
        async with await asyncio.start_server(self.handle_client, "127.0.0.1", TAP_PORT):
            self.taps.clear_orphans()
            try:
                await stopped.wait()
            finally:
                self.taps.close()


if __name__ == "__main__":
    asyncio.run(TapServer().run())
