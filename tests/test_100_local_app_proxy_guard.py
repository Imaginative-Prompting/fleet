"""Failing-first tests for LocalAppProxy CSRF / Origin / forwarded-header hardening (7780 -> PO 7380)."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import server
from tests.fixtures.mock_companion_upstreams import (
    StrictOriginMarksServer,
    StrictOriginNotesServer,
    UntranslatedOriginProxy,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _tree_hashes(root: Path) -> dict[str, str]:
    """Return {relpath: sha256} for every regular file under `root` to prove byte-identical zero-write probes."""
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestLocalAppProxyGuard(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._saved = {k: os.environ.get(k) for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED")}
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        os.environ["FLEET_ISOLATED"] = "1"
        self.owner_token = "proxy-guard-test-owner-token"
        self.received: list[dict[str, Any]] = []

        async def _upstream_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                req_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not req_line:
                    return
                hdrs: list[tuple[str, str]] = []
                hdr_map: dict[str, str] = {}
                while True:
                    ln = await asyncio.wait_for(reader.readline(), timeout=5.0)
                    if not ln or ln in (b"\r\n", b"\n"):
                        break
                    if b":" in ln:
                        k, v = ln.decode("latin-1").split(":", 1)
                        hdrs.append((k.strip(), v.strip()))
                        hdr_map[k.strip().lower()] = v.strip()
                clen = int(hdr_map.get("content-length") or "0")
                body = await asyncio.wait_for(reader.readexactly(clen), timeout=5.0) if clen > 0 else b""
                self.received.append(
                    {
                        "request_line": req_line.decode("latin-1").strip(),
                        "headers_list": hdrs,
                        "headers": hdr_map,
                        "body": body.decode("utf-8", errors="replace"),
                    }
                )
                resp_body = json.dumps({"ok": True, "echo": hdr_map}).encode("utf-8")
                writer.write(
                    (
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n"
                    ).encode("latin-1")
                    + resp_body
                )
                await writer.drain()
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        self.up_srv = await asyncio.start_server(_upstream_handler, "127.0.0.1", 0)
        self.up_port = self.up_srv.sockets[0].getsockname()[1]

        self.proxy = server.LocalAppProxy(
            listen_port=0,
            upstream_port=self.up_port,
            fleet_port=7399,
            owner_token=self.owner_token,
            host="127.0.0.1",
            https_port=8443,
        )
        await self.proxy.start()
        assert self.proxy.server is not None
        self.proxy_port = self.proxy.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self) -> None:
        if self.proxy.server is not None:
            self.proxy.server.close()
            await self.proxy.server.wait_closed()
        self.up_srv.close()
        await self.up_srv.wait_closed()
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    async def _raw_http(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy_port)
        try:
            hdr_lines = [f"{method} {path} HTTP/1.1"]
            hdrs = dict(headers)
            hdrs.setdefault("Host", f"127.0.0.1:{self.proxy_port}")
            if body:
                hdrs.setdefault("Content-Length", str(len(body)))
            for k, v in hdrs.items():
                hdr_lines.append(f"{k}: {v}")
            raw_req = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1") + body
            writer.write(raw_req)
            await writer.drain()

            status_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            parts = status_line.decode("latin-1").strip().split(" ", 2)
            code = int(parts[1]) if len(parts) >= 2 else 0
            resp_hdrs: dict[str, str] = {}
            while True:
                ln = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not ln or ln in (b"\r\n", b"\n"):
                    break
                if b":" in ln:
                    k, v = ln.decode("latin-1").split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            resp_body = await asyncio.wait_for(reader.read(), timeout=5.0)
            return code, resp_hdrs, resp_body
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def test_cross_site_posts_refused_403_before_upstream_text_plain_and_json(self) -> None:
        """Cross-site text/plain and JSON writes (with or without Sec-Fetch-Site) return 403 and never touch upstream."""
        cases = [
            (
                "POST",
                {
                    "Content-Type": "text/plain",
                    "Origin": "https://evil.example",
                    "Sec-Fetch-Site": "cross-site",
                },
                b"hello",
            ),
            (
                "POST",
                {
                    "Content-Type": "text/plain",
                    "Origin": "https://evil.example",
                },
                b"hello",
            ),
            (
                "POST",
                {
                    "Content-Type": "application/json",
                    "Origin": "https://evil.example",
                    "Sec-Fetch-Site": "cross-site",
                },
                b'{"message":"pwn"}',
            ),
            (
                "POST",
                {
                    "Content-Type": "application/json",
                    "Origin": "https://evil.example",
                },
                b'{"message":"pwn"}',
            ),
            (
                "POST",
                {
                    "Content-Type": "application/json",
                    "Origin": f"http://127.0.0.1:{self.proxy_port}",
                    "Sec-Fetch-Site": "same-site",
                },
                b'{"message":"same-site-app"}',
            ),
            (
                "POST",
                {
                    "Content-Type": "application/json",
                    "Origin": "null",
                },
                b'{"message":"sandbox-iframe"}',
            ),
            (
                "PUT",
                {
                    "Content-Type": "application/json",
                    "Origin": "https://evil.example",
                },
                b"{}",
            ),
            (
                "DELETE",
                {
                    "Origin": "https://evil.example",
                },
                b"",
            ),
            # Spoofed forwarded headers trying to match a foreign Origin MUST still be refused 403!
            (
                "POST",
                {
                    "Cookie": f"fleet_auth={self.owner_token}",
                    "Content-Type": "application/json",
                    "Origin": "https://evil.example",
                    "X-Forwarded-Host": "evil.example",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Origin": "https://evil.example",
                    "X-Fleet-Remote-Client": "1",
                },
                b'{"message":"spoof"}',
            ),
        ]
        for method, hdrs, body in cases:
            code, _, resp = await self._raw_http(method, "/api/v2/inbox/send", hdrs, body)
            self.assertEqual(code, 403, f"Expected 403 for {method} {hdrs}, got {code}: {resp!r}")

        self.assertEqual(len(self.received), 0, f"Upstream must receive 0 requests on refused writes, got: {self.received}")

        # Safe GET cross-site navigation still succeeds (200)
        code_get, _, _ = await self._raw_http(
            "GET",
            "/",
            {"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
        )
        self.assertEqual(code_get, 200)
        self.assertEqual(len(self.received), 1)

    async def test_real_phone_tailnet_https_same_origin_write_verified_then_translated(self) -> None:
        """Verified Tailscale Serve same-origin phone POST translates Origin to upstream and carries real client Origin in X-Forwarded-Origin."""
        ts_host = "studio.tail99999.ts.net:8443"
        ts_origin = f"https://{ts_host}"
        with (
            patch.object(server, "verify_tailscale_serve_request", return_value={"ok": True}),
            patch.object(server, "_owner_tailscale_login", return_value="owner@example.test"),
            patch.object(server, "_active_https_dns", return_value="studio.tail99999.ts.net"),
        ):
            # 1. Genuine phone same-origin JSON write -> 200; proxy translates verified Origin to upstream and carries real origin in X-Forwarded-Origin
            code, _, _ = await self._raw_http(
                "POST",
                "/api/v2/inbox/send",
                {
                    "Host": ts_host,
                    "Tailscale-User-Login": "owner@example.test",
                    "X-Forwarded-For": "100.77.88.99",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": ts_host,
                    "Origin": ts_origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                    # Client-injected spoofs that MUST be stripped and replaced
                    "X-Fleet-Remote-Client": "0",
                    "X-Forwarded-Origin": "https://spoof.example",
                },
                b'{"to":"windmill-director","message":"Ship it"}',
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(self.received), 1)
            up = self.received[0]
            uh = up["headers"]
            self.assertEqual(uh.get("origin"), f"http://localhost:{self.up_port}")
            self.assertEqual(uh.get("x-forwarded-origin"), ts_origin)
            self.assertEqual(uh.get("x-forwarded-host"), ts_host)
            self.assertEqual(uh.get("x-forwarded-proto"), "https")
            self.assertEqual(uh.get("x-fleet-proxy"), "1")
            self.assertEqual(uh.get("x-fleet-remote-client"), "1")
            self.assertEqual(uh.get("sec-fetch-site"), "same-origin")
            self.assertEqual(up["body"], '{"to":"windmill-director","message":"Ship it"}')

            # Confirm NO duplicate X-Fleet-Remote-Client or X-Forwarded-Origin headers were leaked
            rc_vals = [v for k, v in up["headers_list"] if k.lower() == "x-fleet-remote-client"]
            xfo_vals = [v for k, v in up["headers_list"] if k.lower() == "x-forwarded-origin"]
            self.assertEqual(rc_vals, ["1"])
            self.assertEqual(xfo_vals, [ts_origin])

            # 2. Cross-site attack even through verified Tailscale Serve -> 403, 0 new upstream requests!
            self.received.clear()
            for extra in (
                {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Content-Type": "text/plain"},
                {"Origin": "https://evil.example", "Content-Type": "application/json"},
            ):
                code_bad, _, _ = await self._raw_http(
                    "POST",
                    "/api/v2/inbox/send",
                    {
                        "Host": ts_host,
                        "Tailscale-User-Login": "owner@example.test",
                        "X-Forwarded-For": "100.77.88.99",
                        "X-Forwarded-Proto": "https",
                        "X-Forwarded-Host": ts_host,
                        **extra,
                    },
                    b'{"message":"attack"}',
                )
                self.assertEqual(code_bad, 403)
            self.assertEqual(len(self.received), 0)

    async def test_client_sent_remote_and_forwarded_headers_are_stripped(self) -> None:
        """Direct client-sent X-Fleet-Remote-Client and X-Forwarded-* headers are stripped before setting proxy values."""
        proxy_origin = f"http://127.0.0.1:{self.proxy_port}"
        code, _, _ = await self._raw_http(
            "POST",
            "/api/v2/inbox/send",
            {
                "Host": f"127.0.0.1:{self.proxy_port}",
                "Cookie": f"fleet_auth={self.owner_token}",
                "Origin": proxy_origin,
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
                "X-Fleet-Remote-Client": "1",
                "X-Forwarded-Host": "evil.example",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-For": "203.0.113.9",
                "X-Forwarded-Origin": "https://evil.example",
            },
            b'{"ok":true}',
        )
        self.assertEqual(code, 200)
        self.assertEqual(len(self.received), 1)
        uh = self.received[0]["headers"]
        self.assertNotIn("evil.example", json.dumps(uh))
        self.assertNotIn("203.0.113.9", json.dumps(uh))
        self.assertEqual(uh.get("origin"), f"http://localhost:{self.up_port}")
        self.assertEqual(uh.get("x-forwarded-origin"), proxy_origin)
        self.assertEqual(uh.get("x-forwarded-host"), f"127.0.0.1:{self.proxy_port}")
        self.assertEqual(uh.get("x-forwarded-proto"), "http")
        self.assertEqual(uh.get("x-fleet-proxy"), "1")

        # Clean loopback write (no spoofed X-Forwarded-For): gets X-Fleet-Proxy: 1 + translated Origin + real X-Forwarded-Origin, NO X-Fleet-Remote-Client
        self.received.clear()
        code2, _, _ = await self._raw_http(
            "POST",
            "/api/v2/inbox/send",
            {
                "Host": f"127.0.0.1:{self.proxy_port}",
                "Origin": proxy_origin,
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
                "X-Fleet-Proxy": "0",
            },
            b'{"ok":true}',
        )
        self.assertEqual(code2, 200)
        self.assertEqual(len(self.received), 1)
        uh2 = self.received[0]["headers"]
        self.assertEqual(uh2.get("x-fleet-proxy"), "1")
        self.assertEqual([v for k, v in self.received[0]["headers_list"] if k.lower() == "x-fleet-proxy"], ["1"])
        self.assertNotIn("x-fleet-remote-client", uh2)
        self.assertEqual(uh2.get("origin"), f"http://localhost:{self.up_port}")
        self.assertEqual(uh2.get("x-forwarded-origin"), proxy_origin)
        self.assertEqual(uh2.get("x-forwarded-host"), f"127.0.0.1:{self.proxy_port}")
        self.assertEqual(uh2.get("x-forwarded-proto"), "http")

    async def _raw_http_port(
        self,
        port: int,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            hdr_lines = [f"{method} {path} HTTP/1.1"]
            hdrs = dict(headers)
            hdrs.setdefault("Host", f"127.0.0.1:{port}")
            if body:
                hdrs.setdefault("Content-Length", str(len(body)))
            for k, v in hdrs.items():
                hdr_lines.append(f"{k}: {v}")
            raw_req = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1") + body
            writer.write(raw_req)
            await writer.drain()

            status_line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            parts = status_line.decode("latin-1").strip().split(" ", 2)
            code = int(parts[1]) if len(parts) >= 2 else 0
            resp_hdrs: dict[str, str] = {}
            while True:
                ln = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not ln or ln in (b"\r\n", b"\n"):
                    break
                if b":" in ln:
                    k, v = ln.decode("latin-1").split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            resp_body = await asyncio.wait_for(reader.read(), timeout=10.0)
            if "chunked" in resp_hdrs.get("transfer-encoding", "").lower():
                decoded = bytearray()
                pos = 0
                while pos < len(resp_body):
                    eol = resp_body.find(b"\r\n", pos)
                    if eol < 0:
                        break
                    sz = int(resp_body[pos:eol].split(b";", 1)[0].strip(), 16)
                    pos = eol + 2
                    if sz == 0:
                        break
                    decoded.extend(resp_body[pos : pos + sz])
                    pos += sz + 2
                resp_body = bytes(decoded)
            return code, resp_hdrs, resp_body
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def test_real_live_po_release_server_behind_proxy(self) -> None:
        """Self-contained strict-origin marks upstream behind LocalAppProxy accepts phone writes and refuses cross-site 403."""
        with tempfile.TemporaryDirectory(prefix="marks-upstream-proxy-test-") as td:
            td_path = Path(td)
            ws_dir = td_path / "workspace"
            proj_dir = ws_dir / ".overview" / "projects" / "demo-proj"
            (proj_dir / "boards").mkdir(parents=True)
            (ws_dir / ".overview" / "workspace.json").write_text(
                json.dumps({"name": "Fixture Workspace", "projects": ["demo-proj"]}),
                encoding="utf-8",
            )
            (proj_dir / "project.json").write_text(
                json.dumps({"id": "demo-proj", "title": "Demo Project"}),
                encoding="utf-8",
            )
            (proj_dir / "boards" / "main.json").write_text(
                json.dumps({"id": "main", "title": "Main", "pieces": [], "arrows": []}),
                encoding="utf-8",
            )

            upstream = StrictOriginMarksServer(ws_dir)
            up_port = await upstream.start()
            old_px = UntranslatedOriginProxy(up_port)
            old_px_port = await old_px.start()
            px = server.LocalAppProxy(
                listen_port=0,
                upstream_port=up_port,
                fleet_port=7399,
                owner_token=self.owner_token,
                host="127.0.0.1",
                https_port=8443,
            )
            await px.start()
            assert px.server is not None
            px_port = px.server.sockets[0].getsockname()[1]
            try:
                ts_host = "host.tail00000.ts.net:8443"
                ts_origin = f"https://{ts_host}"
                phone_hdrs = {
                    "Host": ts_host,
                    "Tailscale-User-Login": "owner@example.test",
                    "X-Forwarded-For": "100.64.0.99",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": ts_host,
                    "Origin": ts_origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                with (
                    patch.object(server, "verify_tailscale_serve_request", return_value={"ok": True}),
                    patch.object(server, "_owner_tailscale_login", return_value="owner@example.test"),
                    patch.object(server, "_active_https_dns", return_value="host.tail00000.ts.net"),
                ):
                    # 0. Zero-write probe: nonexistent project returns upstream's own 404 (NOT 403)
                    #    and leaves EVERY workspace file byte-identical — whereas an untranslated proxy gets 403!
                    before_hashes = _tree_hashes(ws_dir)
                    code_probe_phone, _, _ = await self._raw_http_port(
                        px_port, "POST", "/api/projects/probe-nonexistent/marks", phone_hdrs, b"{}"
                    )
                    self.assertEqual(code_probe_phone, 404, "LocalAppProxy must pass upstream guard and get upstream's own 404")
                    runbook_hdrs = {
                        "Host": f"probe.localhost:{px_port}",
                        "Origin": f"http://probe.localhost:{px_port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                    }
                    code_probe_runbook, _, _ = await self._raw_http_port(
                        px_port, "POST", "/api/projects/probe-nonexistent/marks", runbook_hdrs, b"{}"
                    )
                    self.assertEqual(code_probe_runbook, 404, "*.localhost probe must get upstream's own 404")
                    code_rebind, _, _ = await self._raw_http_port(
                        px_port,
                        "POST",
                        "/api/projects/probe-nonexistent/marks",
                        {
                            "Host": f"evil.example:{px_port}",
                            "Origin": f"http://evil.example:{px_port}",
                            "Sec-Fetch-Site": "same-origin",
                            "Content-Type": "application/json",
                        },
                        b"{}",
                    )
                    self.assertEqual(code_rebind, 403, "DNS-rebound Host on loopback without Serve must get 403")
                    self.assertEqual(_tree_hashes(ws_dir), before_hashes, "Zero-write probe mutated workspace files!")

                    # Contrast directly against untranslated proxy -> upstream guard refuses 403 on phone probe!
                    code_old, _, _ = await self._raw_http_port(
                        old_px_port, "POST", "/api/projects/probe-nonexistent/marks", phone_hdrs, b"{}"
                    )
                    self.assertEqual(code_old, 403, "Untranslated proxy must fail with 403 on strict upstream")
                    self.assertEqual(_tree_hashes(ws_dir), before_hashes)

                    # 1. Phone same-origin write (POST mark + DELETE mark) succeeds through proxy!
                    note_payload = json.dumps(
                        {"board": "main", "anchor": {"type": "board", "x": 100, "y": 100}, "note": "Phone same-origin write check"}
                    ).encode("utf-8")
                    code_post, _, body_post = await self._raw_http_port(
                        px_port, "POST", "/api/projects/demo-proj/marks", phone_hdrs, note_payload
                    )
                    self.assertIn(
                        code_post,
                        (200, 201),
                        f"Expected 200/201 for phone same-origin write, got {code_post}: {body_post!r}",
                    )
                    created = json.loads(body_post.decode("utf-8"))
                    mark_id = created["id"]

                    code_del, _, body_del = await self._raw_http_port(
                        px_port, "DELETE", f"/api/projects/demo-proj/marks/{mark_id}", phone_hdrs
                    )
                    self.assertEqual(code_del, 200, f"DELETE mark failed: {body_del!r}")

                    # 2. Cross-site text/plain and JSON POSTs -> 403 at proxy, 0 marks written!
                    for bad_hdrs, bad_body in (
                        (
                            {**phone_hdrs, "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Content-Type": "text/plain"},
                            b"attack",
                        ),
                        (
                            {**phone_hdrs, "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"},
                            note_payload,
                        ),
                        (
                            {k: v for k, v in {**phone_hdrs, "Origin": "https://evil.example", "Content-Type": "application/json"}.items() if k != "Sec-Fetch-Site"},
                            note_payload,
                        ),
                    ):
                        c_bad, _, _ = await self._raw_http_port(
                            px_port, "POST", "/api/projects/demo-proj/marks", bad_hdrs, bad_body
                        )
                        self.assertEqual(c_bad, 403)

                    marks_file = proj_dir / "marks.json"
                    if marks_file.exists():
                        marks_data = json.loads(marks_file.read_text(encoding="utf-8"))
                        self.assertEqual(marks_data.get("marks") or [], [])
            finally:
                px.server.close()
                await px.server.wait_closed()
                await old_px.close()
                await upstream.close()

    async def test_real_wip_server_behind_proxy(self) -> None:
        """Self-contained strict-origin notes upstream behind LocalAppProxy accepts phone writes and refuses cross-site 403."""
        with tempfile.TemporaryDirectory(prefix="notes-upstream-proxy-test-") as td:
            td_path = Path(td)
            ex_copy = td_path / "example"
            (ex_copy / "content" / "first-light" / "notes").mkdir(parents=True)
            (ex_copy / "content" / "first-light" / "notes" / "direction.json").write_text(
                json.dumps({"notes": []}), encoding="utf-8"
            )

            upstream = StrictOriginNotesServer(ex_copy)
            up_port = await upstream.start()
            old_px = UntranslatedOriginProxy(up_port)
            old_px_port = await old_px.start()
            px = server.LocalAppProxy(
                listen_port=0,
                upstream_port=up_port,
                fleet_port=7399,
                owner_token=self.owner_token,
                host="127.0.0.1",
                https_port=8453,
            )
            await px.start()
            assert px.server is not None
            px_port = px.server.sockets[0].getsockname()[1]
            try:
                ts_host = "host.tail00000.ts.net:8453"
                ts_origin = f"https://{ts_host}"
                phone_hdrs = {
                    "Host": ts_host,
                    "Tailscale-User-Login": "owner@example.test",
                    "X-Forwarded-For": "100.64.0.99",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": ts_host,
                    "Origin": ts_origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                note_body = json.dumps(
                    {"project": "first-light", "entry": "direction", "text": "Phone same-origin note"}
                ).encode("utf-8")
                with (
                    patch.object(server, "verify_tailscale_serve_request", return_value={"ok": True}),
                    patch.object(server, "_owner_tailscale_login", return_value="owner@example.test"),
                    patch.object(server, "_active_https_dns", return_value="host.tail00000.ts.net"),
                ):
                    # 0. Zero-write probe: nonexistent project returns upstream's own 400 (NOT 403)
                    #    and leaves EVERY content file byte-identical — whereas untranslated proxy gets 403!
                    before_hashes = _tree_hashes(ex_copy)
                    probe_body = json.dumps(
                        {"project": "probe-nonexistent", "entry": "probe", "text": "probe"}
                    ).encode("utf-8")
                    code_probe_phone, _, _ = await self._raw_http_port(
                        px_port, "POST", "/api/notes", phone_hdrs, probe_body
                    )
                    self.assertEqual(code_probe_phone, 400, "LocalAppProxy must pass upstream guard and get upstream's own 400")
                    runbook_hdrs = {
                        "Host": f"probe.localhost:{px_port}",
                        "Origin": f"http://probe.localhost:{px_port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                    }
                    code_probe_runbook, _, _ = await self._raw_http_port(
                        px_port, "POST", "/api/notes", runbook_hdrs, probe_body
                    )
                    self.assertEqual(code_probe_runbook, 400, "*.localhost probe must get upstream's own 400")
                    code_rebind, _, _ = await self._raw_http_port(
                        px_port,
                        "POST",
                        "/api/notes",
                        {
                            "Host": f"evil.example:{px_port}",
                            "Origin": f"http://evil.example:{px_port}",
                            "Sec-Fetch-Site": "same-origin",
                            "Content-Type": "application/json",
                        },
                        probe_body,
                    )
                    self.assertEqual(code_rebind, 403, "DNS-rebound Host on loopback without Serve must get 403")
                    self.assertEqual(_tree_hashes(ex_copy), before_hashes, "Zero-write probe mutated fixture files!")

                    # Contrast directly against untranslated proxy -> upstream guard refuses 403 on BOTH!
                    code_old, _, _ = await self._raw_http_port(
                        old_px_port, "POST", "/api/notes", phone_hdrs, probe_body
                    )
                    self.assertEqual(code_old, 403, "Untranslated proxy must fail with 403 on strict upstream")
                    old_rb_hdrs = {
                        "Host": f"probe.localhost:{old_px_port}",
                        "Origin": f"http://probe.localhost:{old_px_port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                    }
                    code_old_rb, _, _ = await self._raw_http_port(
                        old_px_port, "POST", "/api/notes", old_rb_hdrs, probe_body
                    )
                    self.assertEqual(code_old_rb, 403, "Untranslated proxy must fail *.localhost probe with 403")
                    self.assertEqual(_tree_hashes(ex_copy), before_hashes)

                    # 1. Phone same-origin POST /api/notes succeeds (200)!
                    code_ok, _, body_ok = await self._raw_http_port(px_port, "POST", "/api/notes", phone_hdrs, note_body)
                    self.assertEqual(code_ok, 200, f"Expected 200 for phone same-origin note, got {code_ok}: {body_ok!r}")
                    saved = json.loads(body_ok.decode("utf-8"))
                    self.assertEqual(saved["text"], "Phone same-origin note")

                    # 2. Cross-site text/plain and JSON POSTs -> 403 at proxy, 0 new notes written!
                    bad_body = json.dumps(
                        {"project": "first-light", "entry": "direction", "text": "ATTACK NOTE"}
                    ).encode("utf-8")
                    for bad_hdrs, b_bytes in (
                        (
                            {**phone_hdrs, "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Content-Type": "text/plain"},
                            b"attack",
                        ),
                        (
                            {**phone_hdrs, "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"},
                            bad_body,
                        ),
                        (
                            {k: v for k, v in {**phone_hdrs, "Origin": "https://evil.example", "Content-Type": "application/json"}.items() if k != "Sec-Fetch-Site"},
                            bad_body,
                        ),
                    ):
                        c_bad, _, _ = await self._raw_http_port(px_port, "POST", "/api/notes", bad_hdrs, b_bytes)
                        self.assertEqual(c_bad, 403)

                    note_file = ex_copy / "content" / "first-light" / "notes" / "direction.json"
                    notes_data = json.loads(note_file.read_text(encoding="utf-8"))
                    self.assertEqual([n["text"] for n in notes_data["notes"]], ["Phone same-origin note"])
            finally:
                px.server.close()
                await px.server.wait_closed()
                await old_px.close()
                await upstream.close()

    async def test_refusals_succeed_even_when_upstream_not_listening(self) -> None:
        """LocalAppProxy refuses DNS-rebinding (403), cross-site POSTs (403), and text/plain POSTs (415) BEFORE contacting upstream."""
        # Allocate and immediately close a socket to guarantee an unused upstream port (simulating stopped PO :7380)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            dead_port = int(s.getsockname()[1])

        px = server.LocalAppProxy(
            listen_port=0,
            upstream_port=dead_port,
            fleet_port=7399,
            owner_token=self.owner_token,
            host="127.0.0.1",
            https_port=8443,
        )
        await px.start()
        assert px.server is not None and px.server.sockets
        px_port = int(px.server.sockets[0].getsockname()[1])
        try:
            c_rebind, _, _ = await self._raw_http_port(
                px_port, "GET", "/", {"Host": f"evil.example:{px_port}"}
            )
            self.assertEqual(c_rebind, 403)

            c_xo_tp, _, _ = await self._raw_http_port(
                px_port,
                "POST",
                "/api/v2/inbox/send",
                {"Content-Type": "text/plain", "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
                b"blocked",
            )
            self.assertEqual(c_xo_tp, 403)

            c_xo_json, _, _ = await self._raw_http_port(
                px_port,
                "POST",
                "/api/v2/inbox/send",
                {"Content-Type": "application/json", "Origin": "https://evil.example"},
                b"{}",
            )
            self.assertEqual(c_xo_json, 403)

            c_415, _, _ = await self._raw_http_port(
                px_port,
                "POST",
                "/api/v2/inbox/send",
                {
                    "Host": f"reload-probe.localhost:{px_port}",
                    "Origin": f"http://reload-probe.localhost:{px_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "text/plain",
                },
                b"blocked",
            )
            self.assertEqual(c_415, 415)

            # Only a valid same-origin JSON request attempts upstream and gets 502 Bad Gateway
            c_502, _, _ = await self._raw_http_port(
                px_port,
                "POST",
                "/api/projects/reload-probe/marks",
                {
                    "Host": f"reload-probe.localhost:{px_port}",
                    "Origin": f"http://reload-probe.localhost:{px_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                },
                b"{}",
            )
            self.assertEqual(c_502, 502)
        finally:
            px.server.close()
            await px.server.wait_closed()


if __name__ == "__main__":
    unittest.main()
