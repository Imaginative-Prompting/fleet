"""Failing-first tests for FleetHTTPServer (:7399) and LocalAppProxy (:7780/:7453) Host/Origin/Content-Type guards."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fleetd import server

REPO_ROOT = Path(__file__).resolve().parents[1]
_QB_ENV = (os.environ.get("FLEET_QUIET_BROWSER_MJS") or "").strip()
QUIET_BROWSER_MJS = Path(_QB_ENV).expanduser() if _QB_ENV else None
PRE_FIX_COMMIT = "8d37736"


def _has_git_commit(sha: str) -> bool:
    r = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "--verify", f"{sha}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    return r.returncode == 0


def _start_pre_fix_fleet_server_subprocess(
    *,
    state_dir: Path,
    tmp_dir: Path,
) -> tuple[subprocess.Popen[str], int, Path]:
    """Start pre-fix commit 8d37736's real FleetHTTPServer in a subprocess recording every send_message call."""
    extract_dir = tmp_dir / "pre_fix_8d37736"
    extract_dir.mkdir(parents=True, exist_ok=True)
    archive = subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), "archive", PRE_FIX_COMMIT, "--", "fleetd"],
        timeout=15.0,
    )
    import io
    import tarfile

    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as tf:
        tf.extractall(extract_dir)

    port_file = tmp_dir / "old_fleet_port.txt"
    sends_file = tmp_dir / "old_fleet_sends.jsonl"
    runner = tmp_dir / "run_old_fleet.py"
    runner.write_text(
        f"""
import asyncio, json, os, sys
from pathlib import Path
from unittest.mock import patch

os.environ["FLEET_STATE_DIR"] = {json.dumps(str(state_dir))}
os.environ["FLEET_ISOLATED"] = "1"
os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"
sys.path.insert(0, {json.dumps(str(extract_dir))})

from fleetd import server

sends_path = Path({json.dumps(str(sends_file))})

def _rec_send(name, message, sender="owner", interrupt=False):
    with sends_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"name": name, "message": message, "sender": sender, "interrupt": bool(interrupt)}}) + "\\n")
    return {{"ok": True, "delivered": True, "queued": False, "delivered_via": "stub", "delivered_at": "2026-12-14T18:00:00Z"}}

fake_state = {{
    "sessions": [{{"name": "x", "cli": "claude", "account": "claude-1", "role": "worker", "state": "idle", "cwd": "/tmp/demo", "managed": True, "can_send": True, "can_interrupt": True}}],
    "parked": [], "briefs": [], "stale_briefs": [], "accounts": [], "proposals": [], "nodes": [], "system": {{"host": "studio"}}, "vault": {{}}, "updated_at": 1765700000.0,
}}

async def main():
    with (
        patch.object(server, "build_state_payload", side_effect=lambda *a, **kw: dict(fake_state)),
        patch.object(server, "send_message", side_effect=_rec_send),
        patch.object(server, "list_sessions", side_effect=lambda: list(fake_state["sessions"])),
        patch.object(server, "list_parked_sessions", return_value=[]),
        patch.object(server, "list_briefs", return_value=[]),
        patch.object(server, "has_registered_passkeys", return_value=False),
    ):
        srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await srv.start()
        port = srv.server.sockets[0].getsockname()[1]
        Path({json.dumps(str(port_file))}).write_text(str(port), encoding="utf-8")
        try:
            await asyncio.Event().wait()
        finally:
            await srv.close()

asyncio.run(main())
""",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [sys.executable, str(runner)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 8.0
    while time.time() < deadline and not port_file.exists():
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2.0)
            raise RuntimeError(f"old 8d37736 fleet server exited early:\nSTDOUT:\n{out}\nSTDERR:\n{err}")
        time.sleep(0.05)
    if not port_file.exists():
        proc.terminate()
        raise RuntimeError("old 8d37736 fleet server timed out writing port")
    return proc, int(port_file.read_text(encoding="utf-8").strip()), sends_file


class TestFleetHttpCsrfAndRebindingGuard(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-csrf-guard-")
        self._prev_env = {
            "FLEET_STATE_DIR": os.environ.get("FLEET_STATE_DIR"),
            "FLEET_ISOLATED": os.environ.get("FLEET_ISOLATED"),
            "FLEET_INPROCESS_STATE_REFRESH": os.environ.get("FLEET_INPROCESS_STATE_REFRESH"),
        }
        os.environ["FLEET_STATE_DIR"] = self._tmp.name
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_INPROCESS_STATE_REFRESH"] = "1"

        self.sends: list[tuple[str, str, str, bool]] = []
        self._fake_state = {
            "sessions": [
                {
                    "name": "x",
                    "cli": "claude",
                    "account": "claude-1",
                    "role": "worker",
                    "state": "idle",
                    "cwd": "/tmp/demo",
                    "managed": True,
                    "can_send": True,
                    "can_interrupt": True,
                }
            ],
            "parked": [],
            "briefs": [],
            "stale_briefs": [],
            "accounts": [],
            "proposals": [],
            "nodes": [],
            "system": {"host": "studio"},
            "vault": {},
            "updated_at": 1765700000.0,
        }

        def _fake_send(name: str, message: str, sender: str = "owner", interrupt: bool = False) -> dict[str, Any]:
            self.sends.append((name, message, sender, bool(interrupt)))
            return {
                "ok": True,
                "delivered": True,
                "queued": False,
                "delivered_via": "stub",
                "delivered_at": "2026-12-14T18:00:00Z",
            }

        self._patches = [
            patch.object(server, "build_state_payload", side_effect=lambda *a, **kw: dict(self._fake_state)),
            patch.object(server, "send_message", side_effect=_fake_send),
            patch.object(server, "list_sessions", side_effect=lambda: list(self._fake_state["sessions"])),
            patch.object(server, "list_parked_sessions", return_value=[]),
            patch.object(server, "list_briefs", return_value=[]),
            patch.object(server, "has_registered_passkeys", return_value=False),
        ]
        for p in self._patches:
            p.start()

        self.srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.srv.start()
        assert self.srv.server is not None and self.srv.server.sockets
        self.port = int(self.srv.server.sockets[0].getsockname()[1])
        self.owner_token = self.srv.owner_token

    async def asyncTearDown(self) -> None:
        await self.srv.close()
        for p in reversed(self._patches):
            p.stop()
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    async def _raw_http(
        self,
        port: int,
        method: str,
        path: str,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes = b"",
        *,
        include_default_host: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            hdr_list: list[tuple[str, str]] = (
                list(headers.items()) if isinstance(headers, dict) else list(headers or [])
            )
            lower_keys = {k.lower() for k, _ in hdr_list}
            if include_default_host and "host" not in lower_keys:
                hdr_list.insert(0, ("Host", f"127.0.0.1:{port}"))
            if body and "content-length" not in lower_keys:
                hdr_list.append(("Content-Length", str(len(body))))
            if "connection" not in lower_keys:
                hdr_list.append(("Connection", "close"))
            lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdr_list]
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
            await writer.drain()

            status_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not status_line:
                return 0, {}, b""
            code = int(status_line.decode("latin-1").split(" ", 2)[1])
            resp_hdrs: dict[str, str] = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not line or line in (b"\r\n", b"\n"):
                    break
                if b":" in line:
                    k, v = line.decode("latin-1").split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            resp_body = await asyncio.wait_for(reader.read(), timeout=5.0)
            return code, resp_hdrs, resp_body
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def test_cross_origin_text_plain_post_to_send_refused_403_zero_sends(self) -> None:
        """A local page on another port (e.g. :7612) sending a no-preflight text/plain POST MUST get 403 and 0 sends."""
        payload = json.dumps({"message": "pwned via text/plain"}).encode("utf-8")
        cases = [
            # Local jam/agent app on another port: text/plain, no Sec-Fetch-Site
            {"Origin": "http://127.0.0.1:7612", "Content-Type": "text/plain"},
            # Same with Sec-Fetch-Site: same-site (localhost different port is same-site, NOT same-origin!)
            {"Origin": "http://127.0.0.1:7612", "Sec-Fetch-Site": "same-site", "Content-Type": "text/plain"},
            # Cross-site page with text/plain
            {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Content-Type": "text/plain"},
            # Cross-origin JSON POST
            {"Origin": "http://127.0.0.1:7612", "Content-Type": "application/json"},
            # Null origin (sandboxed iframe)
            {"Origin": "null", "Content-Type": "application/json"},
            # Sec-Fetch-Site non-same-origin without Origin -> 403!
            {"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"},
            {"Sec-Fetch-Site": "same-site", "Content-Type": "application/json"},
            {"Sec-Fetch-Site": "none", "Content-Type": "application/json"},
        ]
        for hdrs in cases:
            code, _, body = await self._raw_http(self.port, "POST", "/api/sessions/x/send", hdrs, payload)
            self.assertEqual(code, 403, f"Expected 403 for {hdrs}, got {code}: {body!r}")
        self.assertEqual(self.sends, [], f"Cross-origin POSTs must record 0 sends, got: {self.sends}")

    async def test_same_origin_non_json_browser_writes_refused_415_while_json_delete_and_upload_work(self) -> None:
        """Browser writes (Origin or Sec-Fetch-* present) require application/json (else 415), except DELETE & chunk upload."""
        own_origin = f"http://127.0.0.1:{self.port}"
        payload = json.dumps({"message": "hi"}).encode("utf-8")

        for bad_hdrs in (
            {"Origin": own_origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "text/plain"},
            {"Origin": own_origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"},
            {"Origin": own_origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "multipart/form-data; boundary=x"},
            {"Origin": own_origin, "Sec-Fetch-Site": "same-origin"},
            # Sec-Fetch-Site: same-origin without Origin still counts as a browser -> requires application/json (415)
            {"Sec-Fetch-Site": "same-origin", "Content-Type": "text/plain"},
        ):
            code, _, body = await self._raw_http(self.port, "POST", "/api/sessions/x/send", bad_hdrs, payload)
            self.assertEqual(code, 415, f"Expected 415 for {bad_hdrs}, got {code}: {body!r}")
        self.assertEqual(self.sends, [])

        # Same-origin application/json succeeds (with Origin, AND with Sec-Fetch-Site: same-origin without Origin)!
        code_ok, _, _ = await self._raw_http(
            self.port,
            "POST",
            "/api/sessions/x/send",
            {"Origin": own_origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json; charset=utf-8"},
            payload,
        )
        self.assertEqual(code_ok, 200)
        code_sfs_ok, _, _ = await self._raw_http(
            self.port,
            "POST",
            "/api/sessions/x/send",
            {"Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"},
            payload,
        )
        self.assertEqual(code_sfs_ok, 200)
        self.assertEqual(len(self.sends), 2)

        # Upload chunk route allows application/octet-stream (not 403/415), refuses text/plain (415)
        code_up_bad, _, _ = await self._raw_http(
            self.port,
            "PUT",
            "/api/uploads/nonexistent-id/chunk?offset=0",
            {"Origin": own_origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "text/plain"},
            b"abc",
        )
        self.assertEqual(code_up_bad, 415)
        code_up_ok, _, _ = await self._raw_http(
            self.port,
            "PUT",
            "/api/uploads/nonexistent-id/chunk?offset=0",
            {"Origin": own_origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/octet-stream"},
            b"abc",
        )
        self.assertNotIn(code_up_ok, (403, 415), f"Upload chunk with octet-stream should pass guard, got {code_up_ok}")

        # DELETE upload route (no Content-Type, no body) passes guard!
        code_del, _, _ = await self._raw_http(
            self.port,
            "DELETE",
            "/api/uploads/nonexistent-id",
            {"Origin": own_origin, "Sec-Fetch-Site": "same-origin"},
        )
        self.assertNotIn(code_del, (403, 415), f"Browser DELETE should pass guard, got {code_del}")

    async def test_dns_rebinding_host_refused_403_for_reads_and_writes_on_fleetd(self) -> None:
        """Any non-local Host without PID-verified Tailscale Serve MUST be refused 403 on EVERY method, reads included."""
        # Rebound evil.example Host on reads AND writes
        for method, path, hdrs, body in (
            ("GET", "/api/state", {"Host": f"evil.example:{self.port}"}, b""),
            ("GET", "/health", {"Host": f"evil.example:{self.port}"}, b""),
            ("GET", "/", {"Host": f"evil.example:{self.port}"}, b""),
            ("GET", "/manifest.webmanifest", {"Host": f"evil.example:{self.port}"}, b""),
            ("GET", "/api/sessions-provider", {"Host": f"evil.example:{self.port}"}, b""),
            (
                "POST",
                "/api/sessions/x/send",
                {
                    "Host": f"evil.example:{self.port}",
                    "Origin": f"http://evil.example:{self.port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                },
                b'{"message":"rebound"}',
            ),
            # Tailnet DNS claimed directly over loopback WITHOUT Tailscale Serve hop -> 403!
            ("GET", "/api/state", {"Host": "studio.tail99999.ts.net"}, b""),
        ):
            code, _, resp = await self._raw_http(self.port, method, path, hdrs, body)
            self.assertEqual(code, 403, f"Expected 403 for {method} {path} {hdrs}, got {code}: {resp!r}")

        # Missing Host or duplicate Host -> 403
        code_no_host, _, _ = await self._raw_http(
            self.port, "GET", "/health", [], b"", include_default_host=False
        )
        self.assertEqual(code_no_host, 403)
        code_dup_host, _, _ = await self._raw_http(
            self.port,
            "GET",
            "/health",
            [("Host", f"127.0.0.1:{self.port}"), ("Host", "evil.example")],
            b"",
            include_default_host=False,
        )
        self.assertEqual(code_dup_host, 403)
        self.assertEqual(self.sends, [])

        # All valid local Host names work on GET and same-origin POST!
        for local_host in (
            f"127.0.0.1:{self.port}",
            f"localhost:{self.port}",
            f"deck.localhost:{self.port}",
            f"[::1]:{self.port}",
        ):
            c_get, _, _ = await self._raw_http(self.port, "GET", "/health", {"Host": local_host})
            self.assertEqual(c_get, 200, f"Local host {local_host} must be allowed on GET")
            c_post, _, _ = await self._raw_http(
                self.port,
                "POST",
                "/api/sessions/x/send",
                {
                    "Host": local_host,
                    "Origin": f"http://{local_host}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                },
                b'{"message":"local-ok"}',
            )
            self.assertEqual(c_post, 200, f"Local host {local_host} same-origin JSON POST must work")

    async def test_non_browser_callers_and_verified_tailscale_serve_work(self) -> None:
        """CLI/MCP/urllib, PO server-side relay, and PID-verified Tailscale Serve phone traffic all still succeed."""
        # 1. Non-browser caller (CLI/MCP/urllib: no Origin, no Sec-Fetch-*, local Host on loopback -> 200)
        c_cli, _, _ = await self._raw_http(
            self.port,
            "POST",
            "/api/sessions/x/send",
            {"Authorization": f"Bearer {self.owner_token}"},
            b'{"message":"from-cli"}',
        )
        self.assertEqual(c_cli, 200)
        # Same non-browser caller (no Origin, no Sec-Fetch-*) with a DNS-rebinding Host -> 403!
        c_cli_rebind, _, _ = await self._raw_http(
            self.port,
            "POST",
            "/api/sessions/x/send",
            {"Host": f"evil.example:{self.port}", "Authorization": f"Bearer {self.owner_token}"},
            b'{"message":"rebound-cli"}',
        )
        self.assertEqual(c_cli_rebind, 403)

        # 1b. Real Node 24 built-in fetch() (Undici sends `sec-fetch-mode: cors` with NO Origin and NO Sec-Fetch-Site)
        #     counts as a non-browser client on loopback -> 200!
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "node binary required to verify Node 24 fetch() compatibility")
        assert node_bin is not None
        node_code = (
            f"const r = await fetch('http://127.0.0.1:{self.port}/api/sessions/x/send', {{"
            "  method: 'POST',"
            "  headers: { 'Content-Type': 'application/json' },"
            "  body: JSON.stringify({ message: 'from-node24-fetch' })"
            "});"
            "console.log(r.status);"
        )
        proc = await asyncio.create_subprocess_exec(
            node_bin,
            "--input-type=module",
            "-e",
            node_code,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=10.0)
        self.assertEqual(proc.returncode, 0, f"node fetch failed:\n{err_b.decode()}")
        self.assertEqual(
            out_b.decode().strip(),
            "200",
            f"Node 24 built-in fetch() loopback JSON POST must get 200, got {out_b.decode()!r}",
        )
        self.assertTrue(
            any(msg == "from-node24-fetch" for _, msg, _, _ in self.sends),
            f"Expected Node 24 fetch send to be recorded, got {self.sends}",
        )

        # 2. PO server-side relay (loopback + X-Fleet-Remote-Client: 1 + X-Forwarded-Host/Proto, no Origin/Sec-Fetch)
        c_po, _, _ = await self._raw_http(
            self.port,
            "POST",
            "/api/sessions/x/send",
            {
                "Host": f"127.0.0.1:{self.port}",
                "X-Fleet-Remote-Client": "1",
                "X-Forwarded-Host": "studio.tail99999.ts.net:8443",
                "X-Forwarded-Proto": "https",
                "Content-Type": "application/json",
            },
            b'{"message":"from-po-relay"}',
        )
        self.assertEqual(c_po, 200)

        # 3. PID-verified Tailscale Serve phone (both Host=tailnet-dns AND Host=127.0.0.1 with X-Forwarded-Host=tailnet-dns)
        ts_dns = "studio.tail99999.ts.net"
        with (
            patch.object(server, "verify_tailscale_serve_request", return_value={"ok": True}),
            patch.object(server, "_owner_tailscale_login", return_value="owner@example.test"),
            patch.object(server, "_active_https_dns", return_value=ts_dns),
        ):
            for host_hdr in (ts_dns, f"127.0.0.1:{self.port}"):
                ts_hdrs = {
                    "Host": host_hdr,
                    "Tailscale-User-Login": "owner@example.test",
                    "X-Forwarded-For": "100.77.88.99",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": ts_dns,
                    "Origin": f"https://{ts_dns}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                }
                c_get, _, _ = await self._raw_http(self.port, "GET", "/api/state", ts_hdrs)
                self.assertEqual(c_get, 200, f"Serve GET with Host={host_hdr} must succeed")
                c_post, _, _ = await self._raw_http(
                    self.port, "POST", "/api/sessions/x/send", ts_hdrs, b'{"message":"from-phone"}'
                )
                self.assertEqual(c_post, 200, f"Serve POST with Host={host_hdr} must succeed")

            # Serve with wrong Host (evil.example) -> 403!
            c_bad_host, _, _ = await self._raw_http(
                self.port,
                "GET",
                "/api/state",
                {
                    "Host": "evil.example",
                    "Tailscale-User-Login": "owner@example.test",
                    "X-Forwarded-For": "100.77.88.99",
                    "X-Forwarded-Proto": "https",
                },
            )
            self.assertEqual(c_bad_host, 403)

            # Serve with text/plain same-origin POST -> 415!
            c_tp, _, _ = await self._raw_http(
                self.port,
                "POST",
                "/api/sessions/x/send",
                {
                    "Host": ts_dns,
                    "Tailscale-User-Login": "owner@example.test",
                    "X-Forwarded-For": "100.77.88.99",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": ts_dns,
                    "Origin": f"https://{ts_dns}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "text/plain",
                },
                b'{"message":"blocked"}',
            )
            self.assertEqual(c_tp, 415)

    async def test_local_app_proxy_dns_rebinding_and_content_type_415(self) -> None:
        """LocalAppProxy refuses DNS-rebinding Host on GET & POST (403) and non-JSON browser writes (415) with 0 upstream hits."""
        received: list[tuple[str, str, dict[str, str]]] = []

        async def _up_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                req_line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                if not req_line:
                    return
                parts = req_line.decode("latin-1").strip().split(" ")
                m, p = parts[0], parts[1]
                hdrs: dict[str, str] = {}
                while True:
                    line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                    if not line or line in (b"\r\n", b"\n"):
                        break
                    if b":" in line:
                        k, v = line.decode("latin-1").split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                clen = int(hdrs.get("content-length") or "0")
                if clen:
                    await asyncio.wait_for(reader.readexactly(clen), timeout=3.0)
                received.append((m, p, hdrs))
                body = b'{"ok":true}'
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                    + body
                )
                await writer.drain()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        up_srv = await asyncio.start_server(_up_handler, "127.0.0.1", 0)
        up_port = int(up_srv.sockets[0].getsockname()[1])
        px = server.LocalAppProxy(
            listen_port=0,
            upstream_port=up_port,
            fleet_port=self.port,
            owner_token=self.owner_token,
            host="127.0.0.1",
            https_port=8443,
            allow_binary_uploads=True,
            upload_paths=("/api/projects/", "/api/v2/media"),
        )
        await px.start()
        assert px.server is not None and px.server.sockets
        px_port = int(px.server.sockets[0].getsockname()[1])
        try:
            # 1. DNS rebinding Host on GET & POST -> 403, 0 upstream hits
            c_get_rebind, _, _ = await self._raw_http(px_port, "GET", "/", {"Host": f"evil.example:{px_port}"})
            self.assertEqual(c_get_rebind, 403)
            c_post_rebind, _, _ = await self._raw_http(
                px_port,
                "POST",
                "/api/v2/inbox/send",
                {
                    "Host": f"evil.example:{px_port}",
                    "Origin": f"http://evil.example:{px_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                },
                b'{"message":"rebound"}',
            )
            self.assertEqual(c_post_rebind, 403)
            self.assertEqual(received, [])

            # 2. Same-origin non-JSON browser writes -> 415, 0 upstream hits
            local_origin = f"http://reload-probe.localhost:{px_port}"
            for bad_ct in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data", ""):
                hdrs = {
                    "Host": f"reload-probe.localhost:{px_port}",
                    "Origin": local_origin,
                    "Sec-Fetch-Site": "same-origin",
                }
                if bad_ct:
                    hdrs["Content-Type"] = bad_ct
                c_415, _, _ = await self._raw_http(px_port, "POST", "/api/v2/inbox/send", hdrs, b"{}")
                self.assertEqual(c_415, 415, f"Expected 415 on proxy for ct={bad_ct!r}, got {c_415}")
            self.assertEqual(received, [])

            # 3. Valid *.localhost same-origin JSON POST, DELETE, and PO binary upload routes -> 200!
            c_json, _, _ = await self._raw_http(
                px_port,
                "POST",
                "/api/v2/inbox/send",
                {
                    "Host": f"reload-probe.localhost:{px_port}",
                    "Origin": local_origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                },
                b'{"ok":true}',
            )
            self.assertEqual(c_json, 200)
            c_del, _, _ = await self._raw_http(
                px_port,
                "DELETE",
                "/api/projects/demo/marks/m1",
                {
                    "Host": f"reload-probe.localhost:{px_port}",
                    "Origin": local_origin,
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            self.assertEqual(c_del, 200)
            c_img, _, _ = await self._raw_http(
                px_port,
                "PUT",
                "/api/projects/demo/marks/m1/image",
                {
                    "Host": f"reload-probe.localhost:{px_port}",
                    "Origin": local_origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "image/png",
                },
                b"\x89PNG\r\n",
            )
            self.assertEqual(c_img, 200)
            c_media, _, _ = await self._raw_http(
                px_port,
                "POST",
                "/api/v2/media",
                {
                    "Host": f"reload-probe.localhost:{px_port}",
                    "Origin": local_origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "video/mp4",
                },
                b"\x00\x00\x00\x18ftyp",
            )
            self.assertEqual(c_media, 200)
            # Upload route still rejects text/plain (CORS-safelisted simple type) -> 415!
            c_img_bad, _, _ = await self._raw_http(
                px_port,
                "PUT",
                "/api/projects/demo/marks/m1/image",
                {
                    "Host": f"reload-probe.localhost:{px_port}",
                    "Origin": local_origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "text/plain",
                },
                b"not-an-image",
            )
            self.assertEqual(c_img_bad, 415)
            self.assertEqual(len(received), 4)
        finally:
            px.server.close()
            await px.server.wait_closed()
            up_srv.close()
            await up_srv.wait_closed()

    async def test_real_headless_chrome_local_page_cross_origin_attack_before_and_after(self) -> None:
        """Optional external headless Chrome check when FLEET_QUIET_BROWSER_MJS and historical commit are available."""
        node_bin = shutil.which("node")
        if not node_bin or not QUIET_BROWSER_MJS or not QUIET_BROWSER_MJS.is_file() or not _has_git_commit(PRE_FIX_COMMIT):
            self.skipTest("FLEET_QUIET_BROWSER_MJS or historical baseline commit unavailable")

        # Serve a malicious local page (simulating an untrusted local app on another localhost port)
        attack_html = b"""<!doctype html>
<html><body><script>
window.__runAttack = async (targetBase) => {
  const results = {};
  try {
    const r1 = await fetch(targetBase + "/api/sessions/x/send", {
      method: "POST",
      mode: "no-cors",
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify({ message: "pwned-by-local-page-nocors", sender: "owner" }),
    });
    results.nocors = { ok: true, type: r1.type, status: r1.status };
  } catch (e) {
    results.nocors = { ok: false, err: String(e) };
  }
  try {
    const r2 = await fetch(targetBase + "/api/sessions/x/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: "pwned-by-local-page-json", sender: "owner" }),
    });
    results.json = { ok: true, status: r2.status };
  } catch (e) {
    results.json = { ok: false, err: String(e) };
  }
  return results;
};
</script></body></html>"""

        async def _attacker_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await asyncio.wait_for(reader.readline(), timeout=3.0)
                while True:
                    line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                    if not line or line in (b"\r\n", b"\n"):
                        break
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {len(attack_html)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                    + attack_html
                )
                await writer.drain()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        attacker_srv = await asyncio.start_server(_attacker_handler, "127.0.0.1", 0)
        attacker_port = int(attacker_srv.sockets[0].getsockname()[1])
        self.assertNotEqual(attacker_port, self.port)

        with tempfile.TemporaryDirectory(prefix="fleet-chrome-csrf-") as td:
            td_path = Path(td)
            old_proc, old_port, old_sends_file = _start_pre_fix_fleet_server_subprocess(
                state_dir=Path(self._tmp.name),
                tmp_dir=td_path,
            )
            script = td_path / "run_attack.mjs"
            script.write_text(
                f"""
import {{ pathToFileURL }} from "node:url";
const {{ chromium }} = await import(pathToFileURL({json.dumps(str(QUIET_BROWSER_MJS))}).href);

const attackerUrl = process.argv[2];
const oldFleetUrl = process.argv[3];
const newFleetUrl = process.argv[4];

const browser = await chromium.launch({{ headless: true }});
try {{
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(attackerUrl, {{ waitUntil: "domcontentloaded", timeout: 15000 }});
  const beforeRes = await page.evaluate((u) => window.__runAttack(u), oldFleetUrl);
  const afterRes = await page.evaluate((u) => window.__runAttack(u), newFleetUrl);
  await page.waitForTimeout(250);
  console.log(JSON.stringify({{ beforeRes, afterRes }}));
}} finally {{
  await browser.close();
}}
""",
                encoding="utf-8",
            )
            try:
                self.sends.clear()
                proc = await asyncio.create_subprocess_exec(
                    node_bin,
                    str(script),
                    f"http://127.0.0.1:{attacker_port}/attack.html",
                    f"http://127.0.0.1:{old_port}",
                    f"http://127.0.0.1:{self.port}",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=30.0)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"quiet-browser attack harness failed (rc={proc.returncode}):\nSTDOUT:\n{out_b.decode()}\nSTDERR:\n{err_b.decode()}",
                )
                res = json.loads(out_b.decode("utf-8").strip().splitlines()[-1])

                # BEFORE fix (commit 8d37736): real Chrome's no-cors text/plain POST actually injected into /send!
                old_lines = (
                    [json.loads(ln) for ln in old_sends_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    if old_sends_file.exists()
                    else []
                )
                self.assertGreaterEqual(
                    len(old_lines),
                    1,
                    f"Expected pre-fix 8d37736 to record real Chrome no-cors text/plain attack, got {old_lines!r} ({res!r})",
                )
                self.assertEqual(old_lines[0]["message"], "pwned-by-local-page-nocors")

                # AFTER fix (current FleetHTTPServer): ZERO sends recorded from BOTH no-cors text/plain AND JSON fetch!
                self.assertEqual(
                    self.sends,
                    [],
                    f"Fixed FleetHTTPServer MUST record 0 sends from cross-origin local Chrome page, got {self.sends!r} ({res!r})",
                )
                self.assertFalse(res["afterRes"]["json"]["ok"], "Cross-origin JSON fetch must be blocked by CORS/403")
            finally:
                old_proc.terminate()
                try:
                    old_proc.wait(timeout=4.0)
                except subprocess.TimeoutExpired:
                    old_proc.kill()
                    old_proc.wait(timeout=2.0)
                for p in (old_proc.stdout, old_proc.stderr):
                    if p is not None:
                        p.close()
                attacker_srv.close()
                await attacker_srv.wait_closed()


if __name__ == "__main__":
    unittest.main()
