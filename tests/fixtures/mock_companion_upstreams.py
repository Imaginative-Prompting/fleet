"""Self-contained pure-stdlib local upstream fixture servers for LocalAppProxy guard tests.

Models two strict local-origin companion web apps without depending on any external repos:
1. StrictOriginMarksServer: enforces local-origin checks (`http://localhost:<port>`,
   `http://127.0.0.1:<port>`, or `http://*.localhost:<port>`), serves file-backed
   `POST /api/projects/<id>/marks` (404 for unknown project, 201 for known project)
   and `DELETE /api/projects/<id>/marks/<mark_id>` (200).
2. StrictOriginNotesServer: enforces strict `http://localhost:<port>` /
   `http://127.0.0.1:<port>` Origin checks, serves file-backed `POST /api/notes`
   (400 for unknown project/entry, 200 for valid project/entry).
3. UntranslatedOriginProxy: forwards `Origin` verbatim without rewriting to the
   upstream origin, providing a direct self-contained contrast against
   `LocalAppProxy`'s "verify, then translate" behavior even in single-commit repos.
"""
from __future__ import annotations

import asyncio
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any


async def _read_http_request(
    reader: asyncio.StreamReader,
) -> tuple[str, str, dict[str, str], bytes] | None:
    req_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
    if not req_line:
        return None
    parts = req_line.decode("latin-1").strip().split(" ", 2)
    if len(parts) < 2:
        return None
    method, target = parts[0].upper(), parts[1]
    headers: dict[str, str] = {}
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=5.0)
        if not line or line in (b"\r\n", b"\n"):
            break
        if b":" in line:
            k, v = line.decode("latin-1").split(":", 1)
            headers[k.strip().lower()] = v.strip()
    cl = int(headers.get("content-length") or 0)
    body = await asyncio.wait_for(reader.readexactly(cl), timeout=5.0) if cl > 0 else b""
    return method, target, headers, body


def _write_json_response(writer: asyncio.StreamWriter, status: int, payload: Any) -> None:
    reason = {200: "OK", 201: "Created", 400: "Bad Request", 403: "Forbidden", 404: "Not Found"}.get(status, "Error")
    raw = json.dumps(payload).encode("utf-8")
    hdr = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(raw)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("latin-1")
    writer.write(hdr + raw)


def _origin_matches_local(origin: str, port: int, *, allow_sub_localhost: bool) -> bool:
    if not origin:
        return True
    p = urllib.parse.urlparse(origin)
    if p.scheme != "http":
        return False
    host = (p.hostname or "").lower()
    oport = p.port
    if oport != port:
        return False
    if host in ("localhost", "127.0.0.1"):
        return True
    if allow_sub_localhost and host.endswith(".localhost") and len(host) > len(".localhost"):
        return True
    return False


class StrictOriginMarksServer:
    """File-backed marks upstream that requires a matching local Origin on writes."""

    def __init__(self, workspace_dir: Path) -> None:
        self.workspace_dir = workspace_dir
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self._seq = 0

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        assert self.server.sockets
        self.port = int(self.server.sockets[0].getsockname()[1])
        return self.port

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await _read_http_request(reader)
            if req is None:
                return
            method, target, headers, body = req
            path = urllib.parse.urlsplit(target).path
            if method not in ("GET", "HEAD", "OPTIONS"):
                origin = headers.get("origin", "")
                if not _origin_matches_local(origin, self.port, allow_sub_localhost=True):
                    _write_json_response(writer, 403, {"error": "Origin rejected by upstream"})
                    await writer.drain()
                    return

            m_post = re.fullmatch(r"/api/projects/([^/]+)/marks", path)
            m_del = re.fullmatch(r"/api/projects/([^/]+)/marks/([^/]+)", path)
            if method == "POST" and m_post:
                proj_id = urllib.parse.unquote(m_post.group(1))
                proj_dir = self.workspace_dir / ".overview" / "projects" / proj_id
                if not proj_dir.is_dir():
                    _write_json_response(writer, 404, {"error": f"Unknown project: {proj_id}"})
                    await writer.drain()
                    return
                data = json.loads(body.decode("utf-8") or "{}")
                self._seq += 1
                mark_id = f"mark-{self._seq}"
                marks_file = proj_dir / "marks.json"
                store = json.loads(marks_file.read_text(encoding="utf-8")) if marks_file.exists() else {"marks": []}
                entry = {"id": mark_id, **data}
                store.setdefault("marks", []).append(entry)
                marks_file.write_text(json.dumps(store, indent=2), encoding="utf-8")
                _write_json_response(writer, 201, entry)
                await writer.drain()
                return

            if method == "DELETE" and m_del:
                proj_id = urllib.parse.unquote(m_del.group(1))
                mark_id = urllib.parse.unquote(m_del.group(2))
                proj_dir = self.workspace_dir / ".overview" / "projects" / proj_id
                marks_file = proj_dir / "marks.json"
                if not marks_file.exists():
                    _write_json_response(writer, 404, {"error": "Not found"})
                    await writer.drain()
                    return
                store = json.loads(marks_file.read_text(encoding="utf-8"))
                before = len(store.get("marks") or [])
                store["marks"] = [m for m in (store.get("marks") or []) if m.get("id") != mark_id]
                if len(store["marks"]) == before:
                    _write_json_response(writer, 404, {"error": "Not found"})
                    await writer.drain()
                    return
                marks_file.write_text(json.dumps(store, indent=2), encoding="utf-8")
                _write_json_response(writer, 200, {"ok": True, "id": mark_id})
                await writer.drain()
                return

            _write_json_response(writer, 404, {"error": "Not found"})
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class StrictOriginNotesServer:
    """File-backed notes upstream that requires exact `localhost:<port>` / `127.0.0.1:<port>` Origin on writes."""

    def __init__(self, content_root: Path) -> None:
        self.content_root = content_root
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        assert self.server.sockets
        self.port = int(self.server.sockets[0].getsockname()[1])
        return self.port

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await _read_http_request(reader)
            if req is None:
                return
            method, target, headers, body = req
            path = urllib.parse.urlsplit(target).path
            if method not in ("GET", "HEAD", "OPTIONS"):
                origin = headers.get("origin", "")
                if not _origin_matches_local(origin, self.port, allow_sub_localhost=False):
                    _write_json_response(writer, 403, {"error": "Origin rejected by upstream"})
                    await writer.drain()
                    return

            if method == "POST" and path == "/api/notes":
                data = json.loads(body.decode("utf-8") or "{}")
                project = str(data.get("project") or "").strip()
                entry = str(data.get("entry") or "").strip()
                text = str(data.get("text") or "").strip()
                proj_dir = self.content_root / "content" / project
                if not project or not entry or not text or not proj_dir.is_dir():
                    _write_json_response(writer, 400, {"error": "Invalid project or entry"})
                    await writer.drain()
                    return
                notes_dir = proj_dir / "notes"
                notes_dir.mkdir(parents=True, exist_ok=True)
                note_file = notes_dir / f"{entry}.json"
                store = json.loads(note_file.read_text(encoding="utf-8")) if note_file.exists() else {"notes": []}
                note_rec = {"project": project, "entry": entry, "text": text}
                store.setdefault("notes", []).append(note_rec)
                note_file.write_text(json.dumps(store, indent=2), encoding="utf-8")
                _write_json_response(writer, 200, note_rec)
                await writer.drain()
                return

            _write_json_response(writer, 404, {"error": "Not found"})
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class UntranslatedOriginProxy:
    """Minimal forwarding proxy that forwards `Origin` unchanged (no translation) for direct 403 contrast."""

    def __init__(self, upstream_port: int) -> None:
        self.upstream_port = upstream_port
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        assert self.server.sockets
        self.port = int(self.server.sockets[0].getsockname()[1])
        return self.port

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await _read_http_request(reader)
            if req is None:
                return
            method, target, headers, body = req
            up_r, up_w = await asyncio.open_connection("127.0.0.1", self.upstream_port)
            try:
                lines = [f"{method} {target} HTTP/1.1", f"Host: 127.0.0.1:{self.upstream_port}"]
                for k, v in headers.items():
                    if k in ("host", "connection", "content-length"):
                        continue
                    lines.append(f"{k}: {v}")
                if body:
                    lines.append(f"Content-Length: {len(body)}")
                lines.append("Connection: close")
                up_w.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
                await up_w.drain()
                resp = await asyncio.wait_for(up_r.read(), timeout=5.0)
                writer.write(resp)
                await writer.drain()
            finally:
                up_w.close()
                try:
                    await up_w.wait_closed()
                except Exception:
                    pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
