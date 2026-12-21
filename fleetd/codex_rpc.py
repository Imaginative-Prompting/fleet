"""Pure-stdlib Unix WebSocket JSON-RPC client for the local Codex app-server daemon.

Allows Fleet (`fleet park`, `fleet interrupt`) to cleanly interrupt specific Codex
threads (and subagent threads sharing a parked run's cwd) inside the shared Codex
app-server daemon WITHOUT touching the daemon process or any other project's threads.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import struct
import time
from pathlib import Path
from typing import Any


def find_codex_daemon_socket(*, uid: int | None = None) -> Path | None:
    """Locate the newest active Codex app-server Unix control socket for this user."""
    u = os.getuid() if uid is None else int(uid)
    sock_dir = Path(f"/private/tmp/codex-daemon-{u}")
    if not sock_dir.is_dir():
        return None
    candidates: list[tuple[float, Path]] = []
    for p in sock_dir.iterdir():
        if p.name.endswith(".lock"):
            continue
        try:
            st = p.stat()
            if (st.st_mode & 0o170000) == 0o140000:  # S_IFSOCK
                candidates.append((st.st_mtime, p))
        except OSError:
            continue
    candidates.sort(key=lambda x: x[0], reverse=True)
    for _, p in candidates:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            s.connect(str(p))
            return p
        except OSError:
            continue
        finally:
            try:
                s.close()
            except OSError:
                pass
    return None


class _UnixWebSocket:
    """Minimal RFC 6455 client over AF_UNIX (pure stdlib)."""

    def __init__(self, path: str | Path, timeout: float = 8.0) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(path))
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            "GET / HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self.sock.sendall(req)
        self.buf = bytearray()
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("EOF during Codex app-server WebSocket handshake")
            self.buf.extend(chunk)
        hdr, rest = bytes(self.buf).split(b"\r\n\r\n", 1)
        self.buf = bytearray(rest)
        status_line = hdr.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        if "101" not in status_line:
            raise RuntimeError(f"Codex WebSocket handshake failed: {status_line}")

    def send_json(self, obj: dict[str, Any]) -> None:
        data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        mask = os.urandom(4)
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", n))
        hdr.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes(hdr) + masked)

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("Codex WebSocket closed")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def recv_json(self, timeout: float = 8.0) -> dict[str, Any]:
        self.sock.settimeout(timeout)
        while True:
            b1, b2 = self._read_exact(2)
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            ln = b2 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._read_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(ln)
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 9:  # ping -> pong
                self.sock.sendall(bytes([0x8A, 0x80, 0, 0, 0, 0]))
                continue
            if opcode == 8:
                raise EOFError("Codex WebSocket close frame")
            if opcode in (1, 2):
                parsed = json.loads(payload.decode("utf-8"))
                if isinstance(parsed, dict):
                    return parsed

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def interrupt_codex_threads(
    *,
    thread_ids: list[str] | None = None,
    cwd: str | None = None,
    include_subagents_in_cwd: bool = False,
    socket_path: Path | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Interrupt active turns for matching Codex threads inside the shared app-server daemon."""
    sock_path = socket_path or find_codex_daemon_socket()
    if not sock_path:
        return {"ok": False, "error": "Codex app-server socket not found", "interrupted": []}

    explicit = {str(t).strip() for t in (thread_ids or []) if str(t).strip()}
    norm_cwd = os.path.realpath(cwd) if cwd else None
    if not explicit and not norm_cwd:
        return {"ok": True, "interrupted": [], "checked": 0}

    ws = _UnixWebSocket(sock_path, timeout=timeout)
    req_id = 0

    def _rpc(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        nonlocal req_id
        req_id += 1
        cid = req_id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": cid, "method": method}
        if params is not None:
            msg["params"] = params
        ws.send_json(msg)
        deadline = time.time() + timeout
        while time.time() < deadline:
            obj = ws.recv_json(timeout=max(0.1, deadline - time.time()))
            if obj.get("id") == cid:
                return obj
        raise TimeoutError(f"Timeout waiting for Codex RPC {method}")

    try:
        _rpc("initialize", {"clientInfo": {"name": "fleet-deck", "title": "Fleet Deck", "version": "1.0.0"}})
        ws.send_json({"jsonrpc": "2.0", "method": "initialized"})

        loaded = ((_rpc("thread/loaded/list", {}).get("result") or {}).get("data") or [])
        targets: list[str] = []
        seen: set[str] = set()
        for tid in list(explicit) + list(loaded):
            tid_s = str(tid).strip()
            if not tid_s or tid_s in seen:
                continue
            seen.add(tid_s)
            if tid_s in explicit:
                targets.append(tid_s)
            elif include_subagents_in_cwd and norm_cwd:
                th = (_rpc("thread/read", {"threadId": tid_s, "includeTurns": False}).get("result") or {}).get("thread") or {}
                th_cwd = th.get("cwd") or ""
                if th_cwd and os.path.realpath(th_cwd) == norm_cwd:
                    targets.append(tid_s)

        interrupted: list[dict[str, str]] = []
        for tid in targets:
            th = (_rpc("thread/read", {"threadId": tid, "includeTurns": True}).get("result") or {}).get("thread") or {}
            st = th.get("status")
            turns = th.get("turns") or []
            active_turn_ids = [
                str(tu["id"])
                for tu in turns
                if isinstance(tu, dict)
                and tu.get("id")
                and str(tu.get("status") or "").lower() in ("inprogress", "in_progress", "running", "active", "pending", "queued")
            ]
            if not active_turn_ids and isinstance(st, dict) and str(st.get("type") or "").lower() == "active" and turns:
                last_id = turns[-1].get("id") if isinstance(turns[-1], dict) else None
                if last_id:
                    active_turn_ids.append(str(last_id))
            for turn_id in active_turn_ids:
                ir = _rpc("turn/interrupt", {"threadId": tid, "turnId": turn_id})
                if "result" in ir:
                    interrupted.append({"thread_id": tid, "turn_id": turn_id})
        return {"ok": True, "checked": len(targets), "interrupted": interrupted}
    finally:
        ws.close()
