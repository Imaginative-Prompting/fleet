"""Test 64: Codex app-server Unix WebSocket JSON-RPC thread interruption."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import base64
import hashlib
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from fleetd.codex_rpc import interrupt_codex_threads


def _ws_read_frame(conn: socket.socket) -> dict:
    def _exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            c = conn.recv(n - len(buf))
            if not c:
                raise EOFError()
            buf.extend(c)
        return bytes(buf)

    b1, b2 = _exact(2)
    masked = (b2 & 0x80) != 0
    ln = b2 & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", _exact(2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", _exact(8))[0]
    mask = _exact(4) if masked else b""
    payload = _exact(ln)
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return json.loads(payload.decode("utf-8"))


def _ws_send_frame(conn: socket.socket, obj: dict) -> None:
    data = json.dumps(obj).encode("utf-8")
    hdr = bytearray([0x81])
    if len(data) < 126:
        hdr.append(len(data))
    else:
        hdr.append(126)
        hdr.extend(struct.pack("!H", len(data)))
    conn.sendall(bytes(hdr) + data)


class TestCodexRpc(unittest.TestCase):
    def test_interrupts_only_target_and_same_cwd_subagents(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            run_dir = tdir / "demo-run" / "codex"
            other_dir = tdir / "demo-workspace"
            run_dir.mkdir(parents=True)
            other_dir.mkdir(parents=True)
            sock_path = tdir / "codex.sock"

            threads = {
                "t-main": {"id": "t-main", "cwd": str(run_dir), "status": {"type": "active"}, "turns": [{"id": "turn-1", "status": "inProgress"}]},
                "t-sub": {"id": "t-sub", "cwd": str(run_dir), "status": {"type": "active"}, "turns": [{"id": "turn-2", "status": "inProgress"}]},
                "t-other": {"id": "t-other", "cwd": str(other_dir), "status": {"type": "active"}, "turns": [{"id": "turn-3", "status": "inProgress"}]},
            }
            interrupted_log: list[tuple[str, str]] = []

            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(2)

            def _serve() -> None:
                conn, _ = srv.accept()
                try:
                    raw = b""
                    while b"\r\n\r\n" not in raw:
                        raw += conn.recv(4096)
                    key = ""
                    for ln in raw.decode("latin-1").splitlines():
                        if ln.lower().startswith("sec-websocket-key:"):
                            key = ln.split(":", 1)[1].strip()
                    accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                    conn.sendall(
                        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
                    )
                    while True:
                        msg = _ws_read_frame(conn)
                        m = msg.get("method")
                        cid = msg.get("id")
                        if m == "initialize":
                            _ws_send_frame(conn, {"jsonrpc": "2.0", "id": cid, "result": {"ok": True}})
                        elif m == "thread/loaded/list":
                            _ws_send_frame(conn, {"jsonrpc": "2.0", "id": cid, "result": {"data": list(threads.keys())}})
                        elif m == "thread/read":
                            tid = msg["params"]["threadId"]
                            _ws_send_frame(conn, {"jsonrpc": "2.0", "id": cid, "result": {"thread": threads[tid]}})
                        elif m == "turn/interrupt":
                            p = msg["params"]
                            interrupted_log.append((p["threadId"], p["turnId"]))
                            threads[p["threadId"]]["status"] = {"type": "idle"}
                            _ws_send_frame(conn, {"jsonrpc": "2.0", "id": cid, "result": {}})
                except EOFError:
                    pass
                finally:
                    conn.close()

            th = threading.Thread(target=_serve, daemon=True)
            th.start()
            try:
                res = interrupt_codex_threads(
                    thread_ids=["t-main"],
                    cwd=str(run_dir),
                    include_subagents_in_cwd=True,
                    socket_path=sock_path,
                )
                self.assertTrue(res["ok"])
                self.assertEqual(set(interrupted_log), {("t-main", "turn-1"), ("t-sub", "turn-2")})
                self.assertEqual(threads["t-other"]["status"]["type"], "active")
            finally:
                srv.close()
                th.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
