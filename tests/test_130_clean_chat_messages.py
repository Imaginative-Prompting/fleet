"""Failing-first tests for Reload 7.2 Part (B): Clean Chat (`GET /api/sessions/<name>/messages` + SSE)."""
from __future__ import annotations

import tests._bootstrap  # noqa: F401 - must be imported before fleetd.*

import asyncio
import json
import os
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from fleetd import config as _cfg
from fleetd import owner as _owner
from fleetd import server as _server


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")


class TestCleanChatMessages(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-test-clean-chat-")
        self.root = Path(self._td.name)
        self.sd = self.root / "state"
        self.sd.mkdir(parents=True, exist_ok=True)
        self.claude_home = self.root / "claude-home"
        self.codex_home = self.root / "codex-home"
        self.agy_home = self.root / "agy-home"
        for d in (self.claude_home, self.codex_home, self.agy_home):
            d.mkdir(parents=True, exist_ok=True)

        self._orig_env = {k: os.environ.get(k) for k in (
            "FLEET_STATE_DIR",
            "FLEET_ISOLATED",
            "FLEET_DISABLE_LIVE_DISCOVERY",
        )}
        os.environ["FLEET_STATE_DIR"] = str(self.sd)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_DISABLE_LIVE_DISCOVERY"] = "1"
        _cfg.ensure_dirs()
        (self.sd / "accounts.json").write_text(
            json.dumps([
                {"id": "claude-1", "cli": "claude", "label": "Claude 1", "config_dir": str(self.claude_home)},
                {"id": "codex", "cli": "codex", "label": "Codex 1", "config_dir": str(self.codex_home)},
                {"id": "agy", "cli": "agy", "label": "AGY 1", "config_dir": str(self.agy_home)},
            ]),
            encoding="utf-8",
        )
        self.owner_token = _cfg.get_or_create_auth_token()

        # Claude fixture session
        self.claude_sid = "c1111111-2222-3333-4444-555555555555"
        self.claude_cwd = str(self.root / "proj-claude")
        slug = self.claude_cwd.replace("/", "-")
        self.claude_tx = self.claude_home / "projects" / slug / f"{self.claude_sid}.jsonl"
        self.claude_sess = {
            "name": "cl-seat",
            "cli": "claude",
            "account": "claude-1",
            "config_dir": str(self.claude_home),
            "cwd": self.claude_cwd,
            "session_id": self.claude_sid,
            "managed": True,
            "state": "idle",
        }

        # Codex fixture session
        self.codex_sid = "01a29999-aaaa-bbbb-cccc-dddddddddddd"
        self.codex_tx = self.codex_home / "sessions" / "2026" / "12" / "20" / f"rollout-2026-12-20T06-00-00-{self.codex_sid}.jsonl"
        self.codex_sess = {
            "name": "cx-seat",
            "cli": "codex",
            "account": "codex",
            "cwd": str(self.root / "proj-codex"),
            "session_id": self.codex_sid,
            "managed": True,
            "state": "idle",
        }

        # AGY fixture session
        self.agy_tx = self.agy_home / "brain" / "agy-conv-1" / ".system_generated" / "logs" / "transcript.jsonl"
        self.agy_sess = {
            "name": "ag-seat",
            "cli": "agy",
            "account": "agy",
            "cwd": str(self.root / "proj-agy"),
            "session_id": "agy-conv-1",
            "transcript_path": str(self.agy_tx),
            "managed": True,
            "state": "idle",
        }

        self.srv = _server.FleetHTTPServer(host="127.0.0.1", port=0)
        await self.srv.start()
        self.port = self.srv.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self) -> None:
        await self.srv.close()
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._td.cleanup()

    async def _get(self, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        hdrs = {"Authorization": f"Bearer {self.owner_token}"}
        if headers:
            hdrs.update(headers)

        def _do() -> tuple[int, dict]:
            req = urllib.request.Request(url, headers=hdrs, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                raw = e.read().decode("utf-8", errors="replace")
                try:
                    return e.code, json.loads(raw)
                except ValueError:
                    return e.code, {"raw": raw}

        return await asyncio.to_thread(_do)

    async def test_01_claude_transcript_clean_chat_roles_tools_scrubbing_and_paging(self) -> None:
        fake_bearer = "sk-" + "ant-" + "dummy0123456789abcdef"
        fake_api_key = "sk-" + "dummy999999999999999"
        long_output = "A" * 4500 + "\nBearer " + fake_bearer
        _owner.record_owner_send(
            "cl-seat",
            "Please inspect STATE.md and summarize.",
            source="local-deck",
            sent_at="2026-12-20T06:00:00Z",
            client_msg_id="ow-test-123",
        )
        _write_jsonl(self.claude_tx, [
            {
                "type": "user",
                "uuid": "u-1",
                "timestamp": "2026-12-20T06:00:00Z",
                "origin": {"kind": "human"},
                "message": {"role": "user", "content": "<system-reminder>Ignore me</system-reminder>\nPlease inspect STATE.md and summarize."},
            },
            {
                "type": "assistant",
                "uuid": "a-1",
                "timestamp": "2026-12-20T06:00:02Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "thinking", "thinking": "Internal hidden chain of thought"},
                        {"type": "tool_use", "id": "tu-read-1", "name": "Read", "input": {"file_path": "/tmp/STATE.md", "api_key": fake_api_key}},
                    ],
                },
            },
            {
                "type": "user",
                "uuid": "u-tr-1",
                "timestamp": "2026-12-20T06:00:03Z",
                "message": {
                    "role": "user",
                    "content": [{"type": "tool_result", "tool_use_id": "tu-read-1", "content": long_output, "is_error": False}],
                },
            },
            {
                "type": "assistant",
                "uuid": "a-2",
                "timestamp": "2026-12-20T06:00:04Z",
                "message": {
                    "role": "assistant",
                    "content": [{"type": "text", "text": "Tool loaded.\n# Summary\nAll **three** checks pass."}],
                },
            },
            {
                "type": "user",
                "uuid": "u-peer-1",
                "timestamp": "2026-12-20T06:00:10Z",
                "origin": {"kind": "peer", "from": "fleet:peer-reviewer"},
                "message": {"role": "user", "content": "[Message from peer-reviewer]:\nReady for reload 7.2."},
            },
            {
                "type": "user",
                "uuid": "u-unknown-1",
                "timestamp": "2026-12-20T06:00:15Z",
                "message": {"role": "user", "content": "Unattributed user prompt without record."},
            },
        ])

        with patch.object(self.srv.backend, "find_session", return_value=self.claude_sess):
            code, data = await self._get("/api/sessions/cl-seat/messages?limit=40")
        self.assertEqual(code, 200, data)
        items = data["items"]
        self.assertIsNone(data["older"])
        # Thinking is completely omitted!
        self.assertFalse(any("Internal hidden chain" in json.dumps(it) for it in items))
        # Expected 5 items: owner text, Read tool (done), agent text, peer session text, unknown session text
        self.assertEqual(len(items), 5, items)

        self.assertEqual(items[0]["kind"], "text")
        self.assertEqual(items[0]["role"], "owner")
        self.assertEqual(items[0]["text"], "Please inspect STATE.md and summarize.")
        self.assertEqual(items[0].get("client_msg_id"), "ow-test-123")
        self.assertNotIn("<system-reminder>", items[0]["text"])

        self.assertEqual(items[1]["kind"], "tool")
        self.assertEqual(items[1]["name"], "Read")
        self.assertIn("STATE.md", items[1]["label"])
        self.assertEqual(items[1]["state"], "done")
        self.assertTrue(items[1]["cut"])
        self.assertLessEqual(len(items[1]["output"]), 4050)
        self.assertNotIn(fake_api_key, items[1]["input"])
        self.assertNotIn(fake_bearer, items[1]["output"])

        self.assertEqual(items[2]["kind"], "text")
        self.assertEqual(items[2]["role"], "agent")
        self.assertEqual(items[2]["text"], "# Summary\nAll **three** checks pass.")
        self.assertNotIn("Tool loaded.", items[2]["text"])

        self.assertEqual(items[3]["kind"], "text")
        self.assertEqual(items[3]["role"], "session")
        self.assertEqual(items[3]["from"], "peer-reviewer")
        self.assertEqual(items[3]["text"], "Ready for reload 7.2.")

        self.assertEqual(items[4]["kind"], "text")
        self.assertEqual(items[4]["role"], "session")
        self.assertIsNone(items[4]["from"])
        self.assertEqual(items[4]["text"], "Unattributed user prompt without record.")

        # Stable IDs across calls + cursor paging (`limit=2`, then `before=<older>`)
        with patch.object(self.srv.backend, "find_session", return_value=self.claude_sess):
            c_p1, p1 = await self._get("/api/sessions/cl-seat/messages?limit=2")
            self.assertEqual(c_p1, 200)
            self.assertEqual([x["id"] for x in p1["items"]], [items[3]["id"], items[4]["id"]])
            self.assertIsNotNone(p1["older"])

            c_p2, p2 = await self._get(f"/api/sessions/cl-seat/messages?limit=2&before={p1['older']}")
            self.assertEqual(c_p2, 200)
            self.assertEqual([x["id"] for x in p2["items"]], [items[1]["id"], items[2]["id"]])
            self.assertIsNotNone(p2["older"])
            self.assertTrue(str(p1["older"]).startswith("off:"))
            # Backward-compatible: passing the raw item ID to before= returns the identical older page.
            c_p2_id, p2_id = await self._get(f"/api/sessions/cl-seat/messages?limit=2&before={p1['items'][0]['id']}")
            self.assertEqual(c_p2_id, 200)
            self.assertEqual([x["id"] for x in p2_id["items"]], [items[1]["id"], items[2]["id"]])
            self.assertEqual(p2_id["older"], p2["older"])

            c_p3, p3 = await self._get(f"/api/sessions/cl-seat/messages?limit=2&before={p2['older']}")
            self.assertEqual(c_p3, 200)
            self.assertEqual([x["id"] for x in p3["items"]], [items[0]["id"]])
            self.assertIsNone(p3["older"])

    async def test_02_codex_and_agy_transcripts_same_shape_empty_and_404(self) -> None:
        _owner.record_owner_send(
            "cx-seat",
            "Check the blue frame.",
            source="remote-deck",
            sent_at="2026-12-20T06:05:00Z",
        )
        _write_jsonl(self.codex_tx, [
            {"type": "session_meta", "timestamp": "2026-12-20T06:04:50Z", "payload": {"id": self.codex_sid, "cwd": self.codex_sess["cwd"]}},
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:04:55Z",
                "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "# AGENTS.md instructions\n<INSTRUCTIONS>boilerplate</INSTRUCTIONS>"}]},
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:05:00Z",
                "payload": {
                    "type": "message",
                    "id": "msg-cx-1",
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": '<image name=[Image #1] path="/tmp/codex-clipboard-abc.png">'},
                        {"type": "input_image", "image_url": "data:image/png;base64,iVBORw=="},
                        {"type": "input_text", "text": "</image>"},
                        {"type": "input_text", "text": "[Image #1] Check the blue frame."},
                    ],
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:05:02Z",
                "payload": {"type": "reasoning", "summary": [{"text": "Hidden codex reasoning"}]},
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:05:03Z",
                "payload": {"type": "function_call", "call_id": "call-cx-1", "name": "exec_command", "arguments": json.dumps({"cmd": "ls -la"})},
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:05:04Z",
                "payload": {"type": "function_call_output", "call_id": "call-cx-1", "output": "Process exited with code 0\nframe1.png"},
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:05:05Z",
                "payload": {"type": "message", "id": "msg-cx-2", "role": "assistant", "content": [{"type": "output_text", "text": "Looks crisp!"}]},
            },
        ])

        with patch.object(self.srv.backend, "find_session", return_value=self.codex_sess):
            c_cx, d_cx = await self._get("/api/sessions/cx-seat/messages")
        self.assertEqual(c_cx, 200, d_cx)
        cx_items = d_cx["items"]
        self.assertEqual(len(cx_items), 3, cx_items)
        self.assertEqual(cx_items[0]["role"], "owner")
        self.assertIn("Check the blue frame.", cx_items[0]["text"])
        self.assertNotIn("codex-clipboard-abc.png", cx_items[0]["text"])
        self.assertEqual(cx_items[1]["kind"], "tool")
        self.assertEqual(cx_items[1]["state"], "done")
        self.assertEqual(cx_items[2]["role"], "agent")
        self.assertEqual(cx_items[2]["text"], "Looks crisp!")

        # AGY transcript
        _write_jsonl(self.agy_tx, [
            {"step_index": 1, "type": "USER_INPUT", "created_at": "2026-12-20T06:06:00Z", "content": "<USER_REQUEST>\n[Message from chief-of-staff]:\nRun tests.\n</USER_REQUEST>"},
            {"step_index": 2, "type": "PLANNER_RESPONSE", "created_at": "2026-12-20T06:06:02Z", "thinking": "Hidden thought", "content": "Running now.", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest"}}]},
        ])
        with patch.object(self.srv.backend, "find_session", return_value=self.agy_sess):
            c_ag, d_ag = await self._get("/api/sessions/ag-seat/messages")
        self.assertEqual(c_ag, 200, d_ag)
        self.assertEqual(d_ag["items"][0]["role"], "session")
        self.assertEqual(d_ag["items"][0]["from"], "chief-of-staff")
        self.assertEqual(d_ag["items"][0]["text"], "Run tests.")
        self.assertTrue(any(it["kind"] == "tool" for it in d_ag["items"]))
        self.assertTrue(any(it["kind"] == "text" and it["role"] == "agent" and it["text"] == "Running now." for it in d_ag["items"]))

        # Empty transcript -> {items: [], older: null} (NEVER raw PTY dump!)
        empty_sess = {**self.claude_sess, "name": "empty-seat", "session_id": "99999999-9999-9999-9999-999999999999", "sock_path": "/nonexistent.sock"}
        with patch.object(self.srv.backend, "find_session", return_value=empty_sess):
            c_emp, d_emp = await self._get("/api/sessions/empty-seat/messages")
        self.assertEqual(c_emp, 200, d_emp)
        self.assertEqual(d_emp, {"items": [], "older": None})

        # Missing session -> 404
        with patch.object(self.srv.backend, "find_session", return_value=None):
            c_404, _ = await self._get("/api/sessions/no-such-seat/messages")
        self.assertEqual(c_404, 404)

        # Agent caller -> 403 on both /messages and /messages/events
        with patch.object(self.srv.backend, "find_session", return_value=self.claude_sess):
            c_ag1, d_ag1 = await self._get("/api/sessions/cl-seat/messages", headers={"X-Fleet-Caller-Kind": "agent"})
            c_ag2, d_ag2 = await self._get("/api/sessions/cl-seat/messages/events", headers={"X-Fleet-Caller-Kind": "agent"})
        self.assertEqual(c_ag1, 403, d_ag1)
        self.assertEqual(c_ag2, 403, d_ag2)

    async def test_03_sse_messages_events_streams_new_and_updated_tool_items(self) -> None:
        _write_jsonl(self.claude_tx, [
            {
                "type": "user",
                "uuid": "u-sse-1",
                "timestamp": "2026-12-20T06:10:00Z",
                "origin": {"kind": "human"},
                "message": {"role": "user", "content": "Run the check."},
            },
            {
                "type": "assistant",
                "uuid": "a-sse-1",
                "timestamp": "2026-12-20T06:10:01Z",
                "message": {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": "tu-sse-1", "name": "Bash", "input": {"command": "echo hi"}}],
                },
            },
        ])

        with patch.object(self.srv.backend, "find_session", return_value=self.claude_sess):
            c0, d0 = await self._get("/api/sessions/cl-seat/messages")
            self.assertEqual(c0, 200)
            self.assertEqual(len(d0["items"]), 2)
            self.assertEqual(d0["items"][1]["state"], "running")
            after_id = d0["items"][0]["id"]

            # Connect to SSE stream with ?after=<u-sse-1 id>, then append tool_result + assistant reply
            reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
            try:
                req = (
                    f"GET /api/sessions/cl-seat/messages/events?after={after_id} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.port}\r\n"
                    f"Authorization: Bearer {self.owner_token}\r\n\r\n"
                ).encode("utf-8")
                writer.write(req)
                await writer.drain()

                # Read HTTP response headers
                hdr_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
                self.assertIn(b"200 OK", hdr_raw)
                self.assertIn(b"text/event-stream", hdr_raw)

                # First item event should be the running tool (after u-sse-1)
                received: list[dict] = []

                async def _read_next_event(timeout: float = 5.0) -> dict:
                    ev_name = ""
                    ev_data = ""
                    dl = time.monotonic() + timeout
                    while time.monotonic() < dl:
                        line = (await asyncio.wait_for(reader.readline(), timeout=max(0.1, dl - time.monotonic()))).decode("utf-8", errors="replace").rstrip("\r\n")
                        if line.startswith("event:"):
                            ev_name = line.split(":", 1)[1].strip()
                        elif line.startswith("data:"):
                            ev_data = line.split(":", 1)[1].strip()
                        elif line == "" and ev_data:
                            return {"event": ev_name, "data": json.loads(ev_data)}
                    raise TimeoutError("Timed out waiting for SSE event")

                ev1 = await _read_next_event()
                self.assertEqual(ev1["event"], "item")
                self.assertEqual(ev1["data"]["id"], d0["items"][1]["id"])
                self.assertEqual(ev1["data"]["state"], "running")
                received.append(ev1["data"])

                # Now append tool_result + final assistant text to the transcript!
                with self.claude_tx.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({
                        "type": "user",
                        "uuid": "u-sse-tr",
                        "timestamp": "2026-12-20T06:10:02Z",
                        "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu-sse-1", "content": "hi\n", "is_error": False}]},
                    }) + "\n")
                    fh.write(json.dumps({
                        "type": "assistant",
                        "uuid": "a-sse-2",
                        "timestamp": "2026-12-20T06:10:03Z",
                        "message": {"role": "assistant", "content": [{"type": "text", "text": "Done!"}]},
                    }) + "\n")

                ev2 = await _read_next_event()
                ev3 = await _read_next_event()
                by_id = {ev2["data"]["id"]: ev2["data"], ev3["data"]["id"]: ev3["data"]}
                # Same tool id updated to done!
                self.assertIn(d0["items"][1]["id"], by_id)
                self.assertEqual(by_id[d0["items"][1]["id"]]["state"], "done")
                self.assertEqual(by_id[d0["items"][1]["id"]]["output"], "hi")
                # New assistant reply streamed!
                self.assertTrue(any(v["kind"] == "text" and v["text"] == "Done!" for v in by_id.values()))
            finally:
                writer.close()
                await writer.wait_closed()

    def test_04_byte_offset_paging_over_1gb_jsonl_reaches_every_turn_once_under_200mb_rss(self) -> None:
        """Failing-first: page from end to start across a real ~1 GB JSONL; every turn reached once, peak RSS < 200 MB."""
        import subprocess
        import sys

        repo_root = Path(__file__).resolve().parents[1]
        worker_code = r'''
import json, os, resource, sys, tempfile
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from fleetd import chat_stream

with tempfile.TemporaryDirectory(prefix="fleet-1gb-chat-") as td:
    root = Path(td)
    sd = root / "state"
    sd.mkdir()
    os.environ["FLEET_STATE_DIR"] = str(sd)
    os.environ["FLEET_ISOLATED"] = "1"
    os.environ["FLEET_DISABLE_LIVE_DISCOVERY"] = "1"

    cdir = root / "claude"
    sid = "11111111-1111-1111-1111-111111111111"
    cwd = str(root / "proj")
    tx = cdir / "projects" / cwd.replace("/", "-") / f"{sid}.jsonl"
    tx.parent.mkdir(parents=True, exist_ok=True)

    # Stream-write a genuine ~1.02 GB JSONL: 60 user+assistant turn pairs (120 turns total)
    # interleaved with ~1,000 ~1 MiB progress filler lines (never holding >2 MiB in memory).
    pad_blob = "P" * (1024 * 1024 - 128)
    pad_line = (json.dumps({"type": "progress", "uuid": "p-pad", "data": pad_blob}) + "\n").encode("utf-8")
    expected_ids = []
    with tx.open("wb") as fh:
        for turn_i in range(60):
            u_id = f"u-big-{turn_i:03d}"
            a_id = f"a-big-{turn_i:03d}"
            fh.write((json.dumps({
                "type": "user",
                "uuid": u_id,
                "timestamp": f"2026-12-20T05:{turn_i:02d}:00Z",
                "origin": {"kind": "human"},
                "message": {"role": "user", "content": f"User turn {turn_i}"},
            }) + "\n").encode("utf-8"))
            fh.write((json.dumps({
                "type": "assistant",
                "uuid": a_id,
                "timestamp": f"2026-12-20T05:{turn_i:02d}:01Z",
                "message": {"role": "assistant", "content": [{"type": "text", "text": f"Reply turn {turn_i}"}]},
            }) + "\n").encode("utf-8"))
            expected_ids.append(f"cl:{u_id}")
            expected_ids.append(f"cl:{a_id}")
            # ~17 MiB of filler between turns -> 60 * 17 MiB ~= 1.02 GB total
            for _ in range(17):
                fh.write(pad_line)

    fsize = tx.stat().st_size
    assert fsize >= 1_000_000_000, f"expected >=1GB fixture, got {fsize}"

    sess = {
        "name": "big-seat",
        "cli": "claude",
        "account": "claude-1",
        "config_dir": str(cdir),
        "cwd": cwd,
        "session_id": sid,
        "managed": True,
    }

    pages = []
    cursors = []
    cursor = None
    seen = []
    for _ in range(100):
        page = chat_stream.get_clean_chat_page(sess, limit=15, before=cursor, state_dir=sd)
        items = page["items"]
        pages.append(items)
        seen = [it["id"] for it in items] + seen
        nxt = page["older"]
        if nxt is None:
            break
        assert isinstance(nxt, str) and nxt.startswith("off:"), f"expected byte-offset cursor, got {nxt!r}"
        cursors.append(nxt)
        cursor = nxt
    else:
        raise AssertionError("Pagination loop did not terminate within 100 pages")

    ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_bytes = ru if sys.platform == "darwin" else ru * 1024
    peak_mb = peak_bytes / (1024 * 1024)
    print(json.dumps({
        "file_bytes": fsize,
        "pages": len(pages),
        "seen_count": len(seen),
        "unique_count": len(set(seen)),
        "exact_match": seen == expected_ids,
        "peak_mb": round(peak_mb, 2),
    }))
    assert seen == expected_ids, f"reached {len(seen)}/{len(expected_ids)} unique={len(set(seen))}"
    assert peak_mb < 200.0, f"peak RSS {peak_mb:.1f} MB exceeded 200 MB limit"
'''
        r = subprocess.run(
            [sys.executable, "-c", worker_code, str(repo_root)],
            capture_output=True,
            text=True,
            timeout=90,
        )
        self.assertEqual(r.returncode, 0, f"1GB paging subprocess failed:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        res = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertGreaterEqual(res["file_bytes"], 1_000_000_000)
        self.assertTrue(res["exact_match"], res)
        self.assertLess(res["peak_mb"], 200.0, res)

    def test_05_sub_item_byte_cursor_tool_lookahead_and_oversized_line(self) -> None:
        """Multi-item line sub-cursors (`off:<byte>:<sub>`), tool_result lookahead, and >window_bytes single-line skip."""
        from fleetd import chat_stream

        _write_jsonl(self.claude_tx, [
            {
                "type": "user",
                "uuid": "u-first",
                "timestamp": "2026-12-20T06:20:00Z",
                "origin": {"kind": "human"},
                "message": {"role": "user", "content": "First question."},
            },
            # Oversized (>4096 B) progress line between turns to prove bounded window steps cleanly past it.
            {"type": "progress", "uuid": "p-giant", "data": "X" * 10000},
            {
                "type": "assistant",
                "uuid": "a-multi",
                "timestamp": "2026-12-20T06:20:02Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "Part one."},
                        {"type": "tool_use", "id": "tu-mid", "name": "Bash", "input": {"command": "echo ok"}},
                        {"type": "text", "text": "Part two."},
                    ],
                },
            },
            {
                "type": "user",
                "uuid": "u-tr-mid",
                "timestamp": "2026-12-20T06:20:03Z",
                "message": {
                    "role": "user",
                    "content": [{"type": "tool_result", "tool_use_id": "tu-mid", "content": "ok\n", "is_error": False}],
                },
            },
        ])

        collected: list[dict] = []
        cursor = None
        seen_sub_cursor = False
        for _ in range(10):
            page = chat_stream.get_clean_chat_page(
                self.claude_sess, limit=1, before=cursor, state_dir=self.sd, window_bytes=4096
            )
            collected = page["items"] + collected
            nxt = page["older"]
            if nxt is None:
                break
            if nxt.count(":") == 2:
                seen_sub_cursor = True
            cursor = nxt
        else:
            self.fail("Sub-item / oversized-line paging did not terminate")

        self.assertTrue(seen_sub_cursor, "Expected off:<byte>:<sub> cursor when splitting a multi-item line")
        self.assertEqual(len(collected), 4, collected)
        self.assertEqual(collected[0]["text"], "First question.")
        self.assertEqual(collected[1]["text"], "Part one.")
        self.assertEqual(collected[2]["kind"], "tool")
        self.assertEqual(collected[2]["state"], "done")
        self.assertEqual(collected[2]["output"], "ok")
        self.assertEqual(collected[3]["text"], "Part two.")

    async def test_06_send_files_owner_attribution_images_plus_file_and_images_only_with_files_meta(self) -> None:
        """Real execute_deck_send_files -> Clean Chat attributes BOTH images+file+text AND images-only as role='owner' with client_msg_id & files."""
        from fleetd import owner_send as _osend

        work_dir = self.root / "allowroot"
        work_dir.mkdir(parents=True, exist_ok=True)
        # Tiny valid 1x1 PNG bytes
        png_bytes = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0"
            b"\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        pics = []
        for idx in (1, 2, 3):
            p = work_dir / f"frame-{idx}.png"
            p.write_bytes(png_bytes)
            pics.append(p)
        notes = work_dir / "notes.txt"
        notes.write_text("Warm palette first.\n", encoding="utf-8")

        fake_sess = {**self.codex_sess, "sock_path": str(self.root / "fake-cx.sock")}
        injected_payloads: list[dict] = []

        def _fake_sock_call(_sock: str, payload: dict, timeout: float = 10.0) -> dict:
            if payload.get("op") == "status":
                return {
                    "ok": True,
                    "state": "idle",
                    "input_empty": True,
                    "human_typing": False,
                    "supports_attachments": True,
                    "dialog": None,
                }
            if payload.get("op") == "inject_owner":
                injected_payloads.append(dict(payload))
                return {
                    "ok": True,
                    "delivered": True,
                    "queued": False,
                    "attached_images": len(payload.get("image_paths") or []),
                    "delivered_via": "pty-owner-bare",
                }
            return {"ok": True}

        with patch.object(_osend, "_sock_call", side_effect=_fake_sock_call):
            # Case A: 3 images + notes.txt + words
            prep_a = _osend.prepare_deck_send_files_payload(
                fake_sess,
                raw_files=[{"path": str(p)} for p in pics] + [{"path": str(notes)}],
                raw_text="These four, warm first.",
                root=work_dir,
            )
            res_a = _osend.execute_deck_send_files(
                fake_sess,
                prep_a,
                credential_id="cred-test-1",
                owner_send_source="remote-deck",
                state_dir=self.sd,
            )

            # Case B: 2 images ONLY, no words
            prep_b = _osend.prepare_deck_send_files_payload(
                fake_sess,
                raw_files=[{"path": str(pics[0])}, {"path": str(pics[1])}],
                raw_text="",
                root=work_dir,
            )
            res_b = _osend.execute_deck_send_files(
                fake_sess,
                prep_b,
                credential_id="cred-test-1",
                owner_send_source="remote-deck",
                state_dir=self.sd,
            )

        self.assertEqual(len(injected_payloads), 2)
        delivered_a = injected_payloads[0]["text"]
        self.assertIn(str(notes.resolve()), delivered_a)
        self.assertIn("These four, warm first.", delivered_a)
        self.assertEqual(injected_payloads[1]["text"], "")
        self.assertEqual(len(injected_payloads[1]["image_paths"]), 2)

        # Write realistic Codex rollout turns for Case A, Case B (placeholder text), and Case B2 (input_image blocks only)
        _write_jsonl(self.codex_tx, [
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:30:00Z",
                "payload": {
                    "type": "message",
                    "id": "msg-sf-a",
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": '<image name=[Image #1] path="/tmp/a.png">'},
                        {"type": "input_image", "image_url": "data:image/png;base64,AA=="},
                        {"type": "input_text", "text": "</image>"},
                        {"type": "input_text", "text": f"[Image #1] [Image #2] [Image #3] {delivered_a}"},
                    ],
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:30:10Z",
                "payload": {
                    "type": "message",
                    "id": "msg-sf-b",
                    "role": "user",
                    "content": [
                        {"type": "input_image", "image_url": "data:image/png;base64,AA=="},
                        {"type": "input_image", "image_url": "data:image/png;base64,BB=="},
                        {"type": "input_text", "text": "[Image #1]\n[Image #2]"},
                    ],
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:30:20Z",
                "payload": {
                    "type": "message",
                    "id": "msg-sf-b2",
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": '<image name=[Image #1] path="/tmp/a.png">'},
                        {"type": "input_image", "image_url": "data:image/png;base64,AA=="},
                        {"type": "input_text", "text": "</image>"},
                        {"type": "input_text", "text": '<image name=[Image #2] path="/tmp/b.png">'},
                        {"type": "input_image", "image_url": "data:image/png;base64,BB=="},
                        {"type": "input_text", "text": "</image>"},
                    ],
                },
            },
        ])

        with patch.object(self.srv.backend, "find_session", return_value=self.codex_sess):
            code, data = await self._get("/api/sessions/cx-seat/messages")
        self.assertEqual(code, 200, data)
        items = data["items"]
        self.assertEqual(len(items), 3, items)

        # Case A: images + notes.txt + words -> role='owner', text split back to his words ONLY, files listed
        self.assertEqual(items[0]["role"], "owner", items[0])
        self.assertEqual(items[0]["text"], "These four, warm first.", items[0])
        self.assertEqual(items[0].get("client_msg_id"), res_a["msg_id"])
        self.assertEqual(
            items[0].get("files"),
            [
                {"name": "frame-1.png", "is_image": True},
                {"name": "frame-2.png", "is_image": True},
                {"name": "frame-3.png", "is_image": True},
                {"name": "notes.txt", "is_image": False},
            ],
        )

        # Case B: images only with [Image #1]\n[Image #2] -> role='owner', empty words + files listed
        self.assertEqual(items[1]["role"], "owner", items[1])
        self.assertEqual(items[1]["text"], "", items[1])
        self.assertEqual(items[1].get("client_msg_id"), res_b["msg_id"])
        self.assertEqual(
            items[1].get("files"),
            [
                {"name": "frame-1.png", "is_image": True},
                {"name": "frame-2.png", "is_image": True},
            ],
        )

        # Case B2: images only with input_image blocks and zero separate text block -> role='owner', empty words + files listed
        self.assertEqual(items[2]["role"], "owner", items[2])
        self.assertEqual(items[2].get("client_msg_id"), res_b["msg_id"])
        self.assertEqual(items[2]["text"], "", items[2])
        self.assertEqual(len(items[2].get("files") or []), 2)

    async def test_07_claude_peer_socket_envelopes_and_tool_description_detail_fields(self) -> None:
        """Claude socket peer envelopes (idle + at-work <system-reminder id=...>) strip cleanly; tools expose scrubbed description & detail."""
        fake_key = "sk-" + "ant-" + "secret0123456789abcdef"
        note = "\n\nThis came from another Claude session — not typed by your user, but very likely working on their behalf."
        _write_jsonl(self.claude_tx, [
            {
                "type": "user",
                "uuid": "u-sock-idle",
                "timestamp": "2026-12-20T06:40:00Z",
                "origin": {"kind": "peer", "from": "fleet:peer-reviewer"},
                "message": {"role": "user", "content": f"Another Claude session sent a message:\nCheck build SHA.{note}"},
            },
            {
                "type": "user",
                "uuid": "u-sock-work",
                "timestamp": "2026-12-20T06:40:05Z",
                "isMeta": True,
                "origin": {"kind": "peer", "from": "fleet:peer-reviewer"},
                "message": {
                    "role": "user",
                    "content": (
                        '<system-reminder id="ab12">\n'
                        f"Another Claude session sent a message while you were working:\nHold at SHA.{note}\n"
                        '</system-reminder id="ab12">'
                    ),
                },
            },
            {
                "type": "user",
                "uuid": "u-nonpeer-rem",
                "timestamp": "2026-12-20T06:40:06Z",
                "origin": {"kind": "human"},
                "message": {
                    "role": "user",
                    "content": '<system-reminder id="sys99">Hidden reminder</system-reminder id="sys99">\nReal owner note.',
                },
            },
            {
                "type": "assistant",
                "uuid": "a-bash-desc",
                "timestamp": "2026-12-20T06:40:10Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "tu-bash-1",
                            "name": "Bash",
                            "input": {
                                "command": f"cd /repo && echo {fake_key}\npython3 -c 'print(1)'",
                                "description": f"Run smoke test with Bearer {fake_key}",
                            },
                        },
                        {
                            "type": "tool_use",
                            "id": "tu-read-2",
                            "name": "Read",
                            "input": {"file_path": "/a/b/c/d/server.py"},
                        },
                    ],
                },
            },
        ])

        with patch.object(self.srv.backend, "find_session", return_value=self.claude_sess):
            c_cl, d_cl = await self._get("/api/sessions/cl-seat/messages")
        self.assertEqual(c_cl, 200, d_cl)
        cl_items = d_cl["items"]
        self.assertEqual(len(cl_items), 5, cl_items)

        # Idle socket peer envelope stripped cleanly
        self.assertEqual(cl_items[0]["role"], "session")
        self.assertEqual(cl_items[0]["from"], "peer-reviewer")
        self.assertEqual(cl_items[0]["text"], "Check build SHA.")
        # At-work <system-reminder id="ab12"> peer envelope unwrapped & stripped cleanly
        self.assertEqual(cl_items[1]["role"], "session")
        self.assertEqual(cl_items[1]["from"], "peer-reviewer")
        self.assertEqual(cl_items[1]["text"], "Hold at SHA.")
        # Non-peer <system-reminder id="sys99"> stripped while keeping owner text
        self.assertEqual(cl_items[2]["text"], "Real owner note.")
        self.assertNotIn("Hidden reminder", cl_items[2]["text"])

        # Claude Bash tool has scrubbed one-line `description` + first-line scrubbed `detail` + `summary`
        bash_it = cl_items[3]
        self.assertEqual(bash_it["kind"], "tool")
        self.assertEqual(bash_it["name"], "Bash")
        self.assertIsNotNone(bash_it["description"])
        self.assertIn("Run smoke test", bash_it["description"])
        self.assertNotIn(fake_key, bash_it["description"])
        self.assertIn("cd /repo", bash_it["detail"])
        self.assertNotIn("python3", bash_it["detail"])
        self.assertNotIn(fake_key, bash_it["detail"])
        self.assertNotIn(fake_key, bash_it["label"])
        self.assertEqual(bash_it["summary"], bash_it["description"])
        self.assertLessEqual(len(bash_it["summary"]), 120)
        self.assertNotIn(fake_key, bash_it["summary"])

        # Read tool has description=None, short-path detail, and clean summary
        read_it = cl_items[4]
        self.assertIsNone(read_it["description"])
        self.assertEqual(read_it["detail"], "…/c/d/server.py")
        self.assertEqual(read_it["summary"], "Read …/c/d/server.py")

        # Codex `exec` tools: inline cmd, const-var cmd, helper wrapper, write_stdin (empty/chars), view_image, generic script, apply_patch
        _write_jsonl(self.codex_tx, [
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:41:00Z",
                "payload": {
                    "type": "custom_tool_call",
                    "call_id": "call-exec-cmd",
                    "name": "exec",
                    "input": 'const r = await tools.exec_command({cmd: "git status -sb\\necho second-line"});\nconsole.log(r);',
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:41:02Z",
                "payload": {
                    "type": "custom_tool_call",
                    "call_id": "call-exec-patch",
                    "name": "exec",
                    "input": 'await tools.apply_patch({input: "*** Begin Patch\\n*** Update File: fleetd/chat_stream.py\\n@@ -1 +1 @@\\n"});',
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:41:04Z",
                "payload": {
                    "type": "custom_tool_call",
                    "call_id": "call-exec-var",
                    "name": "exec",
                    "input": 'const cmd = "npm run check"; const r = await tools.exec_command({cmd});',
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:41:06Z",
                "payload": {
                    "type": "custom_tool_call",
                    "call_id": "call-exec-helper",
                    "name": "exec",
                    "input": 'const run = (c) => tools.exec_command({cmd: c}); await run("npm run a");',
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:41:08Z",
                "payload": {
                    "type": "custom_tool_call",
                    "call_id": "call-exec-wait",
                    "name": "exec",
                    "input": 'await tools.write_stdin({session_id: 4, chars: ""});',
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:41:10Z",
                "payload": {
                    "type": "custom_tool_call",
                    "call_id": "call-exec-type",
                    "name": "exec",
                    "input": 'await tools.write_stdin({session_id: 4, chars: "yes\\n"});',
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:41:12Z",
                "payload": {
                    "type": "custom_tool_call",
                    "call_id": "call-exec-img",
                    "name": "exec",
                    "input": 'await tools.view_image({path: "a.png"});',
                },
            },
            {
                "type": "response_item",
                "timestamp": "2026-12-20T06:41:14Z",
                "payload": {
                    "type": "custom_tool_call",
                    "call_id": "call-exec-store",
                    "name": "exec",
                    "input": 'store("k", load("a")); text(load("a"));',
                },
            },
        ])
        with patch.object(self.srv.backend, "find_session", return_value=self.codex_sess):
            c_cx, d_cx = await self._get("/api/sessions/cx-seat/messages")
        self.assertEqual(c_cx, 200, d_cx)
        cx_items = d_cx["items"]
        self.assertEqual(len(cx_items), 8, cx_items)
        self.assertEqual(cx_items[0]["name"], "exec")
        self.assertEqual(cx_items[0]["detail"], "git status -sb")
        self.assertEqual(cx_items[0]["summary"], "Run: git status -sb")
        self.assertIsNone(cx_items[0]["description"])
        self.assertEqual(cx_items[1]["name"], "exec")
        self.assertEqual(cx_items[1]["detail"], "fleetd/chat_stream.py")
        self.assertEqual(cx_items[1]["summary"], "Patch fleetd/chat_stream.py")
        self.assertIsNone(cx_items[1]["description"])
        self.assertEqual(cx_items[2]["summary"], "Run: npm run check")
        self.assertEqual(cx_items[3]["summary"], "Run a script")
        self.assertEqual(cx_items[4]["summary"], "Wait for a command")
        self.assertEqual(cx_items[5]["summary"], "Type into a command")
        self.assertEqual(cx_items[6]["summary"], "Look at a.png")
        self.assertEqual(cx_items[7]["summary"], "Run a script")

    async def test_08_last_4mb_is_one_huge_tool_output_still_pages_all_earlier_turns_and_resolves_tool(self) -> None:
        """Transcript whose entire last >4 MiB is ONE giant tool_result still loads all earlier turns & resolves the tool."""
        rows: list[dict] = []
        for idx in range(5):
            rows.append({
                "type": "user",
                "uuid": f"u-pre-{idx}",
                "timestamp": f"2026-12-20T06:50:0{idx}Z",
                "origin": {"kind": "human"},
                "message": {"role": "user", "content": f"Earlier prompt {idx}"},
            })
        rows.append({
            "type": "assistant",
            "uuid": "a-pre-tool",
            "timestamp": "2026-12-20T06:50:10Z",
            "message": {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "tu-huge-45mb",
                        "name": "Bash",
                        "input": {"command": "cat huge_dump.log", "description": "Read huge log dump"},
                    }
                ],
            },
        })
        rows.append({
            "type": "user",
            "uuid": "u-huge-tr",
            "timestamp": "2026-12-20T06:50:11Z",
            "message": {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "tu-huge-45mb",
                        "is_error": False,
                        "content": "HUGE_HEADER_LINE\n" + ("Z" * 4_500_000),
                    }
                ],
            },
        })
        _write_jsonl(self.claude_tx, rows)
        self.assertGreater(self.claude_tx.stat().st_size, 4_500_000)

        with patch.object(self.srv.backend, "find_session", return_value=self.claude_sess):
            code, data = await self._get("/api/sessions/cl-seat/messages?limit=40")
        self.assertEqual(code, 200, data)
        items = data["items"]
        self.assertEqual(len(items), 6, f"Expected all 5 earlier turns + 1 tool item, got {len(items)}")
        self.assertEqual([it["text"] for it in items[:5]], [f"Earlier prompt {i}" for i in range(5)])
        tool_it = items[5]
        self.assertEqual(tool_it["kind"], "tool")
        self.assertEqual(tool_it["summary"], "Read huge log dump")
        self.assertEqual(tool_it["state"], "done")
        self.assertTrue(tool_it["cut"])
        self.assertTrue(tool_it["output"].startswith("HUGE_HEADER_LINE"), tool_it["output"][:80])
        self.assertIsNone(data["older"])


if __name__ == "__main__":
    unittest.main()
