"""Failing-first tests for Reload 7.2 Part (C): Deck "Send files as you" (/api/fs/list, /api/fs/thumb, /send-files)."""
from __future__ import annotations

import tests._bootstrap  # noqa: F401 - must be imported before fleetd.*

import asyncio
import hashlib
import json
import os
import stat
import struct
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from unittest.mock import patch

from fleetd import config as _cfg
from fleetd import owner_send as _owner_send
from fleetd import server as _server
from fleetd import webauthn as _webauthn


def _make_png(path: Path, rgb: tuple[int, int, int] = (210, 50, 50)) -> None:
    r, g, b = rgb
    raw = (b"\x00" + bytes([r, g, b]) * 24) * 24

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack("!I", len(data)) + ctype + data + struct.pack("!I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack("!IIBBBBB", 24, 24, 8, 2, 0, 0, 0)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw, 6)) + _chunk(b"IEND", b""))


class TestSendFilesAsOwner(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-test-send-files-")
        self.root = Path(self._td.name)
        self.sd = self.root / "state"
        self.sd.mkdir(parents=True, exist_ok=True)
        self.ws_root = self.root / "GitHub"
        self.ws_root.mkdir(parents=True, exist_ok=True)
        self.proj_dir = self.ws_root / "workspace-main" / "proj-beta"
        self.drop_dir = self.proj_dir / "local" / "ref" / "drop-here"
        self.drop_dir.mkdir(parents=True, exist_ok=True)

        self._orig_env = {k: os.environ.get(k) for k in (
            "FLEET_STATE_DIR",
            "FLEET_WORKSPACES_ROOT",
            "FLEET_PRIMARY_WORKSPACE",
            "FLEET_ISOLATED",
            "FLEET_DISABLE_LIVE_DISCOVERY",
        )}
        os.environ["FLEET_STATE_DIR"] = str(self.sd)
        os.environ["FLEET_WORKSPACES_ROOT"] = str(self.ws_root)
        os.environ["FLEET_PRIMARY_WORKSPACE"] = str(self.ws_root / "workspace-main")
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_DISABLE_LIVE_DISCOVERY"] = "1"
        _cfg.ensure_dirs()
        (self.sd / "settings.json").write_text(
            json.dumps({
                "workspaces_root": str(self.ws_root),
                "primary_workspace": str(self.ws_root / "workspace-main"),
            }),
            encoding="utf-8",
        )
        # Seed one registered passkey so Face ID step-up is enforced (fail-closed)
        _webauthn.save_passkeys([
            {
                "id": "cred-owner-faceid-1",
                "label": "iPhone Face ID",
                "rp_id": "127.0.0.1",
                "public_key_pem": "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n",
                "sign_count": 1,
                "created_at": 1700000000.0,
                "last_used_at": 1700000000.0,
            }
        ])
        self.owner_token = _cfg.get_or_create_auth_token()

        self.codex_sess = {
            "name": "studio-codex",
            "cli": "codex",
            "account": "codex",
            "role": "worker",
            "cwd": str(self.proj_dir),
            "managed": True,
            "host_pid": 51001,
            "child_pid": 51002,
            "session_id": "12345678-1234-1234-1234-1234567890ab",
            "model": "gpt-6.3-astra",
            "effort": "persistent",
            "started_at": time.time() - 300.0,
            "state": "idle",
            "sock_path": str(self.sd / "socks" / "studio-codex.sock"),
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

    def _mint_proof_for_action(self, action: str, cred_id: str = "cred-owner-faceid-1") -> str:
        tok = f"proof-{hashlib.sha256((action + cred_id + str(time.time())).encode()).hexdigest()[:24]}"
        with _webauthn._CHALLENGE_LOCK:
            _webauthn._STEPUP_PROOFS[tok] = (time.time() + 120.0, action, cred_id)
        return tok

    async def _req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
        raw_bytes: bool = False,
    ) -> tuple[int, dict | bytes, str]:
        url = f"http://127.0.0.1:{self.port}{path}"
        hdrs = {"Authorization": f"Bearer {self.owner_token}"}
        data: bytes | None = None
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if headers:
            hdrs.update(headers)

        def _do() -> tuple[int, dict | bytes, str]:
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    ctype = resp.headers.get("Content-Type", "")
                    raw = resp.read()
                    if raw_bytes:
                        return resp.status, raw, ctype
                    return resp.status, json.loads(raw.decode("utf-8")), ctype
            except urllib.error.HTTPError as e:
                ctype = e.headers.get("Content-Type", "")
                raw = e.read()
                if raw_bytes:
                    return e.code, raw, ctype
                txt = raw.decode("utf-8", errors="replace")
                try:
                    return e.code, json.loads(txt), ctype
                except ValueError:
                    return e.code, {"raw": txt}, ctype

        return await asyncio.to_thread(_do)

    async def test_01_fs_list_and_thumb_allowlist_default_and_secret_exclusion(self) -> None:
        img = self.drop_dir / "ref-a.png"
        _make_png(img, (220, 40, 40))
        note = self.drop_dir / "notes.txt"
        note.write_text("hello", encoding="utf-8")
        sub = self.drop_dir / "takes"
        sub.mkdir()
        _make_png(sub / "take1.png", (40, 200, 40))
        sub_docs = self.drop_dir / "docs-only"
        sub_docs.mkdir()
        (sub_docs / "spec.txt").write_text("hi", encoding="utf-8")
        # Sensitive / hidden / escaping symlink entries that MUST be omitted from list AND refused directly
        (self.drop_dir / ".env").write_text("SECRET=1\n", encoding="utf-8")
        (self.drop_dir / "private.pem").write_text("KEY", encoding="utf-8")
        vault_dir = self.drop_dir / "vault"
        vault_dir.mkdir()
        (vault_dir / "db.txt").write_text("x", encoding="utf-8")
        outside = self.root / "outside-secret.png"
        _make_png(outside, (1, 2, 3))
        esc_link = self.drop_dir / "escape.png"
        esc_link.symlink_to(outside)

        def _fake_sock(sp, req, timeout=5.0):
            return {"ok": True, "state": "idle", "supports_attachments": True, "bracketed_paste": True}

        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", side_effect=_fake_sock),
        ):
            code, data, _ = await self._req("GET", "/api/fs/list?session=studio-codex")
            self.assertEqual(code, 200, data)
            self.assertEqual(data["path"], str(self.drop_dir.resolve()))
            self.assertTrue(data["is_default"])
            self.assertEqual(data["delivery"], "message")
            self.assertEqual(data["delivery_images"], "message")
            self.assertEqual(data["delivery_files"], "message")
            self.assertEqual(data["limits"], {"max_files": 20, "max_text_chars": 8000})

            names = [e["name"] for e in data["entries"]]
            self.assertIn("takes", names[:2])  # folders first
            self.assertIn("docs-only", names[:2])
            takes_ent = next(e for e in data["entries"] if e["name"] == "takes")
            docs_ent = next(e for e in data["entries"] if e["name"] == "docs-only")
            self.assertTrue(takes_ent["is_image"])
            self.assertIsNone(takes_ent["thumb"])
            self.assertFalse(docs_ent["is_image"])
            self.assertIn("ref-a.png", names)
            self.assertIn("notes.txt", names)
            for forbidden in (".env", "private.pem", "vault", "escape.png"):
                self.assertNotIn(forbidden, names, data["entries"])

            img_ent = next(e for e in data["entries"] if e["name"] == "ref-a.png")
            self.assertIsInstance(img_ent["mtime_ns"], str)
            self.assertTrue(img_ent["is_image"])
            self.assertTrue(str(img_ent["thumb"]).startswith("/api/fs/thumb?path="))

            # Thumbnail endpoint serves valid image bytes
            tc, tbytes, tct = await self._req("GET", img_ent["thumb"], raw_bytes=True)
            self.assertEqual(tc, 200)
            self.assertTrue(tct.startswith("image/"), tct)
            self.assertGreater(len(tbytes), 32)

            # Direct access to escaping symlink, outside dir, vault dir, .env, or agent caller -> 403
            for bad_p in (str(outside), str(esc_link), str(vault_dir), str(self.drop_dir / ".env")):
                q = urllib.parse.quote(bad_p, safe="")
                c_b, _, _ = await self._req("GET", f"/api/fs/list?path={q}")
                self.assertEqual(c_b, 403, bad_p)
                c_t, _, _ = await self._req("GET", f"/api/fs/thumb?path={q}")
                self.assertEqual(c_t, 403, bad_p)

            c_ag, d_ag, _ = await self._req("GET", "/api/fs/list", headers={"X-Fleet-Caller-Kind": "agent"})
            self.assertEqual(c_ag, 403, d_ag)
            self.assertEqual(d_ag.get("reason"), "agent_caller_refused")

    async def test_02_agent_403_first_then_payload_bound_face_id_428_replay_refused_and_0600_audit(self) -> None:
        img = self.drop_dir / "hero.png"
        _make_png(img, (25, 80, 230))
        st = img.stat()
        file_item = {
            "path": str(img.resolve()),
            "size": int(st.st_size),
            "mtime_ns": str(st.st_mtime_ns),
            "kind": "file",
        }
        payload_a = {"files": [file_item], "text": "Use this hero reference.", "delivery": "message"}
        payload_b = {"files": [file_item], "text": "TAMPERED DIFFERENT WORDS", "delivery": "message"}

        inject_calls: list[dict] = []

        def _fake_sock(sp, req, timeout=5.0):
            if req.get("op") == "status":
                return {"ok": True, "state": "idle", "blocked_dialog": None, "human_typing": False, "input_empty": True, "supports_attachments": True, "bracketed_paste": True}
            if req.get("op") == "peek":
                return {"ok": True, "lines": ["› Ask Codex"], "state": "idle"}
            if req.get("op") == "inject_owner":
                inject_calls.append(req)
                return {"ok": True, "delivered": True, "queued": False, "attached_images": len(req.get("image_paths") or []), "delivered_via": "pty-owner-attachments"}
            return {"ok": True}

        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", side_effect=_fake_sock),
        ):
            # 1. Agent caller (even chief-of-staff!) -> 403 BEFORE Face ID (428)
            c_ag, d_ag, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body=payload_a,
                headers={"X-Fleet-Caller-Kind": "agent", "X-Fleet-Sender": "chief-of-staff"},
            )
            self.assertEqual(c_ag, 403, d_ag)
            self.assertEqual(d_ag.get("reason"), "agent_caller_refused")
            self.assertEqual(inject_calls, [])

            # 2. Owner first call without proof -> 428 with payload-bound action
            c_428, d_428, _ = await self._req("POST", "/api/sessions/studio-codex/send-files", body=payload_a)
            self.assertEqual(c_428, 428, d_428)
            self.assertTrue(d_428.get("passkey_required"))
            action_a = str(d_428.get("action") or "")
            self.assertTrue(action_a.startswith("send-files:"), action_a)
            self.assertEqual(len(action_a.split(":", 1)[1]), 64)

            # 3. Proof minted for payload_a REPLAYED against payload_b -> 403 proof_payload_mismatch, 0 delivered!
            proof_for_a = self._mint_proof_for_action(action_a)
            c_mm, d_mm, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body=payload_b,
                headers={"X-Fleet-Passkey-Proof": proof_for_a},
            )
            self.assertEqual(c_mm, 403, d_mm)
            self.assertEqual(d_mm.get("reason"), "proof_payload_mismatch")
            self.assertEqual(inject_calls, [])

            # 4. Proof minted for payload_a with exact payload_a -> 200 delivered bare + 0600 audit with hashed cred id!
            proof_ok = self._mint_proof_for_action(action_a, cred_id="cred-owner-faceid-1")
            c_ok, d_ok, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-as-owner",  # also exercises alias route!
                body=payload_a,
                headers={"X-Fleet-Passkey-Proof": proof_ok},
            )
            self.assertEqual(c_ok, 200, d_ok)
            self.assertTrue(d_ok.get("ok"))
            self.assertEqual(d_ok.get("sent"), 1)
            self.assertEqual(d_ok.get("attached_images"), 1)
            self.assertEqual(d_ok.get("delivery"), "message")
            self.assertEqual(len(inject_calls), 1)
            self.assertEqual(inject_calls[0]["image_paths"], [str(img.resolve())])
            self.assertEqual(inject_calls[0]["text"], "Use this hero reference.")

        audit_file = self.sd / "logs" / "owner-send-audit.jsonl"
        self.assertTrue(audit_file.is_file())
        self.assertEqual(stat.S_IMODE(audit_file.stat().st_mode), 0o600)
        raw_audit = audit_file.read_text(encoding="utf-8")
        self.assertNotIn("cred-owner-faceid-1", raw_audit)  # raw cred id NEVER logged!
        last = json.loads(raw_audit.splitlines()[-1])
        self.assertEqual(last["path"], "deck-send-files")
        self.assertTrue(last["caller"].startswith("passkey:"))
        self.assertEqual(last["attached_files"][0]["sha256"], hashlib.sha256(img.read_bytes()).hexdigest())

    async def test_03_file_changed_returns_409_even_with_preserved_mtime_and_size(self) -> None:
        doc = self.drop_dir / "spec.txt"
        doc.write_text("AAAA1111", encoding="utf-8")
        st0 = doc.stat()
        item = {"path": str(doc.resolve()), "size": int(st0.st_size), "mtime_ns": str(st0.st_mtime_ns), "kind": "file"}
        body = {"files": [item], "text": "Read spec.", "delivery": "message"}

        def _fake_sock(sp, req, timeout=5.0):
            if req.get("op") == "status":
                return {"ok": True, "state": "idle", "blocked_dialog": None, "human_typing": False, "input_empty": True, "supports_attachments": True, "bracketed_paste": True}
            if req.get("op") == "peek":
                return {"ok": True, "lines": ["› Ask Codex"], "state": "idle"}
            raise AssertionError(f"Must not deliver when file changed: {req}")

        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", side_effect=_fake_sock),
        ):
            # Step 1: get 428 action bound to original sha256
            c428, d428, _ = await self._req("POST", "/api/sessions/studio-codex/send-files", body=body)
            self.assertEqual(c428, 428)
            proof = self._mint_proof_for_action(d428["action"])

            # Step 2: overwrite file with SAME size (8 bytes) AND restore exact mtime_ns!
            doc.write_text("BBBB2222", encoding="utf-8")
            os.utime(doc, ns=(st0.st_atime_ns, st0.st_mtime_ns))

            c_ch, d_ch, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body=body,
                headers={"X-Fleet-Passkey-Proof": proof},
            )
            self.assertEqual(c_ch, 409, d_ch)
            self.assertEqual(d_ch.get("reason"), "file_changed")
            self.assertIn(str(doc.resolve()), d_ch.get("changed") or [])

            # Step 3: normal size/mtime change before Face ID also -> 409 file_changed
            doc.write_text("longer content now", encoding="utf-8")
            c_ch2, d_ch2, _ = await self._req("POST", "/api/sessions/studio-codex/send-files", body=body)
            self.assertEqual(c_ch2, 409, d_ch2)
            self.assertEqual(d_ch2.get("reason"), "file_changed")

    async def test_04_delivery_changed_seat_waiting_seat_busy_folder_and_limits(self) -> None:
        img = self.drop_dir / "still.png"
        _make_png(img, (10, 200, 120))
        st = img.stat()
        f_item = {"path": str(img.resolve()), "size": int(st.st_size), "mtime_ns": str(st.st_mtime_ns), "kind": "file"}

        # 1. Pre-7.2 Codex pty_host (supports_attachments absent) requires delivery="resume" for images -> 409 delivery_changed!
        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", return_value={"ok": True, "state": "idle", "blocked_dialog": None, "input_empty": True, "lines": ["› Ask Codex"]}),
        ):
            c_dc, d_dc, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body={"files": [f_item], "text": "Look", "delivery": "message"},
            )
            self.assertEqual(c_dc, 409, d_dc)
            self.assertEqual(d_dc.get("reason"), "delivery_changed")
            self.assertEqual(d_dc.get("delivery"), "resume")

        # 2a. Busy mid-turn on delivery="resume" -> 409 seat_busy with why="turn"
        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", return_value={"ok": True, "state": "busy", "blocked_dialog": None, "input_empty": True, "lines": ["Working..."]}),
        ):
            c_b, d_b, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body={"files": [f_item], "text": "Look", "delivery": "resume"},
            )
            self.assertEqual(c_b, 409, d_b)
            self.assertEqual(d_b.get("reason"), "seat_busy")
            self.assertEqual(d_b.get("why"), "turn")

        # 2b. Unsent draft on delivery="message" -> 409 seat_busy with why="draft"
        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", return_value={"ok": True, "state": "idle", "blocked_dialog": None, "input_empty": False, "supports_attachments": True, "bracketed_paste": True, "lines": ["› half typed"]}),
        ):
            c_dr, d_dr, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body={"files": [f_item], "text": "Look", "delivery": "message"},
            )
            self.assertEqual(c_dr, 409, d_dr)
            self.assertEqual(d_dr.get("reason"), "seat_busy")
            self.assertEqual(d_dr.get("why"), "draft")

        # 2c. Mid-turn with empty input box on delivery="message" -> queues cleanly (200 queued=True, never interrupts!)
        def _fake_sock_busy_queue(sp, req, timeout=5.0):
            if req.get("op") == "status":
                return {"ok": True, "state": "busy", "blocked_dialog": None, "input_empty": True, "human_typing": False, "supports_attachments": True, "bracketed_paste": True}
            if req.get("op") == "peek":
                return {"ok": True, "lines": ["Working..."], "state": "busy"}
            if req.get("op") == "inject_owner":
                return {"ok": True, "delivered": False, "queued": True, "attached_images": 1, "delivered_via": "pty-owner-queue"}
            return {"ok": True}

        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", side_effect=_fake_sock_busy_queue),
        ):
            q_body = {"files": [f_item], "text": "Queue me", "delivery": "message"}
            c_q428, d_q428, _ = await self._req("POST", "/api/sessions/studio-codex/send-files", body=q_body)
            self.assertEqual(c_q428, 428, d_q428)
            q_proof = self._mint_proof_for_action(d_q428["action"])
            c_qok, d_qok, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body=q_body,
                headers={"X-Fleet-Passkey-Proof": q_proof},
            )
            self.assertEqual(c_qok, 200, d_qok)
            self.assertTrue(d_qok.get("queued"))

        # 3. Seat waiting at prompt -> 409 seat_waiting
        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", return_value={"ok": True, "state": "idle", "blocked_dialog": "Permission prompt", "input_empty": True, "supports_attachments": True, "bracketed_paste": True, "lines": ["Allow once"]}),
        ):
            c_w, d_w, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body={"files": [f_item], "text": "Look", "delivery": "message"},
            )
            self.assertEqual(c_w, 409, d_w)
            self.assertEqual(d_w.get("reason"), "seat_waiting")

        # 4. Limits: >20 files and >8000 chars refused with 400
        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", return_value={"ok": True, "state": "idle", "blocked_dialog": None, "input_empty": True, "supports_attachments": True, "bracketed_paste": True, "lines": []}),
        ):
            c_txt, d_txt, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body={"files": [], "text": "x" * 8001, "delivery": "message"},
            )
            self.assertEqual(c_txt, 400, d_txt)
            self.assertEqual(d_txt.get("reason"), "text_too_long")
            self.assertEqual(d_txt.get("max"), 8000)

            many = [f_item for _ in range(21)]
            c_mf, d_mf, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body={"files": many, "text": "", "delivery": "message"},
            )
            self.assertEqual(c_mf, 400, d_mf)
            self.assertEqual(d_mf.get("reason"), "too_many_files")
            self.assertEqual(d_mf.get("max"), 20)

    def test_05_sanitize_deck_session_exposes_can_send_files_and_capability(self) -> None:
        self.assertTrue(_server.FLEET_FEATURE_CAPABILITIES.get("send_files_as_owner"))
        self.assertTrue(_server.FLEET_FEATURE_CAPABILITIES.get("clean_chat_messages"))
        local_managed = _server._sanitize_deck_session({**self.codex_sess, "can_send_files": True})
        self.assertTrue(local_managed.get("can_send_files"))
        remote_peer = _server._sanitize_deck_session({**self.codex_sess, "remote": True, "can_send_files": False})
        self.assertFalse(remote_peer.get("can_send_files"))

    async def test_06_whole_folder_pick_expands_direct_files_and_detects_folder_change(self) -> None:
        batch = self.drop_dir / "shot-03"
        batch.mkdir()
        img1 = batch / "a.png"
        img2 = batch / "b.png"
        note = batch / "readme.txt"
        _make_png(img1, (200, 10, 10))
        _make_png(img2, (10, 10, 200))
        note.write_text("notes", encoding="utf-8")
        (batch / ".hidden.png").write_bytes(b"ignored")

        st_dir = batch.stat()
        dir_item = {
            "path": str(batch.resolve()),
            "size": 0,
            "mtime_ns": str(st_dir.st_mtime_ns),
            "kind": "dir",
        }
        body = {"files": [dir_item], "text": "Use shot 03.", "delivery": "message"}
        inject_calls: list[dict] = []

        def _fake_sock(sp, req, timeout=5.0):
            if req.get("op") == "status":
                return {"ok": True, "state": "idle", "blocked_dialog": None, "human_typing": False, "input_empty": True, "supports_attachments": True, "bracketed_paste": True}
            if req.get("op") == "peek":
                return {"ok": True, "lines": ["› Ask Codex"], "state": "idle"}
            if req.get("op") == "inject_owner":
                inject_calls.append(req)
                return {"ok": True, "delivered": True, "queued": False, "attached_images": len(req.get("image_paths") or []), "delivered_via": "pty-owner-attachments"}
            return {"ok": True}

        with (
            patch.object(self.srv.backend, "find_session", return_value=self.codex_sess),
            patch.object(_owner_send, "_sock_call", side_effect=_fake_sock),
        ):
            c428, d428, _ = await self._req("POST", "/api/sessions/studio-codex/send-files", body=body)
            self.assertEqual(c428, 428, d428)
            proof = self._mint_proof_for_action(d428["action"])

            c_ok, d_ok, _ = await self._req(
                "POST",
                "/api/sessions/studio-codex/send-files",
                body=body,
                headers={"X-Fleet-Passkey-Proof": proof},
            )
            self.assertEqual(c_ok, 200, d_ok)
            self.assertEqual(d_ok["sent"], 3)
            self.assertEqual(d_ok["attached_images"], 2)
            self.assertEqual(sorted(inject_calls[-1]["image_paths"]), sorted([str(img1.resolve()), str(img2.resolve())]))
            self.assertIn(str(note.resolve()), inject_calls[-1]["text"])
            self.assertNotIn(".hidden.png", inject_calls[-1]["text"])

            # Add a new file to the folder -> folder mtime_ns changes -> 409 file_changed!
            time.sleep(0.01)
            (batch / "c.png").write_bytes(b"new")
            c_ch, d_ch, _ = await self._req("POST", "/api/sessions/studio-codex/send-files", body=body)
            self.assertEqual(c_ch, 409, d_ch)
            self.assertEqual(d_ch.get("reason"), "file_changed")


if __name__ == "__main__":
    unittest.main()
