"""Comprehensive automated tests for `fleetd --demo <fixture.json>` mode.

Covers:
1. Provable isolation (subprocess/PTY calls forbidden at runtime; live ports refused; non-loopback bind refused; ~/.ip-fleet refused).
2. Privacy & film-rules leak scanner across both `real-shaped` and `film` fixtures + all timeline markers.
3. Full interactive Fleet Deck API + Sessions Provider API v1 + real-time SSE streams (send, interrupt, pause, park, reopen, stop-bg, tags, spawn, migrate, briefs post/resolve/409, project pause, proposal approve/reject, Vault simulated Face ID challenge/approve/deny/freeze/unfreeze/agent-mode-off, account toggles, X-Fleet-Remote-Client 428 step-up).
4. Scripted film clock determinism: forward & backward seeks produce identical state, continuous meter interpolation, and reset.
"""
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
import pty
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from fleetd import messaging as live_messaging
from fleetd import server as live_server
from fleetd import uploads as live_uploads
from fleetd import webauthn as live_webauthn
from fleetd.demo_server import DemoFleetHTTPServer, _validate_demo_bind, run_demo_server
from fleetd.demo_store import DEFAULT_DEMO_PORT, DemoStore, scan_for_leaks
from fleetd.server import FleetHTTPServer


def _http_raw(
    base: str,
    method: str,
    path: str,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any, dict[str, str]]:
    hdrs = dict(headers or {})
    req = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8.0) as r:
            raw = r.read().decode("utf-8", errors="replace")
            resp_hdrs = {k.lower(): v for k, v in r.headers.items()}
            try:
                body: Any = json.loads(raw) if raw.strip() else {}
            except ValueError:
                body = {"raw": raw}
            return r.status, body, resp_hdrs
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        resp_hdrs = {k.lower(): v for k, v in e.headers.items()}
        try:
            return e.code, json.loads(raw), resp_hdrs
        except ValueError:
            return e.code, {"raw": raw}, resp_hdrs


def _http_json(
    base: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    code, parsed, _ = _http_raw(base, method, path, data=data, headers=hdrs)
    return code, parsed


class TestDemoStoreAndScanner(unittest.TestCase):
    def test_privacy_scanner_catches_every_forbidden_class(self) -> None:
        bad_payload = {
            "email": "someone@example.com",
            "path": "/Users/alice/Documents/secret",
            "tilde": "~/.ip-fleet/auth.json",
            "tailnet": "mac-studio.tail1234.ts.net",
            "ip": "100.88.12.34",
            "secret": "sk-proj-" + "fake_example_0123456789ab",
            "uuid_sid": "550e8400-e29b-41d4-a716-446655440000",
            "nested": [{"sid": "real-session-uuid-9999"}],
        }
        violations = scan_for_leaks(bad_payload, forbidden_literals={"real-session-uuid-9999"})
        rules = {v["rule"] for v in violations}
        self.assertIn("email", rules)
        self.assertIn("users_path", rules)
        self.assertIn("tailnet_name", rules)
        self.assertIn("ip_100x", rules)
        self.assertIn("secret_pattern", rules)
        self.assertIn("uuid_session_id", rules)
        self.assertIn("real_live_identifier", rules)

    def test_film_rules_reject_multiple_claude_accounts(self) -> None:
        bad_film = {
            "accounts": [
                {"id": "claude-1", "cli": "claude", "email": None},
                {"id": "claude-2", "cli": "claude", "email": None},
            ],
            "note": "Live usage across Claude 1–4",
        }
        violations = scan_for_leaks(bad_film, check_film_rules=True)
        rules = {v["rule"] for v in violations}
        self.assertIn("film_multiple_accounts_per_cli", rules)
        self.assertIn("film_numbered_account_id", rules)
        self.assertIn("film_multi_claude_text", rules)

    def test_film_g10_g11_strict_path_po_ip_owner_scanner(self) -> None:
        local_user = Path.home().name.strip() or "alice"
        bad_film_screen = {
            "owner": f"Sent by {local_user}",
            "passkey_id": "demo-pk-iphone",
            "ip": "127.0.0.1",
            "host_port": "localhost:7499",
            "po_uri": "po://solstice-film/renders/shot-8",
            "po_label": "Open PO ↗",
            "unix_path": "/workspace/trip-app/src/app.js",
            "rel_path": "src/view.ts",
            "dot_path": "./scripts/build.sh",
            "win_path": "C:\\Users\\demo\\file.txt",
            "meta_demo": "Demo Phone",
            "meta_sim": "Face ID simulated",
            "meta_test": "Running batch test 119",
            "meta_fixture": "Loaded fixture data",
            # Allowed Vault key-name prefix demo/<KEY> AND allowed static asset path must NOT trigger
            "vault_key": "Push demo/MAPS_TILE_KEY to atlas-preview",
            "image_url": "/apps/demo/compare-warm.svg",
        }
        violations = scan_for_leaks(bad_film_screen, check_film_rules=True, allow_po_refs=False)
        rules = {v["rule"] for v in violations}
        paths_hit = {v["path"] for v in violations}
        if len(local_user) >= 3 and local_user.lower() not in ("root", "user", "admin", "owner", "home"):
            self.assertIn("film_owner_name", rules)
        self.assertIn("film_passkey_id", rules)
        self.assertIn("film_ip_any", rules)
        self.assertIn("film_host_port", rules)
        self.assertIn("film_external_ref", rules)
        self.assertIn("film_any_path", rules)
        self.assertIn("film_meta_word", rules)
        self.assertIn("$.meta_demo", paths_hit)
        self.assertIn("$.meta_sim", paths_hit)
        self.assertIn("$.meta_test", paths_hit)
        self.assertIn("$.meta_fixture", paths_hit)
        self.assertNotIn("$.vault_key", paths_hit)
        self.assertNotIn("$.image_url", paths_hit)

    def test_real_shaped_and_film_fixtures_are_clean(self) -> None:
        rs = DemoStore.from_file(REPO_ROOT / "fixtures" / "real-shaped.json", strict_scan=True)
        st = rs.build_state_payload()
        self.assertEqual(len(st["sessions"]), 75)
        self.assertGreaterEqual(len(st["project_catalog"]), 20)
        self.assertEqual(rs.scan_all(), [])

        film = DemoStore.from_file(REPO_ROOT / "fixtures" / "film.json", strict_scan=True)
        fst = film.build_state_payload()
        self.assertEqual(len(fst["sessions"]), 84)
        self.assertEqual(len(fst["demo"]["story_sessions"]), 12)
        self.assertEqual(sum(1 for s in fst["sessions"] if s.get("story_cast")), 12)
        self.assertEqual([a["id"] for a in fst["accounts"]], ["claude", "codex", "agy"])
        self.assertTrue(fst["demo"]["film_mode"])
        self.assertTrue(fst["demo"]["single_account_mode"])
        for m in film.get_clock()["markers"]:
            film.set_clock(t=m["t"])
            self.assertEqual(film.scan_all(), [], f"Leak at marker {m}")

        po_fixture_path = REPO_ROOT / "fixtures" / "film-po.json"
        if po_fixture_path.is_file():
            po = DemoStore.from_file(po_fixture_path, strict_scan=True)
            pst = po.build_state_payload()
            self.assertEqual(len(pst["sessions"]), 10)
            self.assertEqual(len(pst["project_catalog"]), 8)
            self.assertEqual(pst["demo"]["clock_display"], "9:41 AM")
            self.assertEqual([a["id"] for a in pst["accounts"]], ["claude", "codex", "agy"])
            self.assertTrue(pst["demo"]["film_mode"])
            self.assertTrue(pst["demo"]["single_account_mode"])
            for m in po.get_clock()["markers"]:
                po.set_clock(t=m["t"])
                self.assertEqual(po.scan_all(), [], f"Leak at PO marker {m}")

    def test_bind_and_state_dir_guardrails(self) -> None:
        with self.assertRaises(ValueError):
            _validate_demo_bind("0.0.0.0", DEFAULT_DEMO_PORT)
        with self.assertRaises(ValueError):
            _validate_demo_bind("100.64.0.1", DEFAULT_DEMO_PORT)
        with self.assertRaises(ValueError):
            _validate_demo_bind("127.0.0.1", 7399)
        with self.assertRaises(ValueError):
            _validate_demo_bind("127.0.0.1", 7401)
        with self.assertRaises(ValueError):
            _validate_demo_bind("127.0.0.1", 7380)
        with self.assertRaises(ValueError):
            run_demo_server(
                REPO_ROOT / "fixtures" / "film.json",
                port=7496,
                state_dir=str(Path.home() / ".ip-fleet"),
            )

    def test_overlay_cannot_inject_session_id_path_or_email(self) -> None:
        po_fixture = REPO_ROOT / "fixtures" / "film-po.json"
        if not po_fixture.is_file():
            po_fixture = REPO_ROOT / "fixtures" / "film.json"
        bad_overlays = [
            ("uuid_session_id_in_reply", {"reply_text": "Resumed 550e8400-e29b-41d4-a716-446655440000 cleanly."}),
            ("uuid_session_id_unreferenced", {"session_id": "550e8400-e29b-41d4-a716-446655440000"}),
            ("users_path", {"reply_text": "Saved render under /Users/demo/Documents/secret.mp4"}),
            ("tilde_path", {"note_text": "Read ~/.ip-fleet/auth.json"}),
            ("email", {"question_summary": "Email results to owner@example.com"}),
            ("tailnet", {"choice_a_image": "https://mac-studio.tail1234.ts.net/a.png"}),
            ("ip_100x", {"choice_b_image": "http://100.88.12.34:7478/b.png"}),
            ("secret_pattern", {"reply_text": "Token " + "sk-proj-" + "fake_example_0123456789ab"}),
            ("film_multi_claude", {"reply_text": "Rotated across Claude 1-4"}),
        ]
        for label, bad_ov in bad_overlays:
            with self.subTest(overlay_case=label):
                with self.assertRaises(ValueError, msg=f"Expected strict_scan to reject overlay {label}"):
                    DemoStore.from_file(po_fixture, overlay=bad_ov, strict_scan=True)

        # Subprocess proof: bin/fleetd --demo with a leaking --overlay or --var exits non-zero and serves nothing
        with tempfile.TemporaryDirectory(prefix="fleet-bad-ov-") as td:
            bad_file = Path(td) / "bad_overlay.json"
            bad_file.write_text(
                json.dumps({"reply_text": "Leaked /Users/demo/secret and 550e8400-e29b-41d4-a716-446655440000"}),
                encoding="utf-8",
            )
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                free_port = int(s.getsockname()[1])

            env = dict(os.environ)
            env["FLEET_STATE_DIR"] = td

            for case_label, extra_args in (
                ("bad_overlay_file", ["--overlay", str(bad_file)]),
                ("bad_var_email", ["--var", "reply_text=Contact leaked@example.com"]),
                ("bad_var_uuid", ["--var", "note_ref=po://01-the-end-of-the-show/renders/550e8400-e29b-41d4-a716-446655440000"]),
            ):
                with self.subTest(cli_case=case_label):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(REPO_ROOT / "bin" / "fleetd"),
                            "--demo",
                            str(po_fixture),
                            "--port",
                            str(free_port),
                            *extra_args,
                        ],
                        cwd=str(REPO_ROOT),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10.0,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{case_label} unexpectedly started: {proc.stdout} {proc.stderr}")
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        self.assertNotEqual(
                            probe.connect_ex(("127.0.0.1", free_port)),
                            0,
                            f"Port {free_port} must not be listening after rejected {case_label}",
                        )

    def test_web_demo_js_parses_as_es_module(self) -> None:
        """web/demo.js must parse cleanly under `node --check` and import cleanly as an ES module."""
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        demo_js = REPO_ROOT / "web" / "demo.js"
        chk = subprocess.run([node, "--check", str(demo_js)], capture_output=True, text=True, timeout=10.0)
        self.assertEqual(chk.returncode, 0, f"node --check web/demo.js failed:\n{chk.stderr}")

        script = (
            f"import * as demo from {json.dumps(demo_js.as_uri())};"
            "const live = {};"
            "const film = { demo: { enabled: true, film_mode: true, "
            "blocked_device_card: { visible: true, label: 'your laptop' }, "
            "active_toast: { id: 't1', message: 'Allowed your laptop', tone: 'positive' }, "
            "tap_view: { refused: true, moved: true }, open_sheet: 'onetap-faceid' } };"
            "const hidden = { demo: { enabled: true, film_mode: true, blocked_device_card: { visible: false } } };"
            "let gotToast = null;"
            "demo.syncDemoState(film, { sayToast: (msg, tone) => { gotToast = { msg, tone }; } });"
            "if (gotToast?.msg !== 'Allowed your laptop' || gotToast?.tone !== 'positive') throw new Error('sayToast mismatch');"
            "if (demo.shouldPollOneTapFrame(live) !== true) throw new Error('live poll must be true');"
            "if (demo.shouldPollOneTapFrame(film) !== false) throw new Error('film poll must be false');"
            "if (demo.getBlockedDeviceCard(film)?.label !== 'your laptop') throw new Error('visible card mismatch');"
            "if (demo.getBlockedDeviceCard(hidden) !== null) throw new Error('hidden card must be null');"
            "if (demo.getOneTapView(film)?.refused !== true) throw new Error('tap_view mismatch');"
            "if (demo.getOpenSheet(film) !== 'onetap-faceid') throw new Error('open_sheet mismatch');"
            "const box = { hidden: true, dataset: {}, innerHTML: '' };"
            "globalThis.document = { documentElement: { dataset: {}, style: { setProperty() {}, removeProperty() {} } }, getElementById: (id) => (id === 'tap-cards' ? box : null) };"
            "const chevron = '<svg class=\"icon\" data-size=\"sm\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"m9.5 5.5 6.5 6.5-6.5 6.5\"/></svg>';"
            "const oneReq = { one_tap: { count: 1, requests: [{ id: 't1' }] }, demo: { enabled: true, mode: 'film', tap_cards: [{ id: 't1', title: 'Custom fixture title', why: 'quartz-ui hit a human check' }] } };"
            "demo.syncDemoTapCards(oneReq);"
            "if (box.hidden || !box.innerHTML.includes('<strong>A page needs your tap</strong><span>quartz-ui hit a human check</span>') || box.innerHTML.includes('Custom fixture title') || !box.innerHTML.includes(chevron) || box.innerHTML.includes('→')) throw new Error('single tap card mismatch: ' + box.innerHTML);"
            "const threeReqs = { one_tap: { count: 3, requests: [{ id: 't1' }, { id: 't2' }, { id: 't3' }] }, demo: { enabled: true, mode: 'film', tap_cards: [{ id: 't1', title: 'A page needs your tap', why: 'quartz-ui hit a human check' }] } };"
            "demo.syncDemoTapCards(threeReqs);"
            "if (box.hidden || !box.innerHTML.includes('<strong>3 pages need your tap</strong><span>quartz-ui hit a human check</span>') || !box.innerHTML.includes(chevron) || box.innerHTML.includes('→')) throw new Error('plural tap card mismatch: ' + box.innerHTML);"
        )
        imp = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=10.0)
        self.assertEqual(imp.returncode, 0, f"ES module import of web/demo.js failed:\n{imp.stderr}")
        copy_js = REPO_ROOT / "web" / "copy.js"
        icons_js = REPO_ROOT / "web" / "ds" / "icons.js"
        if copy_js.is_file() or icons_js.is_file():
            parity_parts = [f"import assert from 'node:assert/strict'; import * as demo from {json.dumps(demo_js.resolve().as_uri())};"]
            if copy_js.is_file():
                parity_parts.append(
                    f"import {{ copy }} from {json.dumps(copy_js.resolve().as_uri())};"
                    "assert.strictEqual(demo.DEMO_TAP_CARD_COPY.card, copy.tap.card);"
                    "assert.strictEqual(demo.DEMO_TAP_CARD_COPY.cards(3), copy.tap.cards(3));"
                )
            if icons_js.is_file():
                parity_parts.append(
                    f"import {{ icon }} from {json.dumps(icons_js.resolve().as_uri())};"
                    "assert.strictEqual(demo.DEMO_CHEVRON_SM_SVG, icon('chevron', { size: 'sm' }));"
                )
            par = subprocess.run([node, "--input-type=module", "-e", "".join(parity_parts)], capture_output=True, text=True, timeout=10.0)
            self.assertEqual(par.returncode, 0, f"demo.js vs copy.js/icons.js parity failed:\n{par.stderr}")

    def test_projectless_unmatched_session_groups_same_in_demo_and_live(self) -> None:
        """resolveDemoSessionApp must return null on unmatched/projectless sessions so projects.js matches live."""
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        demo_js_url = (REPO_ROOT / "web" / "demo.js").resolve().as_uri()
        projects_src = (REPO_ROOT / "web" / "projects.js").read_text(encoding="utf-8")
        film_store = DemoStore.from_file(REPO_ROOT / "fixtures" / "film.json", strict_scan=False)
        film_catalog = film_store.build_state_payload().get("project_catalog") or {}
        with tempfile.TemporaryDirectory(prefix="fleet-demo-proj-test-") as td:
            tmp_proj = Path(td) / "projects.mjs"
            rewritten = re.sub(
                r'from\s+["\']/demo\.js(?:\?[^"\']*)?["\']',
                f"from {json.dumps(demo_js_url)}",
                projects_src,
            )
            tmp_proj.write_text(rewritten, encoding="utf-8")
            script = (
                f"import assert from 'node:assert/strict';"
                f"import * as demo from {json.dumps(demo_js_url)};"
                f"import {{ resolveSessionApp }} from {json.dumps(tmp_proj.resolve().as_uri())};"
                f"const filmCat = {json.dumps(film_catalog)};"
                "const withHq = { ...filmCat, 'studio-hq': { id: 'studio-hq', name: 'Studio HQ', shortName: 'Studio' } };"
                "const unmatched = { name: 'chief-of-staff', project: '', cwd: '', last_snippet: 'Coordinating teams.' };"
                "const matched = { name: 'quartz-director', project: 'quartz-app', cwd: '' };"
                "demo.setDynamicProjectCatalog(null);"
                "const liveUnmatched = resolveSessionApp(unmatched);"
                "demo.setDynamicProjectCatalog(filmCat);"
                "assert.strictEqual(demo.resolveDemoSessionApp(unmatched), null, 'film catalog must not invent a group');"
                "assert.deepStrictEqual(resolveSessionApp(unmatched), liveUnmatched, 'demo and live must group unmatched session identically');"
                "assert.strictEqual(resolveSessionApp(matched).id, 'quartz-app', 'matched fixture session must still resolve via catalog');"
                "demo.setDynamicProjectCatalog(withHq);"
                "assert.strictEqual(demo.resolveDemoSessionApp(unmatched), null, 'studio-hq fallback must not catch unmatched session');"
                "assert.deepStrictEqual(resolveSessionApp(unmatched), liveUnmatched);"
            )
            res = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=10.0)
            self.assertEqual(res.returncode, 0, f"projectless grouping check failed:\n{res.stderr}")

    def test_film_floor_lines_have_balanced_brackets_and_no_audio_music(self) -> None:
        """Every film floor line must fit <=43 chars with balanced ()/[], zero 16-row repeats, and no audio/music/film-production words."""
        film_raw = (REPO_ROOT / "fixtures" / "film.json").read_text(encoding="utf-8")
        film = json.loads(film_raw)
        doubled_word_re = re.compile(r"\b([A-Za-z]{2,})\s+\1\b", re.I)
        for s in film.get("sessions") or []:
            self.assertIsNone(doubled_word_re.search(str(s.get("last_snippet") or "")), f"Doubled word on {s['name']} initial snippet")
            lines = [str(wl.get("terminal_line") or "") for wl in (s.get("work_log") or [])]
            for idx, ln in enumerate(lines):
                self.assertLessEqual(len(ln), 43, f"Over-43 line on {s['name']}: {ln!r}")
                self.assertEqual(ln.count("("), ln.count(")"), f"Unclosed '(' on {s['name']}: {ln!r}")
                self.assertEqual(ln.count("["), ln.count("]"), f"Unclosed '[' on {s['name']}: {ln!r}")
                self.assertIsNone(doubled_word_re.search(ln), f"Doubled word on {s['name']}: {ln!r}")
                recent = lines[max(0, idx - 15) : idx]
                self.assertNotIn(ln, recent, f"Line repeated within 16 rows on {s['name']} at {idx}: {ln!r}")
        turn_line_re = re.compile(r"^(?:\[\d{1,2}:\d{2}\]\s+)?(?:\[from\s+[^\]]+\]\s+|❯\s+\S)")
        for ev in film.get("timeline") or []:
            for ln in ev.get("terminal_lines") or []:
                self.assertNotEqual(ln.strip(), "❯", f"Bare prompt in timeline {ev.get('id')}: {ln!r}")
                if turn_line_re.match(ln):
                    self.assertLessEqual(len(ln), 80, f"Over-80 turn line on {ev.get('id')}: {ln!r}")
                else:
                    self.assertLessEqual(len(ln), 43, f"Over-43 timeline line on {ev.get('id')}: {ln!r}")
                self.assertEqual(ln.count("("), ln.count(")"), f"Unclosed '(' in timeline {ev.get('id')}: {ln!r}")
                self.assertEqual(ln.count("["), ln.count("]"), f"Unclosed '[' in timeline {ev.get('id')}: {ln!r}")
                self.assertIsNone(doubled_word_re.search(ln), f"Doubled word in timeline {ev.get('id')}: {ln!r}")
        visible_blob = json.dumps(
            {
                "projects": film.get("projects"),
                "sessions": film.get("sessions"),
                "parked": film.get("parked"),
                "briefs": film.get("briefs"),
                "proposals": film.get("proposals"),
                "system": film.get("system"),
                "timeline_visible": [
                    {k: v for k, v in ev.items() if k not in ("label", "id")}
                    for ev in (film.get("timeline") or [])
                ],
            }
        )
        forbidden = re.compile(
            r"\b(?:audio|music|stem|stems|lufs|loudness|narration|dialogue|song|lyric|wavepeaks|stemmixer|"
            r"shot|shots|scene|scenes|cue|cues|storyboard|dolly)\b|\bact\s+[123]\b|solstice-audio|solstice-film|harbor-film",
            re.I,
        )
        self.assertEqual(forbidden.findall(visible_blob), [])
        tz_leak_re = re.compile(
            r"(?:America|Europe|Asia|Pacific|Australia|Africa)/[A-Za-z0-9_+-]+|"
            r"\b(?:New_York|New York|Los_Angeles|Chicago|Boston|Toronto|London|Tokyo|"
            r"EST|EDT|CST|CDT|MST|MDT|PST|PDT|GMT|UTC)\b|"
            r"[+-]\d{2}:\d{2}"
        )
        self.assertEqual(tz_leak_re.findall(visible_blob), [], "Timezone/region/city/UTC offset leaked into film.json")

    def test_demo_chat_notes_use_real_wire_form_and_parse_as_other(self) -> None:
        """Every inter-session chat turn in Deck conversations must use `[Message from NAME]: ...`, never `[from NAME]`."""
        bad_from_re = re.compile(r"\[from\s+[^\]]+\]", re.I)
        wire_from_re = re.compile(r"\[(?:Message|Fleet interrupt) from ([\w.-]+)[^\]]*\]:?\s*")

        # Check all three shipped/film fixtures after full timeline playback
        other_turns: list[str] = []
        for fx, t_end in (
            ("fixtures/film.json", 600.0),
            ("fixtures/real-shaped.json", 0.0),
            ("fixtures/film-po.json", 600.0),
        ):
            if not (REPO_ROOT / fx).is_file():
                continue
            store = DemoStore.from_file(REPO_ROOT / fx, strict_scan=False)
            if t_end > 0:
                store.set_clock(t=t_end, paused=True)
            st = store.build_state_payload()
            for s in st.get("sessions") or []:
                det = store.get_session_detail(s["name"]) or {}
                for m in det.get("chat") or []:
                    txt = str(m.get("text") or "")
                    self.assertIsNone(
                        bad_from_re.search(txt),
                        f"Legacy `[from ...]` leaked into Deck chat on {fx} session {s['name']}: {txt!r}",
                    )
                    if fx == "fixtures/film.json" and m.get("role") == "assistant":
                        self.assertIsNone(
                            re.search(r"\bsays\b|^Told\s+[a-z0-9-]+:", txt, re.I),
                            f"Peer-report wording in assistant line on {s['name']}: {txt!r}",
                        )
                    if m.get("role") == "user" and wire_from_re.match(txt):
                        other_turns.append(txt)

        # Film alone has 95+ initial/scripted + 18 post-reset account_usage_resume inter-session notes
        self.assertGreaterEqual(len(other_turns), 110, f"Expected >=110 inter-session notes, got {len(other_turns)}")
        # Verify solstice-director's t=460 resume note parses as From chief-of-staff (not an owner bubble)
        film_store = DemoStore.from_file(REPO_ROOT / "fixtures" / "film.json", strict_scan=False)
        film_store.set_clock(t=460.0, paused=True)
        sol_chat = (film_store.get_session_detail("solstice-director") or {}).get("chat") or []
        resume_turns = [
            str(m.get("text") or "")
            for m in sol_chat
            if m.get("role") == "user" and "5:17 AM limit reset" in str(m.get("text") or "")
        ]
        self.assertEqual(len(resume_turns), 1, sol_chat)
        self.assertTrue(
            resume_turns[0].startswith("[Message from chief-of-staff]: "),
            f"Expected real wire form on solstice-director resume turn, got {resume_turns[0]!r}",
        )

        # If web/lib/transcript.js is present (once deck merges), prove whoSaid() parses every inter-session note as 'other'
        node = shutil.which("node")
        transcript_js = REPO_ROOT / "web" / "lib" / "transcript.js"
        if node and transcript_js.is_file():
            script = (
                f"import assert from 'node:assert/strict';"
                f"import {{ whoSaid }} from {json.dumps(transcript_js.resolve().as_uri())};"
                f"const notes = {json.dumps(other_turns)};"
                "for (const txt of notes) {"
                "  const r = whoSaid(txt);"
                "  assert.ok(r && r.from === 'other' && r.who && r.text, 'Failed to parse note: ' + txt);"
                "}"
            )
            res = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=10.0)
            self.assertEqual(res.returncode, 0, f"transcript.js whoSaid check failed:\n{res.stderr}")

        # Everyday fixture (`real-shaped.json`): real Vault decidedBy strings & no /workspace/ paths in default terminal
        rs_store = DemoStore.from_file(REPO_ROOT / "fixtures" / "real-shaped.json", strict_scan=False)
        rs_state = rs_store.build_state_payload()
        for h in (rs_state.get("vault") or {}).get("history") or []:
            by = str(h.get("decidedBy") or "")
            self.assertNotEqual(by, "studio-lead (delegate)")
            self.assertNotEqual(by, "iPhone (Face ID)")
            self.assertIn(by, ("studio-lead (delegate, agent mode)", "owner (iPhone, Face ID)"), h)
        prism_peek = rs_store.get_session_peek("prism-director") or {}
        self.assertTrue(prism_peek.get("lines"), "prism-director must have terminal lines")
        for ln in prism_peek.get("lines") or []:
            self.assertNotIn("/workspace/", str(ln), f"Path leaked into default terminal line: {ln!r}")
        rel_aps = [a for a in ((rs_state.get("vault") or {}).get("approvals") or []) if a.get("kind") == "release"]
        self.assertTrue(rel_aps, "Expected release approval in real-shaped.json")
        rel_re = re.compile(
            r"^Install Vault update: commit [0-9a-f]+ \(built \d{1,2} [A-Z][a-z]{2} \d{2}:\d{2}\), "
            r"code hash [0-9a-f]{40} — once installed it can open all your keys$"
        )
        for ap in rel_aps:
            self.assertRegex(str(ap.get("summary") or ""), rel_re)

    def test_auto_reply_timer_scales_with_demo_clock_speed(self) -> None:
        """DemoBackend._schedule_auto_reply must scale wall delay by 1/clock_speed and skip when paused."""
        from fleetd.demo_backend import DemoBackend

        store = DemoStore.from_file(REPO_ROOT / "fixtures" / "real-shaped.json", strict_scan=False)
        store._auto_reply_delay_sec = 1.35
        backend = DemoBackend(store, auto_reply=True)

        scheduled: list[float] = []

        class _FakeTimer:
            def __init__(self, interval: float, fn) -> None:
                self.interval = interval
                self.fn = fn
                self.daemon = False
                self._alive = False

            def start(self) -> None:
                scheduled.append(self.interval)
                self._alive = True

            def is_alive(self) -> bool:
                return self._alive

            def cancel(self) -> None:
                self._alive = False

        with mock.patch("fleetd.demo_backend.threading.Timer", _FakeTimer):
            store.set_clock(paused=True, speed=1.0)
            backend._schedule_auto_reply("studio-lead")
            self.assertEqual(scheduled, [])

            store.set_clock(paused=False, speed=1.0)
            backend._schedule_auto_reply("studio-lead")
            self.assertAlmostEqual(scheduled[-1], 1.35, places=4)

            store.set_clock(paused=False, speed=0.05)
            backend._schedule_auto_reply("studio-lead")
            self.assertAlmostEqual(scheduled[-1], 27.0, places=4)

            store.set_clock(paused=False, speed=4.0)
            backend._schedule_auto_reply("studio-lead")
            self.assertAlmostEqual(scheduled[-1], 1.35 / 4.0, places=4)
        backend.cancel_timers()

    def test_brief_answer_auto_reply_and_snippet_preserve_session_voice(self) -> None:
        """Answering a brief or sending a message must not overwrite last_snippet, and auto-reply must speak from the answer words only."""
        store = DemoStore.from_file(REPO_ROOT / "fixtures" / "real-shaped.json", strict_scan=False)
        before = store.find_session("prism-director")
        self.assertIsNotNone(before)
        orig_snippet = str(before.get("last_snippet") or "")
        orig_summary = str(before.get("activity_summary") or "")
        self.assertTrue(orig_snippet)

        status, res = store.resolve_brief(
            "brief-demo-01",
            chosen_option="Option A — Warm Dusk",
            deliver=True,
        )
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("delivered"))

        # User bubble in transcript keeps real fleetd wire form,
        # while the session row keeps its own last assistant output until it replies.
        working = store.find_session("prism-director")
        self.assertEqual(working["state"], "working")
        self.assertEqual(working["last_snippet"], orig_snippet)
        self.assertEqual(working["activity_summary"], orig_summary)
        self.assertNotIn("[Brief", working["last_snippet"])
        det_working = store.get_session_detail("prism-director")
        self.assertIn('[Brief brief-demo-01 answered:', det_working["chat"][-1]["text"])
        self.assertIn("Option A — Warm Dusk", det_working["chat"][-1]["text"])

        # Assistant reply speaks from the answer's own words — never the brief header, id, or Refs.
        rep = store.post_demo_assistant_reply("prism-director")
        self.assertIsNotNone(rep)
        reply_text = str(rep.get("reply") or "")
        self.assertIn("Option A — Warm Dusk", reply_text)
        self.assertNotIn("[Brief", reply_text)
        self.assertNotIn("brief-demo-01", reply_text)
        self.assertNotIn("answered", reply_text.lower())
        self.assertNotIn("Refs:", reply_text)

        after = store.find_session("prism-director")
        self.assertEqual(after["last_snippet"], reply_text)
        self.assertEqual(after["activity_summary"], reply_text)

        # Direct send_message also preserves the session's own last_snippet/activity_summary until reply.
        lead_before = store.find_session("studio-lead")
        lead_orig = str(lead_before.get("last_snippet") or "")
        lead_orig_summary = str(lead_before.get("activity_summary") or "")
        store.send_message("studio-lead", "Check the mobile header alignment", sender="owner")
        lead_working = store.find_session("studio-lead")
        self.assertEqual(lead_working["state"], "working")
        self.assertEqual(lead_working["last_snippet"], lead_orig)
        self.assertEqual(lead_working["activity_summary"], lead_orig_summary)

        # Title-less brief wire format + Refs tail and peer-prefixed messages also produce clean replies.
        store.send_message("studio-lead", "[Brief brief-demo-99 answered] Ship it tonight\nRefs: po://demo/a", sender="owner")
        rep2 = store.post_demo_assistant_reply("studio-lead")
        self.assertIn("Ship it tonight", rep2["reply"])
        self.assertNotIn("[Brief", rep2["reply"])
        self.assertNotIn("brief-demo-99", rep2["reply"])
        self.assertNotIn("Refs:", rep2["reply"])

        store.send_message("studio-lead", "Re-run the 390px sweep", sender="prism-director")
        rep3 = store.post_demo_assistant_reply("studio-lead")
        self.assertIn("Re-run the 390px sweep", rep3["reply"])
        self.assertNotIn("[Message from", rep3["reply"])

    def test_ch1_vault_and_captcha_wait_continuously_until_resolved(self) -> None:
        """atlas-director (h3 Vault) and quartz-ui (h4 captcha) must wait continuously from Ch 1 until v2 approval / o3 tap."""
        store = DemoStore.from_file(REPO_ROOT / "fixtures" / "film.json", strict_scan=False)

        # Item (7): quartz-api stops on 5h limit at t=4.0 — limit line MUST be its last line (no handoff line yet!)
        store.set_clock(t=4.0, paused=True)
        qapi_lines = list(store.get_session_peek("quartz-api")["lines"])
        self.assertEqual(qapi_lines[-2:], ["[03:30] ● Queue sync check 119 of 146 —", "[03:30] ⚠ 5h limit · resets 5:17 AM"])

        # atlas-director stops at t=8.0 (ch1-stop-vault, f=480) with one stream line and waits unchanged until t=220.0 (f=13200)
        store.set_clock(t=8.0, paused=True)
        ad_start = store.find_session("atlas-director")
        self.assertEqual(ad_start["state"], "needs-you")
        ad_lines_start = list(store.get_session_peek("atlas-director")["lines"])
        self.assertEqual(ad_lines_start[-1], "[vault] Waiting: demo/MAPS_TILE_KEY")
        self.assertNotIn("● Needs owner approval for atlas-preview", ad_lines_start)

        for probe_t in (12.0, 22.0, 60.0, 98.0, 136.0, 180.0, 193.0, 200.0, 214.0, 219.5):
            store.set_clock(t=probe_t, paused=True)
            ad = store.find_session("atlas-director")
            self.assertEqual(ad["state"], "needs-you", f"atlas-director must stay waiting at t={probe_t}, got {ad['state']}")
            self.assertEqual(
                list(store.get_session_peek("atlas-director")["lines"]),
                ad_lines_start,
                f"atlas-director terminal lines changed before approval at t={probe_t}",
            )

        store.set_clock(t=220.0, paused=True)
        ad_done = store.find_session("atlas-director")
        self.assertEqual(ad_done["state"], "working")

        # quartz-ui stops at t=12.0 (ch1-stop-captcha) and waits unchanged until t=318.0 (ch6-onetap-verified)
        store.set_clock(t=12.0, paused=True)
        qu_start = store.find_session("quartz-ui")
        self.assertEqual(qu_start["state"], "needs-you")
        self.assertTrue(qu_start.get("blocked_dialog"))
        qu_lines_start = list(store.get_session_peek("quartz-ui")["lines"])
        self.assertIn("[browser] Confirm you're human box", qu_lines_start[-2:])

        for probe_t in (16.0, 22.0, 60.0, 98.0, 136.0, 200.0, 250.0, 290.0, 295.0, 314.0, 317.5):
            store.set_clock(t=probe_t, paused=True)
            qu = store.find_session("quartz-ui")
            self.assertEqual(qu["state"], "needs-you", f"quartz-ui must stay waiting at t={probe_t}, got {qu['state']}")
            self.assertTrue(qu.get("blocked_dialog"), f"quartz-ui lost blocked_dialog at t={probe_t}")
            self.assertEqual(
                list(store.get_session_peek("quartz-ui")["lines"]),
                qu_lines_start,
                f"quartz-ui terminal lines changed before One Tap verified at t={probe_t}",
            )

        store.set_clock(t=318.0, paused=True)
        qu_done = store.find_session("quartz-ui")
        self.assertEqual(qu_done["state"], "working")
        self.assertIsNone(qu_done.get("blocked_dialog"))

    def test_film_d1_to_d6_redesign_integration_gaps(self) -> None:
        """Verify D1–D6 film-capture gaps against the redesigned Fleet Deck."""
        store = DemoStore.from_file(REPO_ROOT / "fixtures" / "film.json", strict_scan=False)

        # D1: vault.audit + audit_verified delivered synchronously on /api/state across every Vault beat
        store.set_clock(t=193.0, paused=True)
        st193 = store.build_state_payload()
        self.assertEqual(st193["vault"]["audit"], [])
        self.assertTrue(st193["vault"]["audit_verified"]["ok"])

        store.set_clock(t=200.0, paused=True)
        st200 = store.build_state_payload()
        self.assertEqual(len(st200["vault"]["audit"]), 1)

        store.set_clock(t=220.0, paused=True)
        st220 = store.build_state_payload()
        self.assertGreaterEqual(len(st220["vault"]["audit"]), 5)

        store.set_clock(t=275.0, paused=True)
        st275 = store.build_state_payload()
        self.assertGreaterEqual(len(st275["vault"]["audit"]), 20)

        # D2: session_migrate sets handoff_from so "Picked up from a handoff" renders at u8 (t=181.0)
        store.set_clock(t=181.0, paused=True)
        qapi = store.find_session("quartz-api")
        self.assertEqual(qapi["cli"], "codex")
        self.assertTrue(qapi.get("handoff_from"), f"Expected truthy handoff_from after session_migrate: {qapi}")
        self.assertEqual(qapi["handoff_from"].get("cli"), "claude")

        # D3: ch8-agents-brief-select sets brief_selection and ch8-agents-brief-resolved clears it
        store.set_clock(t=464.0, paused=True)
        st464 = store.build_state_payload()
        self.assertEqual(st464["demo"]["brief_selection"]["brief_id"], "brief-film-01")
        self.assertEqual(st464["demo"]["brief_selection"]["choice_label"], "Warm dusk")
        store.set_clock(t=466.0, paused=True)
        self.assertIsNone(store.build_state_payload()["demo"]["brief_selection"])

        # D4: ch8-proposal-pick carries explicit per-item override; ch8-proposal-faceid opens proposal-faceid
        store.set_clock(t=486.0, paused=True)
        st486 = store.build_state_payload()
        self.assertEqual(st486["demo"]["proposal_picker"]["proposal_id"], "prop-film-01")
        self.assertEqual(st486["demo"]["proposal_picker"]["overrides"], {"solstice-render": "claude"})
        store.set_clock(t=488.0, paused=True)
        st488 = store.build_state_payload()
        self.assertEqual(st488["demo"]["open_sheet"], "proposal-faceid")
        self.assertEqual(st488["demo"]["face_id_sheet"]["proposal_id"], "prop-film-01")

        # D5: v10 Agent Mode OFF emits positive 3.0s "Agent mode is off" toast (clears before f=16140 t=269.0)
        store.set_clock(t=265.0, paused=True)
        t265 = store.build_state_payload()["demo"]["active_toast"]
        self.assertIsNotNone(t265)
        self.assertEqual(t265["message"], "Agent mode is off")
        self.assertEqual(t265["tone"], "positive")
        self.assertAlmostEqual(float(t265["duration"]), 3.0, places=2)
        store.set_clock(t=269.0, paused=True)
        self.assertIsNone(store.build_state_payload()["demo"]["active_toast"])

        # D6: freeze/unfreeze copy matches 3:34 AM film clock (zero leftover 3:06 PM strings)
        film_raw = (REPO_ROOT / "fixtures" / "film.json").read_text(encoding="utf-8")
        self.assertNotIn("3:06 PM", film_raw)
        store.set_clock(t=251.0, paused=True)
        st251 = store.build_state_payload()
        self.assertIn("Fri 18 Dec at 3:34 AM", st251["demo"]["vault_confirm_challenge"]["summary"])
        self.assertTrue(any("Fri 18 Dec at 3:34 AM" in str(e.get("detail") or "") for e in st251["vault"]["audit"]))


class TestDemoServerInteractiveAndClock(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.rs_store = DemoStore.from_file(REPO_ROOT / "fixtures" / "real-shaped.json", strict_scan=True)
        self.rs_srv = DemoFleetHTTPServer(self.rs_store, host="127.0.0.1", port=0, strict_scan=True, auto_reply=False)
        await self.rs_srv.start()
        self.rs_base = f"http://127.0.0.1:{self.rs_srv.actual_port()}"

        self.film_store = DemoStore.from_file(REPO_ROOT / "fixtures" / "film.json", strict_scan=True)
        self.film_srv = DemoFleetHTTPServer(self.film_store, host="127.0.0.1", port=0, strict_scan=True, auto_reply=False)
        await self.film_srv.start()
        self.film_base = f"http://127.0.0.1:{self.film_srv.actual_port()}"

    async def asyncTearDown(self) -> None:
        await self.rs_srv.close()
        await self.film_srv.close()

    async def test_no_subprocess_or_pty_during_full_interactive_flow(self) -> None:
        # Demo server MUST run on the real FleetHTTPServer class (no forked HTTP router)
        self.assertIsInstance(self.rs_srv, FleetHTTPServer)
        self.assertIsInstance(self.film_srv, FleetHTTPServer)

        def _forbid(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError(f"Real subprocess/PTY call forbidden in demo mode: {args} {kwargs}")

        with (
            mock.patch.object(subprocess, "Popen", side_effect=_forbid),
            mock.patch.object(subprocess, "run", side_effect=_forbid),
            mock.patch.object(os, "system", side_effect=_forbid),
            mock.patch.object(pty, "openpty", side_effect=_forbid),
            mock.patch.object(pty, "fork", side_effect=_forbid),
        ):
            # Health & state
            code, h = await asyncio.to_thread(_http_json, self.rs_base, "GET", "/health")
            self.assertEqual(code, 200)
            self.assertTrue(h["demo"])

            code, st = await asyncio.to_thread(_http_json, self.rs_base, "GET", "/api/state")
            self.assertEqual(code, 200)
            self.assertEqual(len(st["sessions"]), 75)

            # Sessions Provider v1
            code, sp = await asyncio.to_thread(_http_json, self.rs_base, "GET", "/api/sessions-provider")
            self.assertEqual(code, 200)
            self.assertEqual(sp["capabilities"]["version"], 1)
            self.assertEqual(sp["provider"]["home"], self.rs_base)
            self.assertTrue(any(b.get("choices") and any(c.get("image_url") for c in b["choices"]) for b in sp["briefs"]))

            # Send + detail + delivered_at/since alignment + interrupt + pause
            code, res = await asyncio.to_thread(
                _http_json, self.rs_base, "POST", "/api/sessions/studio-lead/send", {"message": "Hello from test", "sender": "owner"}
            )
            self.assertEqual(code, 200)
            self.assertTrue(res["delivered"])
            self.assertTrue(res.get("delivered_at"))

            code, det = await asyncio.to_thread(_http_json, self.rs_base, "GET", "/api/sessions/studio-lead/detail")
            self.assertEqual(code, 200)
            self.assertEqual(det["chat"][-1]["text"], "Hello from test")
            self.assertEqual(det["chat"][-1]["ts"], res["delivered_at"])
            self.assertEqual(det["session"]["state"], "working")

            code, _ = await asyncio.to_thread(
                _http_json, self.rs_base, "POST", "/api/demo/sessions/studio-lead/reply", {"text": "Aligned demo reply"}
            )
            self.assertEqual(code, 200)
            since_q = urllib.parse.urlencode({"chat_only": "1", "since": res["delivered_at"]})
            code, det_since = await asyncio.to_thread(_http_json, self.rs_base, "GET", f"/api/sessions/studio-lead/detail?{since_q}")
            self.assertEqual(code, 200)
            self.assertTrue(any(m["role"] == "assistant" and m["text"] == "Aligned demo reply" for m in det_since["chat"]))

            code, _ = await asyncio.to_thread(_http_json, self.rs_base, "POST", "/api/sessions/studio-lead/interrupt", {})
            self.assertEqual(code, 200)
            code, res = await asyncio.to_thread(_http_json, self.rs_base, "POST", "/api/sessions/studio-lead/pause", {"paused": True})
            self.assertEqual(code, 200)
            self.assertTrue(res["paused"])

            # Park + reopen (including cross-CLI reopen)
            code, res = await asyncio.to_thread(_http_json, self.rs_base, "POST", "/api/sessions/release-runner/park", {})
            self.assertEqual(code, 200)
            self.assertTrue(res["parked"])
            code, res = await asyncio.to_thread(
                _http_json, self.rs_base, "POST", "/api/sessions/release-runner/reopen", {"cli": "agy", "account": "agy"}
            )
            self.assertEqual(code, 200)
            self.assertTrue(res["resumed"])
            self.assertEqual(res["cli"], "agy")

            # Brief post, resolve, and 409 double-resolve prevention
            code, created = await asyncio.to_thread(
                _http_json,
                self.rs_base,
                "POST",
                "/api/briefs",
                {
                    "session": "kestrel-director",
                    "title": "Test brief",
                    "summary": "Pick A or B",
                    "refs": ["po://kestrel/renders/post-1#f=24"],
                    "choices": [{"label": "A", "image_url": "/apps/demo/compare-warm.svg"}, {"label": "B"}],
                    "replace_previous": False,
                },
            )
            self.assertEqual(code, 200)
            bid = created["brief"]["id"]
            code, resolved = await asyncio.to_thread(
                _http_json,
                self.rs_base,
                "POST",
                f"/api/briefs/{bid}/resolve",
                {"chosen_option": "A", "answer": "Ship A", "source": "deck"},
            )
            self.assertEqual(code, 200)
            self.assertTrue(resolved["delivered"])
            self.assertEqual(resolved["brief"]["status"], "resolved")
            self.assertEqual(resolved["brief"]["resolved_by"], "deck")

            code409, dup = await asyncio.to_thread(
                _http_json, self.rs_base, "POST", f"/api/briefs/{bid}/resolve", {"answer": "Again"}
            )
            self.assertEqual(code409, 409)
            self.assertTrue(dup["already_resolved"])

            # Resolving a brief whose session is parked succeeds with delivery_error (honest lists)
            code, res_parked = await asyncio.to_thread(
                _http_json, self.rs_base, "POST", "/api/briefs/brief-demo-07/resolve", {"answer": "Jump straight in"}
            )
            self.assertEqual(code, 200)
            self.assertFalse(res_parked["delivered"])
            self.assertIn("parked", res_parked.get("delivery_error", "").lower())

            # Proposal approve spawns new sessions in memory
            code, prop_res = await asyncio.to_thread(
                _http_json, self.rs_base, "POST", "/api/proposals/prop-demo-01/approve", {}
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(prop_res["spawned"]), 3)

            # Vault simulated Face ID challenge + approve + Mac-only 403 + freeze/unfreeze
            code_mac, mac_res = await asyncio.to_thread(
                _http_json, self.rs_base, "POST", "/api/vault/approvals/ap-demo-rel-04/challenge", {"action": "approve"}
            )
            self.assertEqual(code_mac, 403)
            self.assertTrue(mac_res["mac_only"])

            code, ch_res = await asyncio.to_thread(
                _http_json, self.rs_base, "POST", "/api/vault/approvals/ap-demo-push-01/challenge", {"action": "approve"}
            )
            self.assertEqual(code, 200)
            self.assertTrue(ch_res["challenge"]["simulated"])
            code, ap_res = await asyncio.to_thread(
                _http_json,
                self.rs_base,
                "POST",
                "/api/vault/approvals/ap-demo-push-01/approve",
                {"proof": {"action": "approve", "nonce": ch_res["challenge"]["nonce"], "simulated": True}},
            )
            self.assertEqual(code, 200)
            self.assertEqual(ap_res["status"], "done")

            code, fr = await asyncio.to_thread(_http_json, self.rs_base, "POST", "/api/vault/freeze", {"reason": "Test freeze"})
            self.assertEqual(code, 200)
            self.assertTrue(fr["vault"]["frozen"])
            code, uf = await asyncio.to_thread(_http_json, self.rs_base, "POST", "/api/vault/unfreeze", {})
            self.assertEqual(code, 200)
            self.assertTrue(uf["queued"])
            uf_id = uf["pending"]
            code, uf_ap = await asyncio.to_thread(_http_json, self.rs_base, "POST", f"/api/vault/approvals/{uf_id}/approve", {})
            self.assertEqual(code, 200)
            self.assertFalse(uf_ap["vault"]["frozen"])

            # X-Fleet-Remote-Client: 1 enforces 428 passkey step-up on high-impact actions
            code428, body428 = await asyncio.to_thread(
                _http_json,
                self.rs_base,
                "POST",
                "/api/accounts/claude-2/toggle",
                {"enabled": False},
                {"X-Fleet-Remote-Client": "1"},
            )
            self.assertEqual(code428, 428)
            self.assertTrue(body428["passkey_required"])

            code, opt_r = await asyncio.to_thread(_http_json, self.rs_base, "POST", "/api/webauthn/assert/options", {"action": "toggle-account"})
            self.assertEqual(code, 200)
            self.assertTrue(opt_r["options"]["simulated"])
            code, ver_r = await asyncio.to_thread(_http_json, self.rs_base, "POST", "/api/webauthn/assert/verify", {})
            self.assertEqual(code, 200)
            proof = ver_r["proof"]

            code200, tog_ok = await asyncio.to_thread(
                _http_json,
                self.rs_base,
                "POST",
                "/api/accounts/claude-2/toggle",
                {"enabled": False},
                {"X-Fleet-Remote-Client": "1", "X-Fleet-Passkey-Proof": proof},
            )
            self.assertEqual(code200, 200)
            self.assertFalse(tog_ok["account"]["enabled"])

            # Reset restores clean initial state
            code, _ = await asyncio.to_thread(_http_json, self.rs_base, "POST", "/api/demo/reset", {})
            self.assertEqual(code, 200)
            _, st_reset = await asyncio.to_thread(_http_json, self.rs_base, "GET", "/api/state")
            self.assertEqual(len(st_reset["sessions"]), 75)
            self.assertEqual(st_reset["vault"]["pending_count"], 4)

    async def test_demo_uploads_are_fully_isolated_in_memory(self) -> None:
        """Demo mode MUST never call fleetd.uploads, shutil.disk_usage, or send_message, and must write zero files to disk."""
        def _forbid(name: str) -> Any:
            def _boom(*args: Any, **kwargs: Any) -> Any:
                raise AssertionError(f"Live call {name} is forbidden in demo mode: {args} {kwargs}")
            return _boom

        with (
            mock.patch.object(live_uploads, "list_upload_state", side_effect=_forbid("uploads.list_upload_state")),
            mock.patch.object(live_uploads, "get_upload_status", side_effect=_forbid("uploads.get_upload_status")),
            mock.patch.object(live_uploads, "init_upload", side_effect=_forbid("uploads.init_upload")),
            mock.patch.object(live_uploads, "write_upload_chunk", side_effect=_forbid("uploads.write_upload_chunk")),
            mock.patch.object(live_uploads, "complete_upload", side_effect=_forbid("uploads.complete_upload")),
            mock.patch.object(live_uploads, "cancel_upload", side_effect=_forbid("uploads.cancel_upload")),
            mock.patch.object(live_uploads, "notify_upload_batch", side_effect=_forbid("uploads.notify_upload_batch")),
            mock.patch.object(live_uploads, "default_upload_destination", side_effect=_forbid("uploads.default_upload_destination")),
            mock.patch.object(live_server, "list_upload_state", side_effect=_forbid("server.list_upload_state")),
            mock.patch.object(live_server, "init_upload", side_effect=_forbid("server.init_upload")),
            mock.patch.object(live_server, "write_upload_chunk", side_effect=_forbid("server.write_upload_chunk")),
            mock.patch.object(live_server, "complete_upload", side_effect=_forbid("server.complete_upload")),
            mock.patch.object(live_server, "notify_upload_batch", side_effect=_forbid("server.notify_upload_batch")),
            mock.patch.object(live_messaging, "send_message", side_effect=_forbid("messaging.send_message")),
            mock.patch.object(shutil, "disk_usage", side_effect=_forbid("shutil.disk_usage")),
        ):
            for base, store, expected_free_gb in (
                (self.film_base, self.film_store, 640.0),
                (self.rs_base, self.rs_store, 612.4),
            ):
                code, up_st = await asyncio.to_thread(_http_json, base, "GET", "/api/uploads")
                self.assertEqual(code, 200)
                self.assertTrue(up_st["ok"])
                self.assertEqual(up_st["default_destination"], "inbox")
                dest_ids = [d["id"] for d in up_st["destinations"]]
                self.assertEqual(dest_ids[0], "inbox")
                allowed_ids = {"inbox"} | {p["slug"] for p in store.get_project_catalog()}
                self.assertTrue(set(dest_ids).issubset(allowed_ids), f"Unexpected non-fixture destination: {dest_ids}")
                self.assertAlmostEqual(up_st["disk"]["free_gb"], expected_free_gb, places=1)
                self.assertNotIn("/Users/", json.dumps(up_st))

            # Full resumable upload lifecycle stays 100% in-memory with real SHA-256 verification
            payload_bytes = b"synthetic-demo-frame-payload-" * 32
            sha = hashlib.sha256(payload_bytes).hexdigest()
            code, init_r = await asyncio.to_thread(
                _http_json,
                self.film_base,
                "POST",
                "/api/uploads/init",
                {"destination": "inbox", "filename": "sky-still.png", "size": len(payload_bytes)},
            )
            self.assertEqual(code, 200)
            uid = init_r["upload_id"]
            self.assertTrue(init_r["dest_dir"].startswith("uploads/inbox/"))
            self.assertFalse(init_r["dest_dir"].startswith("/"))

            code, ch_r, _ = await asyncio.to_thread(
                _http_raw,
                self.film_base,
                "PUT",
                f"/api/uploads/{uid}/chunk?offset=0",
                payload_bytes,
                {"Content-Type": "application/octet-stream"},
            )
            self.assertEqual(code, 200)
            self.assertEqual(ch_r["received_bytes"], len(payload_bytes))

            code, st_r = await asyncio.to_thread(_http_json, self.film_base, "GET", f"/api/uploads/{uid}")
            self.assertEqual(code, 200)
            self.assertEqual(st_r["upload"]["received_bytes"], len(payload_bytes))

            code, done_r = await asyncio.to_thread(
                _http_json,
                self.film_base,
                "POST",
                f"/api/uploads/{uid}/complete",
                {"client_sha256": sha},
            )
            self.assertEqual(code, 200)
            self.assertEqual(done_r["sha256"], sha)
            self.assertFalse(done_r["path"].startswith("/"))

            code, not_r = await asyncio.to_thread(
                _http_json,
                self.film_base,
                "POST",
                "/api/uploads/notify",
                {"dest_dir": done_r["display_dir"], "files": [{"filename": "sky-still.png", "size": len(payload_bytes)}]},
            )
            self.assertEqual(code, 200)
            self.assertFalse(not_r["notified"])

            # Over-capacity upload returns 507 without touching disk
            code507, _ = await asyncio.to_thread(
                _http_json,
                self.film_base,
                "POST",
                "/api/uploads/init",
                {"destination": "inbox", "filename": "huge.bin", "size": 900 * (1024 ** 3)},
            )
            self.assertEqual(code507, 507)

            # Cancel cleans up in-memory upload entry
            code, can_r = await asyncio.to_thread(_http_json, self.film_base, "DELETE", f"/api/uploads/{uid}")
            self.assertEqual(code, 200)
            self.assertTrue(can_r["cancelled"])

    async def test_film_scripted_clock_is_pure_function_of_time(self) -> None:
        # frame 0 (t = 0.0): Scene Book v4 updated Ch 1 opening (84 invented sessions, 12 marked story cast)
        code, st0 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"frame": 0, "fps": 60, "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        s0 = st0["state"]
        self.assertEqual(len(s0["sessions"]), 84)
        self.assertEqual(len(s0["demo"]["story_sessions"]), 12)
        self.assertEqual(sum(1 for s in s0["sessions"] if s.get("story_cast")), 12)
        self.assertEqual(s0["demo"]["frame"], 0)
        self.assertEqual(s0["demo"]["fps"], 60.0)
        self.assertTrue(s0["demo"]["hide_external_links"])
        self.assertEqual(len(s0["briefs"]), 0)
        self.assertIsNone(s0["demo"]["active_toast"])
        self.assertIsNone(s0["demo"]["open_sheet"])

        def _is_quota_limited(sess: dict[str, Any], *, expect_active_limit: bool = True) -> bool:
            base_ok = (
                sess.get("state") == "idle"
                and sess.get("stalled") is True
                and str(sess.get("stalled_reason") or "").startswith("Quota-limited:")
                and not sess.get("blocked_auth")
                and sess.get("blocked_dialog") is None
                and sess.get("api_error_status") is None
            )
            if not base_ok:
                return False
            lim = sess.get("limit")
            if expect_active_limit:
                return (
                    isinstance(lim, dict)
                    and lim.get("account") == "claude"
                    and lim.get("kind") == "5h"
                    and isinstance(lim.get("resets_at"), (int, float))
                    and lim.get("reset_text") == "5:17am"
                    and isinstance(lim.get("since"), (int, float))
                )
            return lim is None

        self.assertTrue(s0["capabilities"].get("session_limit"))
        self.assertTrue(all(s.get("limit") is None for s in s0["sessions"]))

        # Ch 1 (t = 4.0, frame 240): 3:30 AM — Claude hits 100% and ALL 20 Claude sessions stop continuously (real watchdog quota-limit + session.limit shape)
        code, st_u = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"frame": 240, "fps": 60, "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_u["state"]["demo"]["clock_display"], "3:30 AM")
        self.assertEqual(st_u["state"]["demo"]["clock_24h"], "03:30")
        self.assertEqual(st_u["state"]["accounts"][0]["five_hour_pct"], 100.0)
        self.assertEqual(st_u["state"]["accounts"][0]["five_hour_reset_in_sec"], 6420.0)
        claude_at_4 = [s for s in st_u["state"]["sessions"] if s["account"] == "claude"]
        non_claude_at_4 = [s for s in st_u["state"]["sessions"] if s["account"] != "claude"]
        self.assertEqual(len(claude_at_4), 20)
        self.assertTrue(all(_is_quota_limited(s, expect_active_limit=True) for s in claude_at_4))
        self.assertTrue(all(s.get("limit") is None for s in non_claude_at_4))
        self.assertFalse(any(s.get("state") == "blocked:auth" or s.get("blocked_auth") for s in st_u["state"]["sessions"]))

        # Verify /api/events SSE passes sessions[].limit and capabilities.session_limit through intact
        def _read_first_sse_state(base_url: str) -> dict[str, Any]:
            with urllib.request.urlopen(f"{base_url}/api/events", timeout=5.0) as resp:
                for raw_ln in resp:
                    ln = raw_ln.decode("utf-8", errors="replace").strip()
                    if ln.startswith("data: "):
                        return json.loads(ln[6:])
            raise AssertionError("No SSE data frame received from /api/events")

        sse_st4 = await asyncio.to_thread(_read_first_sse_state, self.film_base)
        self.assertTrue((sse_st4.get("capabilities") or {}).get("session_limit"))
        sse_claude = [s for s in sse_st4.get("sessions") or [] if s.get("account") == "claude"]
        self.assertEqual(len(sse_claude), 20)
        self.assertTrue(all(_is_quota_limited(s, expect_active_limit=True) for s in sse_claude))

        # Ch 1 stop 2 & stop 3: Vault waiting (atlas-director on Codex) + human-check waiting (quartz-ui on Antigravity)
        code, st_v = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch1-stop-vault", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        ad_v = next(s for s in st_v["state"]["sessions"] if s["name"] == "atlas-director")
        self.assertEqual(ad_v["cli"], "codex")
        self.assertEqual(ad_v["state"], "needs-you")

        code, st_c = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch1-stop-captcha", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        tui_c = next(s for s in st_c["state"]["sessions"] if s["name"] == "quartz-ui")
        self.assertEqual(tui_c["state"], "needs-you")
        self.assertTrue(tui_c.get("blocked_dialog"))

        # Ch 2 (T01): Claude stays CONTINUOUSLY out from t=4.0 until 5:17 AM reset (no mid-limit resume!)
        code, st_ch2 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch2-landing", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_ch2["state"]["accounts"][0]["five_hour_pct"], 100.0)
        self.assertTrue(all(_is_quota_limited(s) for s in st_ch2["state"]["sessions"] if s["account"] == "claude"))

        # Ch 3 (G2 / T02): Blocked device card -> Face ID enroll sheet -> enrolled ("your laptop" + copy.js toast)
        code, st_blk = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch3-device-blocked", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_blk["state"]["accounts"][0]["five_hour_pct"], 100.0)
        self.assertTrue(st_blk["state"]["demo"]["blocked_device_card"]["visible"])
        self.assertEqual(st_blk["state"]["demo"]["blocked_device_card"]["label"], "your laptop")
        self.assertEqual(len(st_blk["state"]["security"]["trusted_devices"]["pending"]), 1)

        code, st_fid = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch3-device-faceid", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_fid["state"]["demo"]["open_sheet"], "enroll")
        self.assertEqual(st_fid["state"]["demo"]["enroll_device"]["label"], "your laptop")

        code, st_enr = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch3-device-enrolled", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_enr["state"]["security"]["trusted_devices"]["pending"], [])
        self.assertTrue(any(d["label"] == "your laptop" for d in st_enr["state"]["security"]["trusted_devices"]["enrolled"]))
        self.assertIsNone(st_enr["state"]["demo"]["open_sheet"])
        self.assertEqual((st_enr["state"]["demo"]["active_toast"] or {}).get("message"), "Allowed your laptop")

        # Ch 4 (G3 / T03–T04): Opens on "Claude is out." while Antigravity crosses "Getting low" (<=20% left) live in u3; Move moves quartz-api only (19 stay stopped)
        code, st_uopen = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch4-usage-open", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_uopen["state"]["accounts"][0]["five_hour_pct"], 100.0)
        self.assertEqual(st_uopen["state"]["accounts"][2]["five_hour_pct"], 78.0)  # 22% left (normal)

        code, st_u90 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch4-usage-90pct", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_u90["state"]["accounts"][0]["five_hour_pct"], 100.0)
        self.assertGreaterEqual(st_u90["state"]["accounts"][2]["five_hour_pct"], 80.0)  # <=20% left ("Getting low")
        self.assertLess(st_u90["state"]["accounts"][2]["five_hour_pct"], 90.0)

        code, st_ulim = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch4-usage-limit", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertIsNone(st_ulim["state"]["demo"]["active_toast"])  # no toast for Claude limit
        claude_at_156 = [s for s in st_ulim["state"]["sessions"] if s["account"] == "claude"]
        self.assertEqual(len(claude_at_156), 20)
        self.assertTrue(all(_is_quota_limited(s) for s in claude_at_156))
        self.assertTrue(all(s["stalled_idle_min"] >= 2 for s in claude_at_156))

        code, st_mp = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch4-move-picker", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_mp["state"]["demo"]["open_sheet"], "handoff")
        self.assertEqual(st_mp["state"]["demo"]["handoff_ui"]["session"], "quartz-api")

        code, st_mv = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch4-move-active", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual((st_mv["state"]["demo"]["active_toast"] or {}).get("message"), "Handed off to Codex")
        api_mv = next(s for s in st_mv["state"]["sessions"] if s["name"] == "quartz-api")
        self.assertEqual(api_mv["cli"], "codex")
        self.assertEqual(api_mv["account"], "codex")
        self.assertEqual(api_mv["state"], "working")
        self.assertFalse(api_mv["stalled"])
        self.assertIsNone(api_mv.get("limit"))
        self.assertIsNone(api_mv.get("api_error_status"))
        rem_claude = [s for s in st_mv["state"]["sessions"] if s["account"] == "claude"]
        self.assertEqual(len(rem_claude), 19)
        self.assertTrue(all(_is_quota_limited(s, expect_active_limit=True) for s in rem_claude))

        # Ch 5 (G4/G5/G6 / T05–T07): Vault push -> 120s ticking challenge -> approved (exact log order) -> Freeze (0 notices)/Unfreeze -> Agent Mode
        code, st_vc1 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"t": 208.0, "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_vc1["state"]["demo"]["open_sheet"], "vault-confirm")
        self.assertEqual(st_vc1["state"]["demo"]["vault_confirm"]["countdown_text"], "2:00")
        self.assertEqual(st_vc1["state"]["demo"]["vault_confirm_challenge"]["id"], "ap-15edd6d1ec")
        self.assertEqual(st_vc1["state"]["vault"]["agent_mode"]["delegates"], {"atlas-lead": ["demo"]})
        self.assertEqual(st_vc1["state"]["vault"]["audit_verified"]["message"], "audit log intact")

        code, st_vc2 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"t": 211.0, "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_vc2["state"]["demo"]["vault_confirm"]["countdown_text"], "1:57")

        code, st_vap = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch5-vault-approved", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_vap["state"]["vault"]["pending_count"], 0)
        self.assertEqual(st_vap["state"]["vault"]["last_outcome"]["status"], "done")
        self.assertEqual((st_vap["state"]["demo"]["active_toast"] or {}).get("message"), "Approved")
        self.assertIsNone(st_vap["state"]["demo"]["open_sheet"])
        audit_pairs = [(e["action"], e["result"]) for e in st_vap["state"]["vault"]["audit"][:7]]
        self.assertEqual(
            audit_pairs,
            [
                ("run", "exit 0"),
                ("run", "started"),
                ("run", "first-use"),
                ("push", "ok"),
                ("approve", "ok"),
                ("challenge", "approve"),
                ("push", "queued"),
            ],
        )

        code, st_fr = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch5-vault-freeze", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertTrue(st_fr["state"]["vault"]["frozen"])
        self.assertEqual(st_fr["state"]["vault"]["alerts"], [])
        audit_seqs = {e["seq"] for e in st_fr["state"]["vault"]["audit"]}
        self.assertIn(27, audit_seqs)
        self.assertNotIn(18, audit_seqs)
        self.assertNotIn(35, audit_seqs)

        code, st_uf = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch5-vault-unfrozen", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertFalse(st_uf["state"]["vault"]["frozen"])

        code, st_am_start = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch5-agent-mode-on-start", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertTrue(st_am_start["state"]["vault"]["agent_mode"]["on"])
        self.assertIsNone(st_am_start["state"]["vault"].get("last_outcome"))

        code, st_am_off = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch5-agent-mode-off", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertFalse(st_am_off["state"]["vault"]["agent_mode"]["on"])
        self.assertIsNone(st_am_off["state"]["vault"].get("last_outcome"))

        code, st_am_on = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch5-agent-mode-restored", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertTrue(st_am_on["state"]["vault"]["agent_mode"]["on"])

        # Ch 6 (G7 / T08): o3 Face ID unlock -> open (3:00 timer) -> 2x zoom/pan -> o8 moved-page refusal -> refresh -> tap -> verified -> done
        code, st_ot_req = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch6-onetap-requested", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_ot_req["state"]["one_tap"]["count"], 1)
        self.assertEqual(st_ot_req["state"]["demo"]["tap_cards"][0]["title"], "A page needs your tap")
        self.assertFalse(st_ot_req["state"]["one_tap"]["requests"][0]["unlocked"])
        self.assertFalse(st_ot_req["state"]["demo"]["tap_view"]["unlocked"])
        self.assertIsNone(st_ot_req["state"]["demo"]["open_sheet"])
        self.assertIsNone(st_ot_req["state"]["vault"].get("last_outcome"))

        code, st_ot_fid = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch6-onetap-faceid", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_ot_fid["state"]["demo"]["open_sheet"], "onetap-faceid")
        self.assertEqual(st_ot_fid["state"]["demo"]["face_id_sheet"]["tap_id"], "tap-film-01")
        self.assertFalse(st_ot_fid["state"]["one_tap"]["requests"][0]["unlocked"])
        self.assertFalse(st_ot_fid["state"]["demo"]["tap_view"]["unlocked"])

        code, st_ot0 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch6-onetap-open", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_ot0["state"]["one_tap"]["count"], 1)
        self.assertTrue(st_ot0["state"]["one_tap"]["requests"][0]["unlocked"])
        self.assertTrue(st_ot0["state"]["demo"]["tap_view"]["unlocked"])
        self.assertAlmostEqual(st_ot0["state"]["demo"]["tap_view"]["zoom"], 2.2, places=2)
        self.assertAlmostEqual(st_ot0["state"]["demo"]["tap_view"]["panX"], 48.0, places=1)
        self.assertEqual(st_ot0["state"]["demo"]["onetap"]["countdown_text"], "3:00")
        self.assertEqual(st_ot0["state"]["demo"]["tap_view"]["image_url"], "/apps/demo/onetap-frame-idle.svg")

        # Verify One Tap relay API routes enforce real step-up AND keep unlock cookie valid for subsequent /frame & /input calls
        tap_hdrs = {"Origin": self.film_base, "X-Fleet-Tap": "1"}
        code, tap_p = await asyncio.to_thread(_http_json, self.film_base, "POST", "/api/agent-browser/tap/pending", {}, tap_hdrs)
        self.assertEqual(code, 200)
        self.assertEqual(tap_p["count"], 1)
        code428, body428 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/agent-browser/tap/open", {"id": "tap-film-01"}, tap_hdrs
        )
        self.assertEqual(code428, 428)
        self.assertTrue(body428.get("passkey_required"))
        code_v, ver_v = await asyncio.to_thread(_http_json, self.film_base, "POST", "/api/webauthn/assert/verify", {})
        self.assertEqual(code_v, 200)
        code, tap_f, open_hdrs = await asyncio.to_thread(
            _http_raw,
            self.film_base,
            "POST",
            "/api/agent-browser/tap/open",
            json.dumps({"id": "tap-film-01"}).encode("utf-8"),
            {**tap_hdrs, "Content-Type": "application/json", "X-Fleet-Passkey-Proof": ver_v["proof"]},
        )
        self.assertEqual(code, 200)
        self.assertEqual(tap_f["image_url"], "/apps/demo/onetap-frame-idle.svg")
        self.assertGreater(float(tap_f["expires"]), time.time() + 10.0)
        set_cookie = open_hdrs.get("set-cookie", "")
        self.assertIn("fleet_tap_session=", set_cookie)
        m_age = re.search(r"Max-Age=(\d+)", set_cookie)
        self.assertIsNotNone(m_age, f"Expected Max-Age in {set_cookie!r}")
        self.assertGreaterEqual(int(m_age.group(1)), 100)
        tap_cookie = set_cookie.split(";", 1)[0]

        # Follow-up /frame and /input with ONLY the unlock cookie (no second passkey proof) MUST return 200!
        code_fr, tap_fr2 = await asyncio.to_thread(
            _http_json,
            self.film_base,
            "POST",
            "/api/agent-browser/tap/frame",
            {"id": "tap-film-01"},
            {**tap_hdrs, "Cookie": tap_cookie},
        )
        self.assertEqual(code_fr, 200)
        self.assertTrue(tap_fr2["unlocked"])
        code_in, tap_in = await asyncio.to_thread(
            _http_json,
            self.film_base,
            "POST",
            "/api/agent-browser/tap/input",
            {"id": "tap-film-01", "x": 0.36, "y": 0.54},
            {**tap_hdrs, "Cookie": tap_cookie},
        )
        self.assertEqual(code_in, 200)
        self.assertTrue(tap_in["verified"])

        code, st_ot_ref = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch6-onetap-tap-refused", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertTrue(st_ot_ref["state"]["demo"]["tap_view"]["refused"])
        self.assertTrue(st_ot_ref["state"]["demo"]["tap_view"]["moved"])
        self.assertEqual(st_ot_ref["state"]["demo"]["tap_view"]["image_url"], "/apps/demo/onetap-frame-moved.svg")

        code, st_ot_rfr = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch6-onetap-frame-refresh", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertFalse(st_ot_rfr["state"]["demo"]["tap_view"]["refused"])
        self.assertFalse(st_ot_rfr["state"]["demo"]["tap_view"]["moved"])
        self.assertEqual(st_ot_rfr["state"]["demo"]["tap_view"]["image_url"], "/apps/demo/onetap-frame-idle.svg")

        # Mid o5 pinch-out reaches 1.0x whole page before pinching back in to 2.4x
        code, st_ot_out = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"t": 307.0, "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertAlmostEqual(st_ot_out["state"]["demo"]["tap_view"]["zoom"], 1.0, places=2)
        self.assertAlmostEqual(st_ot_out["state"]["demo"]["tap_view"]["panX"], 0.0, places=1)

        code, st_ot_tap = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch6-onetap-tap", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertAlmostEqual(st_ot_tap["state"]["demo"]["tap_view"]["zoom"], 2.4, places=2)
        self.assertIsNotNone(st_ot_tap["state"]["demo"]["tap_view"]["ripple"])
        self.assertEqual(st_ot_tap["state"]["demo"]["tap_view"]["image_url"], "/apps/demo/onetap-frame-tapped.svg")

        code, st_ot_ver = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch6-onetap-verified", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertTrue(st_ot_ver["state"]["demo"]["tap_view"]["verified"])
        self.assertEqual(st_ot_ver["state"]["demo"]["tap_view"]["image_url"], "/apps/demo/onetap-frame-verified.svg")

        code, st_ot_done = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch6-onetap-done", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_ot_done["state"]["one_tap"]["count"], 0)
        self.assertIsNone(st_ot_done["state"]["demo"]["tap_view"])
        self.assertIsNone(st_ot_done["state"]["demo"]["active_toast"])  # no toast on One Tap Done

        # Ch 7 (6:03..6:37, k1–k4): network error + continue + 2nd error brief + k3 (19 Claude still stopped!) + quiet team nudge
        code, st_ne = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch7-net-error-2", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertTrue(any(b["id"] == "brief-film-net-01" and b["status"] == "open" for b in st_ne["state"]["briefs"]))

        code, st_k3 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch7-usage-no-retry", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        k3_claude = [s for s in st_k3["state"]["sessions"] if s["account"] == "claude"]
        self.assertEqual(len(k3_claude), 19)
        self.assertTrue(all(_is_quota_limited(s) for s in k3_claude))

        code, st_tq = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch7-team-quiet", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_tq["state"]["demo"]["team_quiet"]["phase"], "quiet")

        # 2-second fast-forward (395.0..397.0): 3:36 AM -> 5:17 AM reset -> 5:18 AM; 19 Claude stay STILL after reset!
        code, st_ff0 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch8-clock-ff-start", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertTrue(st_ff0["state"]["demo"]["clock_fast_forwarding"])
        self.assertEqual(st_ff0["state"]["accounts"][0]["five_hour_pct"], 100.0)

        code, st_rst = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch8-claude-reset", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_rst["state"]["demo"]["clock_display"], "5:18 AM")
        self.assertFalse(st_rst["state"]["demo"]["clock_fast_forwarding"])
        self.assertEqual(st_rst["state"]["accounts"][0]["five_hour_pct"], 0.0)
        self.assertEqual(st_rst["state"]["accounts"][0]["five_hour_reset_text"], "4h 59m")
        self.assertEqual(st_rst["state"]["accounts"][1]["five_hour_pct"], 62.0)
        self.assertEqual(st_rst["state"]["accounts"][2]["five_hour_pct"], 18.0)  # Antigravity reset at 4:15 AM during jump
        self.assertEqual(st_rst["state"]["accounts"][2]["five_hour_reset_text"], "3h 57m")
        still_waiting = [s for s in st_rst["state"]["sessions"] if s["account"] == "claude"]
        self.assertEqual(len(still_waiting), 19)
        # After 5:17 AM window reset, session.limit clears to None while sessions stay stopped on floor until messaged
        self.assertTrue(all(_is_quota_limited(s, expect_active_limit=False) for s in still_waiting))

        # Ch 8 (6:37..8:49): a2 wakes chief-of-staff (project="") alone; a4 fans out staggered (410.75..411.88s) waking all 18 Claude windows!
        code, st_a2 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch8-cos-message", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        cos_a2 = next(s for s in st_a2["state"]["sessions"] if s["name"] == "chief-of-staff")
        self.assertEqual(cos_a2["project"], "")
        self.assertEqual(cos_a2["cli"], "claude")
        self.assertEqual(cos_a2["state"], "working")
        self.assertFalse(cos_a2["stalled"])
        self.assertIsNone(cos_a2.get("limit"))
        self.assertIsNone(cos_a2.get("api_error_status"))
        other_claude_a2 = [s for s in st_a2["state"]["sessions"] if s["account"] == "claude" and s["name"] != "chief-of-staff"]
        self.assertEqual(len(other_claude_a2), 18)
        self.assertTrue(all(_is_quota_limited(s, expect_active_limit=False) for s in other_claude_a2))
        self.assertTrue(any(s["name"] == "quartz-director" for s in other_claude_a2))

        # Staggered fan-out: quartz-director wakes at f=24645 (410.75s), all 18 awake by 412.0s
        code, st_a4_mid = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"frame": 24645, "fps": 60, "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        qd_mid = next(s for s in st_a4_mid["state"]["sessions"] if s["name"] == "quartz-director")
        self.assertEqual(qd_mid["state"], "working")
        code, st_a4 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"t": 412.0, "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        all_claude_a4 = [s for s in st_a4["state"]["sessions"] if s["account"] == "claude"]
        self.assertEqual(len(all_claude_a4), 19)
        self.assertTrue(all(s["state"] == "working" and not s["stalled"] and s.get("limit") is None and s.get("api_error_status") is None for s in all_claude_a4))

        # Ch 8 floor beats a5 (solstice-compositor -> solstice-director), a6 (solstice-director -> solstice-camera paste), a8 (quartz-qa -> chief-of-staff)
        sess_names_a4 = {s["name"] for s in st_a4["state"]["sessions"]}
        for req_name in ("solstice-director", "solstice-camera", "solstice-compositor", "quartz-qa", "chief-of-staff"):
            self.assertIn(req_name, sess_names_a4)
        code, st_a6p = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch8-a6-paste", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        scam_p = next(s for s in st_a6p["state"]["sessions"] if s["name"] == "solstice-camera")
        self.assertTrue(scam_p.get("pending_enter_draft"))
        code, st_a6t = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch8-a6-taken", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        scam_t = next(s for s in st_a6t["state"]["sessions"] if s["name"] == "solstice-camera")
        self.assertIsNone(scam_t.get("pending_enter_draft"))

        code, st_a8 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch8-draft-wait", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        cos_a8 = next(s for s in st_a8["state"]["sessions"] if s["name"] == "chief-of-staff")
        self.assertTrue(cos_a8.get("pending_enter_draft"))
        code, st_a8t = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch8-a8-taken", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        cos_a8t = next(s for s in st_a8t["state"]["sessions"] if s["name"] == "chief-of-staff")
        self.assertIsNone(cos_a8t.get("pending_enter_draft"))
        self.assertIn("390px", cos_a8t.get("last_snippet") or "")

        # Ch 8 (a9–a12, T09–T10): PO-free sky brief with 2 picture choices + proposal spawns 3 sessions (84 -> 87)
        code, st_br_a = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"frame": 27360, "fps": 60, "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        s_br_a = st_br_a["state"]
        self.assertTrue(s_br_a["demo"]["briefs_open"])
        b_film = [b for b in s_br_a["briefs"] if b["id"] == "brief-film-01" and b["status"] == "open"]
        self.assertEqual(len(b_film), 1)
        self.assertEqual(b_film[0]["po_link"], "")
        self.assertEqual(b_film[0]["refs"], [])
        self.assertTrue(all(c.get("image_url") for c in b_film[0]["choices"]))

        code, st_br_res = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch8-agents-brief-resolved", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual((st_br_res["state"]["demo"]["active_toast"] or {}).get("message"), "Sent to solstice-director")

        code, st_prop_fid = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch8-proposal-faceid", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(st_prop_fid["state"]["demo"]["frame"], 29280)
        self.assertEqual(st_prop_fid["state"]["demo"]["open_sheet"], "proposal-faceid")
        prop_fid_sheet = st_prop_fid["state"]["demo"]["face_id_sheet"] or {}
        self.assertEqual(prop_fid_sheet.get("kind"), "proposal_approve")
        self.assertEqual(prop_fid_sheet.get("proposal_id"), "prop-film-01")
        self.assertNotIn("title", prop_fid_sheet)
        self.assertNotIn("subtitle", prop_fid_sheet)
        self.assertEqual(len(st_prop_fid["state"]["sessions"]), 84)

        for mk, expected_n in (("ch8-proposal-launch-1", 85), ("ch8-proposal-launch-2", 86), ("ch8-proposal-launch-3", 87)):
            code, st_sp = await asyncio.to_thread(
                _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": mk, "paused": True, "include_state": True}
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(st_sp["state"]["sessions"]), expected_n)
            if mk == "ch8-proposal-launch-1":
                self.assertIsNone(st_sp["state"]["demo"]["open_sheet"])
                self.assertIsNone(st_sp["state"]["demo"]["face_id_sheet"])
                self.assertEqual((st_sp["state"]["demo"]["active_toast"] or {}).get("message"), "Started 3 sessions")

        # Stills overlay (fixtures/overlays/deck-pair-stills.json): adds 1 signed-out session + 3-request One Tap queue, 0 leak violations
        stills_ov_path = REPO_ROOT / "fixtures" / "overlays" / "deck-pair-stills.json"
        stills_ov = json.loads(stills_ov_path.read_text(encoding="utf-8"))
        stills_store = DemoStore.from_file(REPO_ROOT / "fixtures" / "film.json", overlay=stills_ov, strict_scan=True)
        stills_store.set_clock(t=22.0, paused=True)
        st_s22 = stills_store.build_state_payload()
        self.assertEqual(st_s22["one_tap"]["count"], 0)
        fui = next(s for s in st_s22["sessions"] if s["name"] == "folio-ui")
        self.assertEqual(fui["state"], "blocked:auth")
        self.assertTrue(fui.get("blocked_auth"))
        self.assertIsNone(fui.get("limit"))
        stills_store.set_clock(t=295.0, paused=True)
        st_s295 = stills_store.build_state_payload()
        self.assertEqual(st_s295["one_tap"]["count"], 3)
        self.assertEqual([r["id"] for r in st_s295["one_tap"]["requests"]], ["tap-film-01", "tap-still-02", "tap-still-03"])
        self.assertEqual(scan_for_leaks(st_s295, path="stills_overlay@295", check_film_rules=True), [])

        # Ch 9 & Ch 10 (T12–T13): still working + post-pair arrival
        code, st_ch10 = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"marker": "ch10-post-pair", "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertTrue(st_ch10["state"]["demo"]["post_pair_arrival"]["active"])
        self.assertEqual(len(st_ch10["state"]["sessions"]), 87)

        # Every one of the 12 story cast sessions has progressive work lines & synced chat by t=548s
        for sname in s0["demo"]["story_sessions"]:
            c_det, det = await asyncio.to_thread(_http_json, self.film_base, "GET", f"/api/sessions/{sname}/detail")
            self.assertEqual(c_det, 200)
            min_lines = 40 if det["session"]["account"] == "claude" else 60
            self.assertGreaterEqual(len(det["terminal_lines"]), min_lines, f"Expected >={min_lines} floor lines on {sname}")
            self.assertGreaterEqual(len(det["chat"]), 15, f"Expected >=15 synced chat turns on {sname}")

        # Backward seek back to frame 27360 (t = 456.0) MUST produce byte-identical state JSON!
        code, st_br_b = await asyncio.to_thread(
            _http_json, self.film_base, "POST", "/api/demo/clock", {"frame": 27360, "fps": 60, "paused": True, "include_state": True}
        )
        self.assertEqual(code, 200)
        self.assertEqual(
            json.dumps(s_br_a, sort_keys=True),
            json.dumps(st_br_b["state"], sort_keys=True),
        )

    async def test_film_po_sessions_provider_timeline(self) -> None:
        overlay = {
            "note_ref": "po://01-the-end-of-the-show/renders/m-shot04-v1#f=3132",
            "reply_text": "Scaled the avenue sign 1.45x at frame 3,132 and exported m-shot04-v2.",
            "question_ref": "po://01-the-end-of-the-show/renders/m-shot04-v2#f=3132",
            "question_title": "Pick the sign glow for frame 3,132",
            "question_summary": "Two real renders from the filming run.",
            "choice_a_label": "Option A · Crisp cool",
            "choice_a_image": "http://127.0.0.1:7478/api/media/m-still-a/file",
            "choice_b_label": "Option B · Warm marquee",
            "choice_b_image": "http://127.0.0.1:7478/api/media/m-still-b/file",
        }
        po_fixture_path = REPO_ROOT / "fixtures" / "film-po.json"
        if not po_fixture_path.is_file():
            self.skipTest("optional film-po.json fixture not present")
        po_store = DemoStore.from_file(po_fixture_path, strict_scan=True, overlay=overlay)
        po_srv = DemoFleetHTTPServer(po_store, host="127.0.0.1", port=0, strict_scan=True, auto_reply=False)
        await po_srv.start()
        po_base = f"http://127.0.0.1:{po_srv.actual_port()}"
        try:
            # Opening: 10 sessions across 8 public projects (exact folder join), eots-director working, 9:41 AM
            code, sp0 = await asyncio.to_thread(_http_json, po_base, "GET", "/api/sessions-provider")
            self.assertEqual(code, 200)
            self.assertEqual(sp0["capabilities"]["version"], 1)
            self.assertEqual(len(sp0["sessions"]), 10)
            self.assertEqual(len(sp0["projects"]), 8)
            self.assertEqual(sp0["projects"][0]["folder"], "01-the-end-of-the-show")
            ed0 = next(s for s in sp0["sessions"] if s["name"] == "eots-director")
            self.assertEqual(ed0["state"], "working")
            self.assertEqual(ed0["project"], "01-the-end-of-the-show")

            # po-note-sent: PO note arrives with overlay note_ref kept verbatim
            await asyncio.to_thread(_http_json, po_base, "POST", "/api/demo/clock", {"marker": "po-note-sent", "paused": True})
            code, det_note = await asyncio.to_thread(_http_json, po_base, "GET", "/api/sessions/eots-director/detail?chat_only=1")
            self.assertEqual(code, 200)
            self.assertTrue(
                any("po://01-the-end-of-the-show/renders/m-shot04-v1#f=3132" in (m.get("text") or "") for m in det_note["chat"])
            )

            # po-note-replied: overlaid real-run reply comes back cleanly
            await asyncio.to_thread(_http_json, po_base, "POST", "/api/demo/clock", {"marker": "po-note-replied", "paused": True})
            code, det_rep = await asyncio.to_thread(_http_json, po_base, "GET", "/api/sessions/eots-director/detail?chat_only=1")
            self.assertEqual(code, 200)
            self.assertTrue(any("m-shot04-v2" in (m.get("text") or "") for m in det_rep["chat"]))

            # po-brief-question: brief with TWO overlaid picture choices + po:// ref flips presence working -> waiting
            await asyncio.to_thread(_http_json, po_base, "POST", "/api/demo/clock", {"marker": "po-brief-question", "paused": True})
            code, sp_q = await asyncio.to_thread(_http_json, po_base, "GET", "/api/sessions-provider")
            self.assertEqual(code, 200)
            ed_q = next(s for s in sp_q["sessions"] if s["name"] == "eots-director")
            self.assertEqual(ed_q["state"], "waiting")
            code_st, st_q = await asyncio.to_thread(_http_json, po_base, "GET", "/api/state")
            self.assertEqual(code_st, 200)
            self.assertEqual(next(s for s in st_q["sessions"] if s["name"] == "eots-director")["state"], "needs-you")
            b_open = [b for b in sp_q["briefs"] if b["id"] == "brief-po-01" and b["status"] == "open"]
            self.assertEqual(len(b_open), 1)
            self.assertEqual(b_open[0]["title"], "Pick the sign glow for frame 3,132")
            self.assertEqual(b_open[0]["po_link"], "#/01-the-end-of-the-show/renders?piece=m-shot04-v2")
            self.assertEqual(len(b_open[0]["choices"]), 2)
            self.assertEqual(b_open[0]["choices"][0]["image_url"], "http://127.0.0.1:7478/api/media/m-still-a/file")
            self.assertEqual(b_open[0]["choices"][1]["label"], "Option B · Warm marquee")
            self.assertIn("po://01-the-end-of-the-show/renders/m-shot04-v2#f=3132", b_open[0]["refs"])

            # po-brief-answered-b: resolves auto-synced Option B and flips presence waiting -> working
            await asyncio.to_thread(_http_json, po_base, "POST", "/api/demo/clock", {"marker": "po-brief-answered-b", "paused": True})
            code, sp_res = await asyncio.to_thread(_http_json, po_base, "GET", "/api/sessions-provider")
            self.assertEqual(code, 200)
            ed_res = next(s for s in sp_res["sessions"] if s["name"] == "eots-director")
            self.assertEqual(ed_res["state"], "working")
            self.assertEqual([b for b in sp_res["briefs"] if b["status"] == "open"], [])
            resolved_b = [b for b in sp_res["recent_resolved_briefs"] if b["id"] == "brief-po-01"]
            self.assertEqual(len(resolved_b), 1)
            self.assertEqual(resolved_b[0]["chosen_option"], "Option B · Warm marquee")
        finally:
            await po_srv.close()

    async def test_sessions_provider_sse_pushes_on_mutation(self) -> None:
        port = self.rs_srv.actual_port()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(b"GET /api/sessions-provider/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            await writer.drain()
            # Read response headers
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                if line in (b"\r\n", b"\n", b""):
                    break
            # Read initial data frame
            first_payload = None
            for _ in range(10):
                line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                if line.startswith(b"data: "):
                    first_payload = json.loads(line[6:].decode("utf-8"))
                    break
            self.assertIsNotNone(first_payload)
            orig_brief_count = len(first_payload["briefs"])

            # Mutate via POST /api/briefs and verify immediate SSE push
            await asyncio.to_thread(
                _http_json,
                self.rs_base,
                "POST",
                "/api/briefs",
                {"session": "kestrel-ios", "title": "SSE push test", "summary": "Verify instant SSE push", "replace_previous": False},
            )
            second_payload = None
            for _ in range(10):
                line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                if line.startswith(b"data: "):
                    second_payload = json.loads(line[6:].decode("utf-8"))
                    break
            self.assertIsNotNone(second_payload)
            self.assertEqual(len(second_payload["briefs"]), orig_brief_count + 1)
        finally:
            writer.close()


class TestLiveServerSecurityInvariants(unittest.IsolatedAsyncioTestCase):
    """Prove the live server side: demo hooks can NEVER activate or bypass Face ID on live Fleet."""

    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-live-sec-test-")
        self._orig_state_dir = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = self._td.name

        fake_usage = {
            "accounts": [],
            "system": {
                "disk_free_gb": 500.0,
                "disk_total_gb": 1000.0,
                "caffeinate_running": True,
                "tailscale_ip": None,
                "tailscale_dns": None,
                "tailscale_https_capable": False,
                "tailscale_https_active": False,
            },
            "updated_at": 1797240000.0,
        }
        self._patches = [
            mock.patch.object(live_server, "collect_all_usage", return_value=fake_usage),
            mock.patch.object(live_server, "list_sessions", return_value=[]),
            mock.patch.object(live_server, "list_parked_sessions", return_value=[]),
            mock.patch.object(live_server, "list_proposals", return_value=[]),
            mock.patch.object(live_server, "list_briefs", return_value=[]),
            mock.patch.object(live_server, "annotate_sessions_with_watchdog", return_value={}),
            mock.patch.object(live_server, "load_project_metadata", return_value={}),
            mock.patch.object(live_server, "list_unstarted_manifest_sessions", return_value=[]),
            mock.patch.object(live_server, "agent_browser_status", return_value={"running": False}),
            mock.patch.object(live_server, "collect_vault_state", return_value={"available": False}),
            mock.patch.object(live_server, "collect_extension_state_fields", return_value={}),
            mock.patch.object(live_server, "get_bug_reports_payload", return_value={"reports": []}),
            mock.patch.object(live_server, "list_workspaces", return_value=[]),
            mock.patch.object(live_server, "list_peers", return_value=[]),
        ]
        for p in self._patches:
            p.start()

        self.live_srv = FleetHTTPServer(host="127.0.0.1", port=0)
        await self.live_srv.start()
        assert self.live_srv.server and self.live_srv.server.sockets
        self.live_port = int(self.live_srv.server.sockets[0].getsockname()[1])
        self.live_base = f"http://127.0.0.1:{self.live_port}"

    async def asyncTearDown(self) -> None:
        await self.live_srv.close()
        for p in reversed(self._patches):
            p.stop()
        if self._orig_state_dir is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._orig_state_dir
        self._td.cleanup()

    async def test_live_server_never_emits_demo_or_project_catalog_and_rejects_simulated_face_id(self) -> None:
        self.assertFalse(self.live_srv.demo_mode)

        # 1. Live /api/state and /api/sessions-provider NEVER emit state.demo or project_catalog
        code, st = await asyncio.to_thread(_http_json, self.live_base, "GET", "/api/state")
        self.assertEqual(code, 200)
        self.assertNotIn("demo", st)
        self.assertNotIn("project_catalog", st)

        code, sp = await asyncio.to_thread(_http_json, self.live_base, "GET", "/api/sessions-provider")
        self.assertEqual(code, 200)
        self.assertNotIn("demo", sp)
        self.assertNotIn("project_catalog", sp)

        # 2. Live server exposes NO /api/demo/* endpoints (404)
        code_clk, _ = await asyncio.to_thread(_http_json, self.live_base, "GET", "/api/demo/clock")
        self.assertEqual(code_clk, 404)
        code_post, _ = await asyncio.to_thread(_http_json, self.live_base, "POST", "/api/demo/clock", {"t": 12.0})
        self.assertEqual(code_post, 404)

        # 3. Live /api/webauthn/assert/verify REJECTS credentials marked simulated (4xx, no proof!)
        import base64

        sim_cdj = base64.urlsafe_b64encode(
            json.dumps({"type": "webauthn.get", "challenge": "abc", "origin": self.live_base, "simulated": True}).encode()
        ).rstrip(b"=").decode("ascii")

        for bad_body in (
            {"credential": {"id": "demo-pk", "simulated": True}},
            {"credential": {"id": "demo-pk", "response": {"simulated": True, "clientDataJSON": sim_cdj}}},
            {"credential": {"id": "demo-pk", "response": {"clientDataJSON": sim_cdj}}},
        ):
            code_v, res_v = await asyncio.to_thread(_http_json, self.live_base, "POST", "/api/webauthn/assert/verify", bad_body)
            self.assertGreaterEqual(code_v, 400)
            self.assertLess(code_v, 500)
            self.assertNotIn("proof", res_v)

        # 4. Live /api/vault/approvals/{id}/approve REJECTS simulated Face ID proof (403, never approves!)
        with mock.patch.object(live_server, "approve_vault_request") as mock_approve:
            code_vp, res_vp = await asyncio.to_thread(
                _http_json,
                self.live_base,
                "POST",
                "/api/vault/approvals/ap-live-1/approve",
                {
                    "proof": {
                        "action": "approve",
                        "approvalId": "ap-live-1",
                        "summarySha256": "0" * 64,
                        "nonce": "abc",
                        "credentialId": "demo-pk",
                        "clientDataJSON": sim_cdj,
                        "authenticatorData": "AA",
                        "signature": "AA",
                        "simulated": True,
                    }
                },
            )
            self.assertEqual(code_vp, 403)
            self.assertNotIn("status", res_vp)
            mock_approve.assert_not_called()

        # 5. Direct unit guard check on fleetd.webauthn primitives
        with self.assertRaises(ValueError):
            live_webauthn.finish_assertion({"id": "demo-pk", "simulated": True}, expected_rp_id="localhost", expected_origins={self.live_base})
        with self.assertRaises(ValueError):
            live_webauthn.verify_bound_assertion({"credentialId": "demo-pk", "simulated": True}, expected_rp_id="localhost", expected_origins={self.live_base}, expected_challenge="x")

        # 6. Neither HTTP query/headers nor env vars can activate --demo on a live FleetHTTPServer
        code_q, st_q = await asyncio.to_thread(
            _http_json, self.live_base, "GET", "/api/state?demo=1", None, {"X-Fleet-Demo": "1"}
        )
        self.assertEqual(code_q, 200)
        self.assertNotIn("demo", st_q)
        self.assertNotIn("project_catalog", st_q)
        code_reset, _ = await asyncio.to_thread(_http_json, self.live_base, "POST", "/api/demo/reset", {})
        self.assertEqual(code_reset, 404)

        with mock.patch.dict(
            os.environ,
            {"FLEET_DEMO": "1", "DEMO": "1", "FLEET_DEMO_FIXTURE": "fixtures/film.json", "FLEET_ISOLATED": "1"},
            clear=False,
        ):
            env_srv = FleetHTTPServer(host="127.0.0.1", port=0)
            await env_srv.start()
            try:
                assert env_srv.server and env_srv.server.sockets
                env_port = int(env_srv.server.sockets[0].getsockname()[1])
                env_base = f"http://127.0.0.1:{env_port}"
                self.assertFalse(env_srv.demo_mode)
                c_st, env_st = await asyncio.to_thread(_http_json, env_base, "GET", "/api/state")
                self.assertEqual(c_st, 200)
                self.assertNotIn("demo", env_st)
                self.assertNotIn("project_catalog", env_st)
                c_dm, _ = await asyncio.to_thread(_http_json, env_base, "GET", "/api/demo/clock")
                self.assertEqual(c_dm, 404)
            finally:
                await env_srv.close()

    async def test_live_entrypoints_refuse_overlay_and_var_without_demo(self) -> None:
        """All live server entrypoints must refuse --overlay and --var without --demo (non-zero exit, nothing served)."""
        with tempfile.TemporaryDirectory(prefix="fleet-live-ov-refuse-") as td:
            ov_file = Path(td) / "clean_overlay.json"
            ov_file.write_text(json.dumps({"note_text": "Make this bigger"}), encoding="utf-8")

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                unused_port = int(s.getsockname()[1])

            env = dict(os.environ)
            env["FLEET_STATE_DIR"] = td
            env["FLEET_PORT"] = str(unused_port)
            env["FLEET_ISOLATED"] = "1"

            entrypoints = [
                ("bin/fleetd", [sys.executable, str(REPO_ROOT / "bin" / "fleetd"), "--port", str(unused_port)]),
                ("python -m fleetd", [sys.executable, "-m", "fleetd", "--port", str(unused_port)]),
                ("python -m fleetd.server", [sys.executable, "-m", "fleetd.server", "--port", str(unused_port)]),
                ("bin/fleet serve", [sys.executable, str(REPO_ROOT / "bin" / "fleet"), "serve", "--port", str(unused_port)]),
            ]
            flag_sets = [
                ("overlay", ["--overlay", str(ov_file)]),
                ("var", ["--var", "note_text=Make this bigger"]),
                ("overlay_and_var", ["--overlay", str(ov_file), "--var", "note_text=Make this bigger"]),
            ]

            for ep_name, base_cmd in entrypoints:
                for flag_name, flag_args in flag_sets:
                    with self.subTest(entrypoint=ep_name, flags=flag_name):
                        proc = await asyncio.to_thread(
                            subprocess.run,
                            [*base_cmd, *flag_args],
                            cwd=str(REPO_ROOT),
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=10.0,
                        )
                        self.assertNotEqual(
                            proc.returncode,
                            0,
                            f"{ep_name} with {flag_name} without --demo must fail (rc={proc.returncode})",
                        )
                        self.assertIn(
                            "--demo",
                            (proc.stderr + proc.stdout).lower(),
                            f"{ep_name} with {flag_name} should explain --demo is required: {proc.stderr}",
                        )
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                            self.assertNotEqual(
                                probe.connect_ex(("127.0.0.1", unused_port)),
                                0,
                                f"{ep_name} with {flag_name} bound port {unused_port} without --demo",
                            )


if __name__ == "__main__":
    unittest.main()
