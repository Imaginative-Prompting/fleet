"""An answer he gives in the Deck comes back in the session's transcript. On screen it must be his words and nothing
else, whichever way it was delivered and however that CLI stored it: no id, no title, no reference, no envelope.
And it is put down as his only when there is a record that he sent it."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import json
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from fleetd import messaging
from fleetd.briefs import format_brief_answer_message, get_brief, post_brief, resolve_brief
from fleetd.chat_stream import read_clean_chat_items
from fleetd.config import WEB_DIR

NODE = shutil.which("node")
TS = "2026-01-05T09:00:00Z"
ANSWER = "Option A — Warm Dusk"
BRIEF = {"id": "brief-demo-01", "title": "Pick Shot 14 lighting grade (warm dusk vs cool twilight)", "refs": ["po://prism-cut/renders/shot-14#f=420", "docs/grade.md"]}
NOTE = "\n\nThis came from another Claude session — not typed by your user, but very likely working on their behalf."


def stored_claude(text: str) -> dict:
    return {"type": "user", "timestamp": TS, "message": {"content": text}}


def stored_agy(text: str) -> dict:
    return {"type": "USER_INPUT", "created_at": TS, "content": f"<USER_REQUEST>\n{text}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nlocal time\n</ADDITIONAL_METADATA>"}


def stored_codex(text: str) -> dict:
    return {"type": "response_item", "timestamp": TS, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}}


# Claude Code puts its own envelope around what comes over its socket, another one while the session is at work.
SOCKET = {
    "idle": lambda t: f"Another Claude session sent a message:\n{t}{NOTE}",
    "at work": lambda t: f'<system-reminder id="ab12">\nAnother Claude session sent a message while you were working:\n{t}{NOTE}\n</system-reminder id="ab12">',
    "bare": lambda t: t,
}
# A terminal gets it as a paste, and may keep the line break, change it, or join the lines.
PASTE = {
    "as sent": lambda t: t,
    "with an end": lambda t: t + "\r\n",
    "crlf": lambda t: t.replace("\n", "\r\n"),
    "cr": lambda t: t.replace("\n", "\r"),
    "joined": lambda t: t.replace("\n", " "),
}


@unittest.skipUnless(NODE, "node reads the transcript the way the Deck does")
class TestAnswerOnScreen(unittest.TestCase):
    def on_screen(self, cli: str, record: dict, *, sent: list[dict] | None = None, brief: dict | None = None) -> list[dict]:
        with tempfile.TemporaryDirectory() as tmp:
            sess = {"name": "prism-director", "cli": cli, "session_id": "answer-1"}
            if cli == "claude":
                path = Path(tmp) / "projects" / "-proj" / "answer-1.jsonl"
                sess.update(config_dir=tmp, cwd="/proj")
            else:
                path = Path(tmp) / "transcript.jsonl"
                sess.update(transcript_path=str(path))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(record) + "\n", encoding="utf-8")
            items = read_clean_chat_items(sess)
        self.assertEqual(len(items), 1, "the Mac reads it as one turn")
        script = (
            f"import {{ onRecord, readTranscript }} from {json.dumps((WEB_DIR / 'lib' / 'transcript.js').as_uri())};"
            f"const brief = {json.dumps(brief)};"
            f"const isHis = onRecord({json.dumps(sent or [])}, (id) => (brief?.id === id ? brief : undefined));"
            f"console.log(JSON.stringify(readTranscript({json.dumps(items)}, isHis)));"
        )
        ran = subprocess.run([NODE, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=20)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        return json.loads(ran.stdout)

    def routes(self, payload: str):
        for how, wrap in SOCKET.items():
            yield f"claude-uds, {how}", "claude", stored_claude(wrap(payload))
        for how, change in PASTE.items():
            yield f"agy pty-inject, {how}", "agy", stored_agy(change(payload))
            yield f"codex pty-inject, {how}", "codex", stored_codex(change(payload))

    def asked(self, **change) -> dict:
        return post_brief(**{"session": "prism-director", "title": BRIEF["title"], "summary": "Two grades are ready.", "refs": BRIEF["refs"], **change})

    def test_his_answer_is_his_words_by_every_route(self) -> None:
        for title, refs in ((BRIEF["title"], BRIEF["refs"]), ("", BRIEF["refs"]), (BRIEF["title"], [])):
            brief = self.asked(refs=refs)
            payload = messaging.format_fleet_message(format_brief_answer_message({**brief, "title": title}, ANSWER))
            self.assertIn(f"[Brief {brief['id']} answered", payload)
            resolve_brief(brief["id"], answer="Warm Dusk", chosen_option="Option A", resolved_by="owner")
            for name, cli, record in self.routes(payload):
                with self.subTest(route=name, title=bool(title), refs=len(refs)):
                    (turn,) = self.on_screen(cli, record, brief=get_brief(brief["id"]))
                    self.assertEqual((turn["from"], turn.get("answer"), turn["text"]), ("you", True, ANSWER))

    def test_an_answer_he_didnt_give_has_no_name(self) -> None:
        still_open = self.asked()
        settled_by_a_session = self.asked(title="Pick the second grade")
        resolve_brief(settled_by_a_session["id"], resolution_note=ANSWER, resolved_by="owner")  # as fleet_resolve_brief leaves it
        answered_otherwise = self.asked(title="Pick the third grade")
        resolve_brief(answered_otherwise["id"], answer="Cool Twilight", chosen_option="Option B", resolved_by="owner")
        for why, brief in (("open", still_open), ("settled by a session", settled_by_a_session), ("another answer", answered_otherwise), ("unknown", None)):
            payload = messaging.format_fleet_message(format_brief_answer_message(brief or BRIEF, ANSWER))
            for name, cli, record in self.routes(payload):
                with self.subTest(why=why, route=name):
                    (turn,) = self.on_screen(cli, record, brief=brief and get_brief(brief["id"]))
                    self.assertEqual((turn["from"], turn["who"], turn.get("answer"), turn["text"]), ("other", "", None, ANSWER))

    def test_another_sessions_answer_is_its_words_and_under_its_name(self) -> None:
        payload = messaging.format_fleet_message(format_brief_answer_message(BRIEF, ANSWER), sender="atlas-director")
        for name, cli, record in self.routes(payload):
            with self.subTest(route=name):
                (turn,) = self.on_screen(cli, record)
                self.assertEqual((turn["from"], turn["who"], turn["text"]), ("other", "atlas-director", ANSWER))

    def test_what_comes_over_the_socket_is_his_only_when_the_deck_sent_it(self) -> None:
        words = "Use the warm one.\n\nRefs: the two stills above are fine."
        at = datetime.fromisoformat(TS.replace("Z", "+00:00")).timestamp() * 1000
        for how in ("idle", "at work"):
            record = stored_claude(SOCKET[how](messaging.format_fleet_message(words)))
            with self.subTest(how=how, sent=True):
                (turn,) = self.on_screen("claude", record, sent=[{"text": words, "at": at}])
                self.assertEqual((turn["from"], turn.get("answer"), turn["text"]), ("you", None, words))
            with self.subTest(how=how, sent=False):
                (turn,) = self.on_screen("claude", record)
                self.assertEqual((turn["from"], turn["who"], turn["text"]), ("other", "", words))

    def test_what_he_types_into_the_session_itself_is_his(self) -> None:
        (turn,) = self.on_screen("claude", {**stored_claude("Use the warm one."), "origin": {"kind": "human"}})
        self.assertEqual((turn["from"], turn["text"]), ("you", "Use the warm one."))


if __name__ == "__main__":
    unittest.main()
