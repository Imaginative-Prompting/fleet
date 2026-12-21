"""An open Deck must be able to tell that its files have changed: the page and every snapshot name the version."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fleetd import server
from fleetd.config import WEB_DIR


class TestDeckVersion(unittest.TestCase):
    def test_it_changes_with_any_file_the_deck_runs_and_only_then(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            web = Path(tmp) / "web"
            shutil.copytree(WEB_DIR, web)
            with patch.object(server, "WEB_DIR", web):
                was = server.deck_version()
                self.assertRegex(was, r"^[0-9a-f]{16}$")
                self.assertEqual(server.deck_version(), was)
                for name in ("index.html", "ds/views.css", "lib/live.js"):
                    with open(web / name, "a", encoding="utf-8") as f:
                        f.write("\n")
                    now = server.deck_version()
                    self.assertNotEqual(now, was, name)
                    was = now
                (web / "lib" / "live.js").rename(web / "lib" / "link.js")
                self.assertNotEqual(server.deck_version(), was, "a file that moved")

    def test_every_snapshot_carries_it_however_it_was_made(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.object(server, "get_state_dir", return_value=Path(tmp)):
            srv = server.FleetHTTPServer(port=0)
            deck = lambda: json.loads(srv._cached_deck_bytes)["deck_version"]  # noqa: E731
            srv._store_state_snapshot({"sessions": [], "deck_version": "a peer's, or an old one"})
            self.assertEqual(deck(), srv.deck_version)
            self.assertEqual(srv._cached_state["deck_version"], srv.deck_version)
            srv._remerge_cached_state()
            self.assertEqual(deck(), srv.deck_version)
            (Path(tmp) / "state-snapshot.json").write_text(json.dumps({"sessions": [], "deck_version": "from before the restart"}))
            srv._cached_deck_bytes = b"{}"
            self.assertTrue(srv._load_snapshot_from_disk())
            self.assertEqual(deck(), srv.deck_version)

    def test_the_page_has_one_place_for_it(self) -> None:
        self.assertEqual((WEB_DIR / "index.html").read_text(encoding="utf-8").count("__BUILD__"), 1)


if __name__ == "__main__":
    unittest.main()
