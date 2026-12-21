"""/tap may load only what fleetd/tap_server.py lists: the list and the page must agree, both ways."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import posixpath
import re
import unittest

from fleetd.config import WEB_DIR
from fleetd.tap_server import ASSETS

IMPORT = re.compile(r"""^(?:import\b|export\b|\}).*?["']([^"']+\.js)(?:\?[^"']*)?["'];""", re.M)


def _read(path: str) -> str:
    return (WEB_DIR / path.lstrip("/")).read_text(encoding="utf-8")


def _needs() -> set[str]:
    page = _read("/tap.html")
    found = {"/tap"} | {u.split("?")[0] for u in re.findall(r'(?:href|src)="(/[^"]+)"', page)}
    manifest = _read("/tap.webmanifest")
    found |= set(re.findall(r'"src": "(/[^"]+)"', manifest))
    todo = [p for p in found if p.endswith((".js", ".css"))]
    while todo:
        path = todo.pop()
        here = posixpath.dirname(path)
        text = _read(path)
        refs = IMPORT.findall(text) if path.endswith(".js") else re.findall(r"""url\(["']?([^"')]+)""", text)
        for ref in refs:
            url = posixpath.normpath(ref if ref.startswith("/") else posixpath.join(here, ref))
            if url not in found:
                found.add(url)
                todo.extend([url] if url.endswith((".js", ".css")) else [])
    return found


class TestTapAssets(unittest.TestCase):
    def test_the_list_is_exactly_what_the_page_loads(self) -> None:
        self.assertEqual(set(ASSETS), _needs())

    def test_every_listed_file_exists(self) -> None:
        self.assertEqual([n for n, _ in ASSETS.values() if not (WEB_DIR / n).is_file()], [])


if __name__ == "__main__":
    unittest.main()
