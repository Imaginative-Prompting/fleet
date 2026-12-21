"""Optional private extension discovery for Fleet (pure stdlib; zero extensions in public tree).

Any optional sibling module in `fleetd/*.py` carrying `# fleet-extension: true` in its first 256 bytes
may export `register_fleet_extension()` to attach private HTTP routes, state fields, spawner MCP hooks,
or CLI subcommands/actions without introducing private references into core public files.
"""
from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any, Callable

_EXTENSION_MARKER = "# fleet-extension: true"
_LOADED = False

STATE_HOOKS: list[Callable[[], dict[str, Any]]] = []
HTTP_HANDLERS: list[Callable[..., Any]] = []
SPAWNER_CODEX_HOOKS: list[Callable[[str, list[str] | None, str], list[str]]] = []
SPAWNER_CLAUDE_MCP_HOOKS: list[Callable[[str, set[str], str], dict[str, Any]]] = []
SPAWNER_AGY_ENV_HOOKS: list[Callable[[str, list[str] | None, dict[str, str]], None]] = []
CLI_SUBCOMMAND_HOOKS: list[Callable[[Any, Any], None]] = []
CLI_BROWSER_ACTION_HOOKS: dict[str, Callable[[Any], int]] = {}


def load_extensions(*, force: bool = False) -> None:
    """Discover and register any optional `# fleet-extension: true` sibling modules in `fleetd/`."""
    global _LOADED
    if _LOADED and not force:
        return
    _LOADED = True
    pkg_dir = Path(__file__).resolve().parent
    for py_path in sorted(pkg_dir.glob("*.py")):
        if py_path.name in ("__init__.py", "extensions.py"):
            continue
        try:
            with py_path.open("r", encoding="utf-8", errors="ignore") as f:
                head = f.read(256)
        except OSError:
            continue
        if _EXTENSION_MARKER not in head:
            continue
        try:
            mod = importlib.import_module(f"fleetd.{py_path.stem}")
            reg = getattr(mod, "register_fleet_extension", None)
            if callable(reg):
                reg()
        except Exception:
            # Optional extensions must never break core Fleet boot
            continue


def collect_extension_state_fields() -> dict[str, Any]:
    load_extensions()
    extra: dict[str, Any] = {}
    for fn in list(STATE_HOOKS):
        try:
            res = fn()
            if isinstance(res, dict):
                extra.update(res)
        except Exception:
            continue
    return extra
