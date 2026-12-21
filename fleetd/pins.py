"""Program Pins & Ghost Backstop for Fleet Deck (`<state_dir>/pins.noindex`).

Prevents macOS TCC (`tccd`) ~/Documents lockouts caused by self-updating seat CLIs (Antigravity,
Claude Code, Codex) deleting the executable of a running process.

Measured macOS kernel rules (strictly enforced here):
1. Strict allowlist ONLY: hard-link ONLY self-updating seat CLIs (`~/.local/bin/agy*`,
   `~/.local/share/claude/versions/*`, Codex CLI binaries under `@openai/codex/.../bin/` or
   `~/.codex/packages/app-server-daemon/releases/*/bin/`). NEVER pin `.app` bundles (outside
   Claude's self-contained version bundle), `/Applications/Xcode*.app`, `/Library/Developer`,
   Homebrew/uv Python, Chrome/Chromium/chrome-headless-shell, `node`, `uv`, `esbuild`, `workerd`,
   or Swift/Clang toolchains — hard links share one vnode, and concurrent `link()`/`unlink()`/
   lookups can make `dyld` resolve `@executable_path` against `pins.noindex`.
2. NEVER look a pin up by name after creating it — zero `stat`, `lstat`, `open`, `exists`,
   `isfile`, or `realpath` calls on any path inside `pins.noindex` (or any foreign `.noindex`
   pin folder). List pins ONLY via `os.scandir` and compare `entry.inode()` (readdir `d_ino`,
   no stat). Immediately call `os.stat(orig_path)` after `os.link` and after `os.unlink` so XNU's
   vnode name cache stays anchored to the real program path.
3. Pin folder MUST end in `.noindex` (`<state_dir>/pins.noindex`, mode `0700`) so Spotlight
   never indexes or looks up pins.
4. NEVER pin the `Fleetd` launcher (`~/Applications/Fleetd.app/Contents/MacOS/Fleetd`), which
   is the responsible identity checked by Full Disk Access by path. Excluded by path AND inode.
5. Post-link verification: immediately after `os.link(src, pin)`, stat `src` FIRST (re-anchoring
   XNU's vnode name cache to `src`), then verify `proc_pidpath(pid)` still equals `src`,
   `os.stat(src)` still has `(st_dev, st_ino)`, and `os.scandir` shows the created pin's `d_ino`
   equals `src`'s inode. On mismatch, unlink the new pin immediately and re-stat `src`.
6. Same volume only: skip sealed system volume paths (`/System/`, `/usr/bin/`, `/usr/sbin/`,
   `/usr/libexec/`, `/bin/`, `/sbin/`) without warning; log `EXDEV`/`EPERM`/`EACCES` ONCE per
   allowlisted program path and report them in `fleet doctor`.

Top-level imports stay strictly stdlib + `fleetd.config` so `fleetd.seatd` can call `pin_self()`
at startup without importing `fleetd.server` or `fleetd.spawner`.
"""
from __future__ import annotations

import contextlib
import ctypes
import errno
import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import config as _cfg
from .launchd import launchctl_job

PINS_DIR_NAME = "pins.noindex"
PINS_STATUS_FILENAME = "pins-status.json"
PINS_INDEX_FILENAME = "pins-index.json"
PINS_AUDIT_REL = Path("logs") / "pins-audit.jsonl"

DEFAULT_FLEET_LAUNCHD_LABELS: tuple[str, ...] = (
    "com.imaginativeprompting.fleetd",
    "com.imaginativeprompting.fleet-seats",
    "com.imaginativeprompting.fleet-one-tap",
)

SEALED_SYSTEM_PREFIXES: tuple[str, ...] = (
    "/System/",
    "/Library/Apple/",
    "/bin/",
    "/sbin/",
)

# Background helper processes under a seat that do NOT make an idle seat "busy".
SEAT_HELPER_PATTERNS: tuple[str, ...] = (
    "fleetd.agent",
    "fleetd.mcp_server",
    "fleetd.agent_browser_mcp",
    "chrome-devtools-mcp",
    "mcp-server",
    "mcp_server",
    "blender-mcp",
    "blender_mcp",
    "npm exec",
    "uvx ",
    "/mcp/",
    "-mcp",
    "caffeinate -i -t 300",
    "app-server",
    "language_server",
    "codex-linux-sandbox",
    "codex-code-mode-host",
)

_PROC_ALL_PIDS = 1
_PROC_PIDTBSDINFO = 3
_PROC_PIDCOALITIONINFO = 20
_PROC_PIDPATHINFO_MAXSIZE = 4096
_SZOMB = 5
_CTL_KERN = 1
_KERN_PROCARGS2 = 49

_SAFE_PIN_BASE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_PIN_FILENAME_INO_RE = re.compile(r"^(\d+)-(.+)$")
_ALLOWLIST_CODEX_NPM_RE = re.compile(
    r"^/(?:opt/homebrew|usr/local)/lib/node_modules/@openai/codex/"
    r"(?:.+/)?bin/(?:codex|codex-code-mode-host|codex-linux-sandbox|codex-exec-server)$"
)
_ALLOWLIST_PIN_BASE_RE = re.compile(
    r"^(?:agy(?:[._-].*)?|claude|\d+\.\d+\.\d+(?:[._-][A-Za-z0-9._-]+)?|"
    r"codex|codex-code-mode-host|codex-linux-sandbox|codex-exec-server)$"
)
_HARD_DENY_PREFIXES: tuple[str, ...] = (
    "/Applications/",
    "/Library/Developer/",
)
_HARD_DENY_SUBSTRINGS: tuple[str, ...] = (
    "/Python.framework/",
    "/Cellar/python",
    "/.local/share/uv/",
    "/ms-playwright/",
    "/chrome-headless-shell",
    "/Chromium.app/",
    "/Google Chrome.app/",
    "/Playwright.app/",
)
_COALITION_CACHE_TTL_SEC = 60.0
_RELAUNCH_COOLDOWN_SEC = 60.0

_LIBPROC: ctypes.CDLL | None = None
_LIBSYS: ctypes.CDLL | None = None
_LIB_LOCK = threading.Lock()
_TLS = threading.local()

# Runtime dedup caches (cleared via `reset_runtime_caches()` in tests)
_CACHE_LOCK = threading.Lock()
_LOGGED_UNPINNABLE: set[tuple[str, str, str]] = set()  # (state_dir, path, err_name)
_NOTIFIED_GHOSTS: set[tuple[str, int, str]] = set()  # (state_dir, pid, kind)
_RELAUNCH_ATTEMPTS: dict[tuple[str, str], float] = {}  # (state_dir, seat_name) -> mono ts
_GHOST_FIRST_SEEN: dict[tuple[str, int], float] = {}  # (state_dir, pid) -> epoch ts
_COALITION_CACHE: dict[str, tuple[float, int | None]] = {}  # label -> (mono ts, coalition_id)
_LAUNCHER_DEV_INOS_CACHE: tuple[float, frozenset[tuple[int, int]]] = (0.0, frozenset())


class _CoalInfo(ctypes.Structure):
    _fields_ = [
        ("coalition_id", ctypes.c_uint64 * 2),
        ("r1", ctypes.c_uint64),
        ("r2", ctypes.c_uint64),
        ("r3", ctypes.c_uint64),
    ]


class _ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


def reset_runtime_caches() -> None:
    """Clear in-process dedup/coalition/launcher caches (used in tests)."""
    global _LAUNCHER_DEV_INOS_CACHE
    with _CACHE_LOCK:
        _LOGGED_UNPINNABLE.clear()
        _NOTIFIED_GHOSTS.clear()
        _RELAUNCH_ATTEMPTS.clear()
        _GHOST_FIRST_SEEN.clear()
        _COALITION_CACHE.clear()
        _LAUNCHER_DEV_INOS_CACHE = (0.0, frozenset())


def _get_libproc() -> ctypes.CDLL | None:
    global _LIBPROC
    if _LIBPROC is not None:
        return _LIBPROC
    with _LIB_LOCK:
        if _LIBPROC is not None:
            return _LIBPROC
        try:
            lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
            lib.proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
            lib.proc_listpids.restype = ctypes.c_int
            lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
            lib.proc_pidpath.restype = ctypes.c_int
            lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
            lib.proc_pidinfo.restype = ctypes.c_int
            _LIBPROC = lib
        except OSError:
            _LIBPROC = None
        return _LIBPROC


def _get_libsys() -> ctypes.CDLL | None:
    global _LIBSYS
    if _LIBSYS is not None:
        return _LIBSYS
    with _LIB_LOCK:
        if _LIBSYS is not None:
            return _LIBSYS
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            lib.sysctl.argtypes = [
                ctypes.POINTER(ctypes.c_int),
                ctypes.c_uint,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_size_t),
                ctypes.c_void_p,
                ctypes.c_size_t,
            ]
            lib.sysctl.restype = ctypes.c_int
            try:
                lib.responsibility_get_responsible_for_pid.argtypes = [
                    ctypes.c_int,
                    ctypes.POINTER(ctypes.c_int),
                    ctypes.POINTER(ctypes.c_uint64),
                    ctypes.POINTER(ctypes.c_size_t),
                    ctypes.c_char_p,
                ]
                lib.responsibility_get_responsible_for_pid.restype = ctypes.c_int
            except AttributeError:
                pass
            _LIBSYS = lib
        except OSError:
            _LIBSYS = None
        return _LIBSYS


# ---------------------------------------------------------------------------
# Paths, audit log, and .noindex pin directory helpers (ZERO pin name lookups)
# ---------------------------------------------------------------------------


def _resolve_state_dir(state_dir: Path | str | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir).expanduser()
    return _cfg.get_state_dir()


def pins_dir(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / PINS_DIR_NAME


def pins_status_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / PINS_STATUS_FILENAME


def pins_index_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / PINS_INDEX_FILENAME


def read_pins_index(state_dir: Path | str | None = None) -> dict[str, str]:
    """Read `<state_dir>/pins-index.json` (`str(inode) -> remembered normal path`, never inside `pins.noindex`)."""
    sd = _resolve_state_dir(state_dir)
    raw = _cfg.read_json(pins_index_path(sd), None)
    if not isinstance(raw, dict):
        return {}
    pdir = pins_dir(sd)
    prefixes = _pins_dir_prefixes(pdir)
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(v, str) or not v.strip():
            continue
        if _is_inside_pins_dir(v, prefixes) or _is_any_noindex_pin_path(v):
            continue
        ks = str(k).strip()
        if ks.isdigit():
            out[ks] = v
    return out


def pins_audit_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / PINS_AUDIT_REL


def ensure_pins_dir(state_dir: Path | str | None = None, *, override_dir: Path | str | None = None) -> Path:
    """Create `<state_dir>/pins.noindex` (mode 0700), strictly enforcing the `.noindex` suffix."""
    pdir = Path(override_dir).expanduser() if override_dir is not None else pins_dir(state_dir)
    if not pdir.name.endswith(".noindex"):
        raise ValueError(f"Program pins folder MUST end with '.noindex' so Spotlight never inspects pins: {pdir}")
    os.makedirs(str(pdir), mode=0o700, exist_ok=True)
    try:
        os.chmod(str(pdir), 0o700)
    except OSError:
        pass
    return pdir


def _append_audit_event(state_dir: Path, event: str, **fields: Any) -> None:
    path = pins_audit_path(state_dir)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        row = {
            "ts": round(time.time(), 3),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "event": event,
            **fields,
        }
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(row, sort_keys=True) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass


def scan_pins(pdir: Path) -> dict[int, list[tuple[str, str]]]:
    """List pins using ONLY `os.scandir` and `entry.inode()` (readdir `d_ino`, ZERO `stat`/`open`/`realpath`)."""
    by_inode: dict[int, list[tuple[str, str]]] = {}
    try:
        with os.scandir(str(pdir)) as it:
            for entry in it:
                try:
                    ino = int(entry.inode())
                except OSError:
                    continue
                if ino > 0:
                    by_inode.setdefault(ino, []).append((entry.name, entry.path))
    except FileNotFoundError:
        return {}
    except OSError:
        return {}
    return by_inode


def _scan_pins_name_map(pdir: Path) -> tuple[dict[int, list[tuple[str, str]]], dict[str, int]]:
    """Return `(by_inode, name_to_inode)` using ONLY `os.scandir` (`entry.inode()`)."""
    by_inode = scan_pins(pdir)
    name_to_ino: dict[str, int] = {}
    for ino, entries in by_inode.items():
        for name, _epath in entries:
            name_to_ino[name] = ino
    return by_inode, name_to_ino


def _pins_dir_prefixes(pdir: Path) -> tuple[str, ...]:
    """Return normalized prefixes for `pdir` without touching any child inside `pdir`."""
    raw = os.path.normpath(str(pdir))
    real = os.path.normpath(os.path.realpath(raw))
    if real != raw:
        return (raw + os.sep, real + os.sep)
    return (raw + os.sep,)


def _is_inside_pins_dir(path_str: str, prefixes: tuple[str, ...]) -> bool:
    """Pure string prefix check (NEVER calls `stat`/`realpath`/`exists` on `path_str`)."""
    norm = os.path.normpath(path_str)
    return norm.startswith(prefixes)


def _is_any_noindex_pin_path(path_str: str) -> bool:
    """Pure string check: True if any parent directory component of `path_str` ends with `.noindex`."""
    norm = os.path.normpath(path_str)
    parts = Path(norm).parts[:-1]
    return any(part.endswith(".noindex") for part in parts)


def _safe_pin_basename(raw_name: str) -> str:
    cleaned = _SAFE_PIN_BASE_RE.sub("_", (raw_name or "").strip()).strip("._-")
    if not cleaned:
        cleaned = "bin"
    return cleaned[:80]


# ---------------------------------------------------------------------------
# Exclusions: sealed system volume & Fleetd launcher (by path AND inode)
# ---------------------------------------------------------------------------


def is_sealed_system_path(path_str: str) -> bool:
    norm = os.path.normpath(path_str)
    if any(norm.startswith(pfx) for pfx in SEALED_SYSTEM_PREFIXES):
        return True
    if norm.startswith("/usr/") and not norm.startswith("/usr/local/"):
        return True
    return False


def _allowlist_home_prefixes() -> tuple[str, ...]:
    """Return normalized home prefixes (including realpath for `/var` vs `/private/var` test HOMEs)."""
    out: list[str] = []
    seen: set[str] = set()
    for home in (_cfg.real_home(), Path.home()):
        raw = os.path.normpath(str(home))
        for cand in (raw, os.path.normpath(os.path.realpath(raw))):
            if cand and cand != "/" and cand not in seen:
                seen.add(cand)
                out.append(cand)
    return tuple(out)


def is_allowlisted_pin_target(path_str: str) -> bool:
    """Strict allowlist of self-updating seat CLI executables that Fleet is permitted to hard-link.

    Allowed (exact 4-root seat-CLI allowlist for Reload 6.1):
      - `<home>/.local/bin/agy[^/]*` (Antigravity CLI + `.old` mid-update rename)
      - `<home>/.local/share/claude/versions/<ver>` (Claude Code flat binary)
      - `<home>/.local/share/claude/versions/bundles/<ver>/claude.app/Contents/MacOS/claude`
        (Claude Code standalone bundle binary; zero `@executable_path`/`@loader_path`/`@rpath` deps)
      - `/(opt/homebrew|usr/local)/lib/node_modules/@openai/codex/.../bin/(codex|codex-code-mode-host|codex-linux-sandbox|codex-exec-server)`
      - `<home>/.codex/packages/app-server-daemon/releases/<ver>/bin/(codex|codex-code-mode-host|codex-linux-sandbox|codex-exec-server)`
        (Codex auto-updated app-server-daemon binaries; verified zero `@executable_path`/`@loader_path`/`@rpath` deps;
        sibling `codex-resources/voice/bin/codex-voice-host` and `codex-path/rg` stay strictly excluded)

    Strictly denied (defense-in-depth):
      - Any `.noindex` path (Fleet's or anyone's), sealed system path, or Fleetd launcher
      - `/Applications/` (incl. `/Applications/Xcode*.app`), `/Library/Developer/`
      - Any `.app/` bundle outside Claude's self-contained version bundle path above
      - Homebrew/uv Python, Chrome/Chromium/`chrome-headless-shell`/Playwright, `node`, `uv`, `esbuild`, `workerd`, `swift-*`, Vault/TMPDIR test binaries
    """
    if not path_str or not isinstance(path_str, str):
        return False
    norm = os.path.normpath(path_str)
    if not norm.startswith("/"):
        return False
    if _is_any_noindex_pin_path(norm):
        return False
    if is_sealed_system_path(norm):
        return False
    if norm.endswith("/Fleetd.app/Contents/MacOS/Fleetd"):
        return False
    if any(norm.startswith(pfx) for pfx in _HARD_DENY_PREFIXES):
        return False
    if any(sub in norm for sub in _HARD_DENY_SUBSTRINGS):
        return False

    # 1. Codex CLI binaries installed via Homebrew/npm (`@openai/codex/.../bin/codex*`; never voice-host).
    if ".app/" not in norm and _ALLOWLIST_CODEX_NPM_RE.match(norm):
        return True

    # 2. Per-user seat CLI installs under `<home>`.
    for home in _allowlist_home_prefixes():
        prefix = home + "/"
        if not norm.startswith(prefix):
            continue
        rel = norm[len(prefix) :]
        # Antigravity CLI: `~/.local/bin/agy` (and `agy.<ns>.old` during in-place self-update)
        if rel.startswith(".local/bin/agy") and "/" not in rel[len(".local/bin/") :] and ".app/" not in norm:
            return True
        # Claude Code CLI: flat `~/.local/share/claude/versions/<ver>`
        if rel.startswith(".local/share/claude/versions/"):
            sub = rel[len(".local/share/claude/versions/") :]
            if sub and "/" not in sub and not sub.endswith(".app"):
                return True
            # Claude Code bundled binary: `~/.local/share/claude/versions/bundles/<ver>/claude.app/Contents/MacOS/claude`
            if sub.startswith("bundles/"):
                parts = sub.split("/")
                if (
                    len(parts) == 6
                    and parts[0] == "bundles"
                    and bool(parts[1])
                    and parts[2] == "claude.app"
                    and parts[3] == "Contents"
                    and parts[4] == "MacOS"
                    and parts[5] == "claude"
                ):
                    return True
            return False
        # Codex auto-updated app-server-daemon releases: `~/.codex/packages/app-server-daemon/releases/<ver>/bin/codex*`
        # (verified via `otool -L`/`-l`: zero `@executable_path`/`@loader_path`/`@rpath`; sibling voice-host/rg excluded).
        if rel.startswith(".codex/packages/app-server-daemon/releases/") and ".app/" not in norm:
            parts = rel[len(".codex/packages/app-server-daemon/releases/") :].split("/")
            if (
                len(parts) == 3
                and bool(parts[0])
                and parts[1] == "bin"
                and parts[2] in ("codex", "codex-code-mode-host", "codex-linux-sandbox", "codex-exec-server")
            ):
                return True

    return False


def _pin_leading_ino_prefix_count(pin_name: str) -> int:
    """Count leading `<digits>-` prefixes in a pin filename (`1` = normal, `>=2` = doubled/tripled alias)."""
    rem = str(pin_name or "")
    count = 0
    while True:
        m = _PIN_FILENAME_INO_RE.match(rem)
        if not m:
            break
        count += 1
        rem = m.group(2)
    return count


def is_doubled_pin_filename(pin_name: str) -> bool:
    """Pure string check: True if a pin filename carries repeated `<ino>-<ino>-...` prefixes."""
    return _pin_leading_ino_prefix_count(pin_name) >= 2


def _pin_keep_sort_key(entry: tuple[str, str]) -> tuple[int, int, int, str]:
    """Rank entries for the same inode (lower = keep; doubled/tripled aliases sort last and are unlinked first)."""
    name = entry[0]
    is_allow = 0 if is_allowlisted_pin_filename(name) else 1
    pfx_cnt = _pin_leading_ino_prefix_count(name)
    doubled_rank = 0 if pfx_cnt == 1 else (pfx_cnt if pfx_cnt >= 2 else 10)
    return (is_allow, doubled_rank, len(name), name)


def is_allowlisted_pin_filename(pin_name: str) -> bool:
    """Pure string check on a `pins.noindex` directory entry name (`<inode>-<basename>`), zero filesystem calls."""
    if is_doubled_pin_filename(pin_name):
        return False
    m = _PIN_FILENAME_INO_RE.match(str(pin_name or ""))
    if not m:
        return False
    return bool(_ALLOWLIST_PIN_BASE_RE.match(m.group(2)))


def _scan_foreign_pin_dir(
    fdir_str: str,
    *,
    cache: dict[str, tuple[dict[int, list[tuple[str, str]]], dict[str, int]]] | None = None,
) -> tuple[dict[int, list[tuple[str, str]]], dict[str, int]]:
    """Scan a foreign `*.noindex` directory via `os.scandir` + `entry.inode()` ONLY (zero pin lookups)."""
    norm = os.path.normpath(fdir_str)
    if cache is not None and norm in cache:
        return cache[norm]
    res = _scan_pins_name_map(Path(norm))
    if cache is not None:
        cache[norm] = res
    return res


def _reanchor_vnode_path(orig_path: str | None, prefixes: tuple[str, ...]) -> None:
    """Best-effort `os.stat(orig_path)` (NEVER inside `.noindex`) to keep XNU's vnode name cache on the real path."""
    if not orig_path:
        return
    if _is_inside_pins_dir(orig_path, prefixes) or _is_any_noindex_pin_path(orig_path):
        return
    try:
        os.stat(orig_path)
    except OSError:
        pass


def excluded_launcher_paths() -> tuple[str, ...]:
    """Return canonical paths for the Fleetd launcher that must NEVER be pinned."""
    cands: list[str] = []
    env_override = (os.environ.get("FLEET_LAUNCHER_PATH") or "").strip()
    if env_override:
        cands.append(env_override)
    for home in {_cfg.real_home(), Path.home()}:
        cands.append(str(home / "Applications" / "Fleetd.app" / "Contents" / "MacOS" / "Fleetd"))
    out: list[str] = []
    seen: set[str] = set()
    for c in cands:
        n = os.path.normpath(c)
        if n not in seen:
            seen.add(n)
            out.append(n)
        try:
            r = os.path.normpath(os.path.realpath(n))
            if r not in seen:
                seen.add(r)
                out.append(r)
        except OSError:
            pass
    return tuple(out)


def _is_launcher_path(path_str: str, launcher_paths: tuple[str, ...]) -> bool:
    norm = os.path.normpath(path_str)
    if norm in launcher_paths:
        return True
    if norm.endswith("/Fleetd.app/Contents/MacOS/Fleetd"):
        return True
    return False


def _excluded_launcher_dev_inos(launcher_paths: tuple[str, ...]) -> frozenset[tuple[int, int]]:
    """Stat ONLY the launcher path(s) (never `pins.noindex`) and cache `(st_dev, st_ino)` for 30s."""
    global _LAUNCHER_DEV_INOS_CACHE
    now_m = time.monotonic()
    with _CACHE_LOCK:
        cached_at, cached_set = _LAUNCHER_DEV_INOS_CACHE
        if cached_at > 0.0 and (now_m - cached_at) < 30.0:
            return cached_set
    dev_inos: set[tuple[int, int]] = set()
    for lp in launcher_paths:
        try:
            st = os.stat(lp)
            dev_inos.add((int(st.st_dev), int(st.st_ino)))
        except OSError:
            pass
    frozen = frozenset(dev_inos)
    with _CACHE_LOCK:
        _LAUNCHER_DEV_INOS_CACHE = (now_m, frozen)
    return frozen


# ---------------------------------------------------------------------------
# macOS libproc kernel queries (zero subprocesses on the hot sweep path)
# ---------------------------------------------------------------------------


def list_all_pids() -> list[int]:
    """Return all live PIDs via a single `proc_listpids(PROC_ALL_PIDS)` syscall."""
    lib = _get_libproc()
    if lib is None:
        return []
    cap = 4096
    for _ in range(4):
        buf = (ctypes.c_int * cap)()
        nbytes = lib.proc_listpids(_PROC_ALL_PIDS, 0, buf, ctypes.sizeof(buf))
        if nbytes <= 0:
            return []
        count = nbytes // ctypes.sizeof(ctypes.c_int)
        if count < cap:
            return [int(buf[i]) for i in range(count) if int(buf[i]) > 0]
        cap *= 2
    return []


def proc_coalition(pid: int) -> int | None:
    """Return the resource coalition ID (`coalition_id[0]`) for `pid`, or None."""
    lib = _get_libproc()
    if lib is None or pid <= 0:
        return None
    ci = getattr(_TLS, "coal_info", None)
    if ci is None:
        ci = _CoalInfo()
        _TLS.coal_info = ci
    n = lib.proc_pidinfo(int(pid), _PROC_PIDCOALITIONINFO, 0, ctypes.byref(ci), ctypes.sizeof(ci))
    if n <= 0:
        return None
    return int(ci.coalition_id[0])


def proc_responsible_info(pid: int) -> tuple[int, str | None]:
    """Return `(responsible_pid, responsible_path)` for `pid` via `responsibility_get_responsible_for_pid`."""
    lib = _get_libsys()
    if lib is None or pid <= 0 or not hasattr(lib, "responsibility_get_responsible_for_pid"):
        return -1, None
    buf = getattr(_TLS, "resp_buf", None)
    if buf is None:
        buf = ctypes.create_string_buffer(_PROC_PIDPATHINFO_MAXSIZE)
        _TLS.resp_buf = buf
    rpid = ctypes.c_int(0)
    urpid = ctypes.c_uint64(0)
    plen = ctypes.c_size_t(_PROC_PIDPATHINFO_MAXSIZE)
    rc = lib.responsibility_get_responsible_for_pid(
        int(pid), ctypes.byref(rpid), ctypes.byref(urpid), ctypes.byref(plen), buf
    )
    if rc != 0:
        return -1, None
    path = buf.value.decode("utf-8", errors="surrogateescape") or None
    return int(rpid.value), path


def proc_responsible_path(pid: int) -> str | None:
    """Return macOS responsible executable path for `pid` via `responsibility_get_responsible_for_pid`, or None."""
    return proc_responsible_info(pid)[1]


def proc_pidpath_with_errno(pid: int) -> tuple[str | None, int]:
    """Return `(executable_path, 0)` or `(None, errno)` via `libproc.proc_pidpath`."""
    lib = _get_libproc()
    if lib is None or pid <= 0:
        return None, errno.ENOSYS
    buf = getattr(_TLS, "pidpath_buf", None)
    if buf is None:
        buf = ctypes.create_string_buffer(_PROC_PIDPATHINFO_MAXSIZE)
        _TLS.pidpath_buf = buf
    ctypes.set_errno(0)
    n = lib.proc_pidpath(int(pid), buf, _PROC_PIDPATHINFO_MAXSIZE)
    if n > 0:
        return buf.value.decode("utf-8", errors="surrogateescape"), 0
    err = ctypes.get_errno() or errno.ESRCH
    return None, int(err)


def proc_bsdinfo(pid: int) -> dict[str, Any] | None:
    """Return `{pid, ppid, uid, status, comm, start}` via `PROC_PIDTBSDINFO`, or None."""
    lib = _get_libproc()
    if lib is None or pid <= 0:
        return None
    info = _ProcBsdInfo()
    n = lib.proc_pidinfo(int(pid), _PROC_PIDTBSDINFO, 0, ctypes.byref(info), ctypes.sizeof(info))
    if n <= 0:
        return None
    name_raw = info.pbi_name or info.pbi_comm
    comm = bytes(name_raw).split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    return {
        "pid": int(info.pbi_pid),
        "ppid": int(info.pbi_ppid),
        "uid": int(info.pbi_uid),
        "status": int(info.pbi_status),
        "comm": comm or "unknown",
        "start": float(info.pbi_start_tvsec) + float(info.pbi_start_tvusec) / 1_000_000.0,
    }


def proc_argv(pid: int) -> tuple[str, list[str]]:
    """Read `(exec_path, argv)` for `pid` via macOS `KERN_PROCARGS2`."""
    lib = _get_libsys()
    if lib is None or pid <= 0:
        return "", []
    mib = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, int(pid))
    size = ctypes.c_size_t(0)
    if lib.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or size.value < 8:
        return "", []
    buf = ctypes.create_string_buffer(size.value + 64)
    size2 = ctypes.c_size_t(len(buf))
    if lib.sysctl(mib, 3, buf, ctypes.byref(size2), None, 0) != 0 or size2.value < 4:
        return "", []
    raw = buf.raw[: size2.value]
    argc = int.from_bytes(raw[:4], byteorder="little", signed=True)
    if argc <= 0 or argc > 4096:
        return "", []
    pos = 4
    nul = raw.find(b"\x00", pos)
    if nul < 0:
        return "", []
    exe_path = raw[pos:nul].decode("utf-8", errors="replace")
    pos = nul
    while pos < len(raw) and raw[pos] == 0:
        pos += 1
    argv: list[str] = []
    for _ in range(argc):
        if pos >= len(raw):
            break
        end = raw.find(b"\x00", pos)
        if end < 0:
            argv.append(raw[pos:].decode("utf-8", errors="replace"))
            break
        argv.append(raw[pos:end].decode("utf-8", errors="replace"))
        pos = end + 1
    return exe_path, argv


def launchd_job_coalition(label: str, *, ttl_sec: float = _COALITION_CACHE_TTL_SEC) -> int | None:
    """Return the resource coalition ID of `gui/<uid>/<label>`, cached for `ttl_sec`."""
    clean = (label or "").strip()
    if not clean:
        return None
    now_m = time.monotonic()
    with _CACHE_LOCK:
        hit = _COALITION_CACHE.get(clean)
        if hit is not None and (now_m - hit[0]) < ttl_sec:
            return hit[1]
    coal_id: int | None = None
    try:
        r = launchctl_job(
            "print",
            clean,
            allow_rehearsal=True,
            launchctl_bin="/bin/launchctl",
            capture_output=True,
            text=True,
            timeout=2.0,
            run_fn=subprocess.run,
        )
        if r.returncode == 0:
            m = re.search(r"resource coalition\s*=\s*\{\s*ID\s*=\s*(\d+)", r.stdout or "")
            if m:
                coal_id = int(m.group(1))
    except Exception:
        coal_id = None
    with _CACHE_LOCK:
        _COALITION_CACHE[clean] = (now_m, coal_id)
    return coal_id


# ---------------------------------------------------------------------------
# Core single-process pin operation (strictly honoring Rules #1-#5)
# ---------------------------------------------------------------------------


def _record_unpinnable_once(state_dir: Path, path_str: str, err_name: str, reason: str) -> None:
    key = (str(state_dir), path_str, err_name)
    should_log = False
    with _CACHE_LOCK:
        if key not in _LOGGED_UNPINNABLE:
            _LOGGED_UNPINNABLE.add(key)
            should_log = True
    if should_log:
        _append_audit_event(state_dir, "pin_unpinnable", path=path_str, errno=err_name, reason=reason)


def _classify_existing_pin_via_index(
    *,
    pid: int,
    ino: int,
    pin_path: str,
    pdir_dev: int,
    prefixes: tuple[str, ...],
    pins_index: dict[str, str],
    allow_fn: Callable[[str], bool],
) -> dict[str, Any]:
    """Classify a process whose `proc_pidpath` resolved through an existing pin, without EVER statting any pin.

    Symmetry-breaking safety rule (zero concurrent-unlink race with any companion guard):
      - Fleet NEVER relies on a foreign `*.noindex` link to delete Fleet's last pin when the original
        program file is deleted or unknown — if both Fleet and a companion guard saw each other's link
        and both unlinked simultaneously, the running process would become a ghost.
      - Report `not_allowlisted` (so GC removes all our disallowed pins) ONLY when `pins-index.json`
        records a non-allowlisted original path whose file is verified STILL INTACT on disk with the
        same `(st_dev, st_ino)` (so no pin is needed at all).
      - Otherwise (original deleted/replaced or original unknown), keep `ino` alive (`already_pinned`)
        so sweep dedupe trims our dir down to exactly ONE shortest pin and reports it in `kept_pins`
        with reason `"original_deleted"` or `"original_unknown"`.
    """
    orig_p = pins_index.get(str(ino))
    if orig_p and not _is_inside_pins_dir(orig_p, prefixes) and not _is_any_noindex_pin_path(orig_p):
        if not allow_fn(orig_p):
            try:
                ost = os.stat(orig_p)
                if int(ost.st_dev) == pdir_dev and int(ost.st_ino) == ino:
                    return {
                        "status": "not_allowlisted",
                        "pid": int(pid),
                        "path": orig_p,
                        "disallowed_pin_ino": ino,
                    }
            except OSError:
                pass
    return {"status": "already_pinned", "pid": int(pid), "inode": ino, "path": pin_path, "via_pin": True}


def pin_process(
    pid: int,
    *,
    state_dir: Path | str | None = None,
    pidpath_fn: Callable[[int], tuple[str | None, int]] | None = None,
    allowlist_fn: Callable[[str], bool] | None = None,
    _pdir: Path | None = None,
    _pdir_dev: int | None = None,
    _pdir_prefixes: tuple[str, ...] | None = None,
    _existing_by_ino: dict[int, list[tuple[str, str]]] | None = None,
    _name_to_ino: dict[str, int] | None = None,
    _launcher_paths: tuple[str, ...] | None = None,
    _launcher_dev_inos: frozenset[tuple[int, int]] | None = None,
    _pins_index: dict[str, str] | None = None,
    _foreign_dir_cache: dict[str, tuple[dict[int, list[tuple[str, str]]], dict[str, int]]] | None = None,
) -> dict[str, Any]:
    """Ensure the running executable of `pid` (if on the strict CLI allowlist) has a pin in `<state_dir>/pins.noindex`.

    Returns a dict with `status` in:
      - `"pinned"` / `"already_pinned"` (with `inode`, `path`)
      - `"not_allowlisted"` (non-CLI binary skipped to avoid dyld `@executable_path` interference)
      - `"excluded_launcher"`
      - `"system_immutable"`
      - `"unpinnable"` (with `path`, `errno`, `reason`)
      - `"race_retry"` (post-link verification failed; newly created pin immediately unlinked)
      - `"ghost"` (alive + `proc_pidpath` returned ENOENT)
      - `"gone"` (process exited / ESRCH / EPERM on proc_pidpath)
    """
    sd = _resolve_state_dir(state_dir)
    pdir = _pdir if _pdir is not None else ensure_pins_dir(sd)
    pdir_dev = _pdir_dev if _pdir_dev is not None else int(os.stat(str(pdir)).st_dev)
    prefixes = _pdir_prefixes if _pdir_prefixes is not None else _pins_dir_prefixes(pdir)
    get_pidpath = pidpath_fn or proc_pidpath_with_errno
    allow_fn = allowlist_fn or is_allowlisted_pin_target
    pins_index = _pins_index if _pins_index is not None else read_pins_index(sd)

    if _existing_by_ino is None or _name_to_ino is None:
        by_ino, name_to_ino = _scan_pins_name_map(pdir)
    else:
        by_ino, name_to_ino = _existing_by_ino, _name_to_ino

    launcher_paths = _launcher_paths if _launcher_paths is not None else excluded_launcher_paths()
    launcher_dev_inos = (
        _launcher_dev_inos if _launcher_dev_inos is not None else _excluded_launcher_dev_inos(launcher_paths)
    )

    path1, err1 = get_pidpath(int(pid))
    if not path1:
        if err1 == errno.ENOENT:
            return {"status": "ghost", "pid": int(pid), "errno": "ENOENT"}
        return {"status": "gone", "pid": int(pid), "errno": errno.errorcode.get(err1, str(err1))}

    # Case 1a: `proc_pidpath` resolved through our own `pins.noindex`.
    # NEVER call `os.stat` on a path inside `pins.noindex` — read inode from `os.scandir` map only!
    if _is_inside_pins_dir(path1, prefixes):
        base = os.path.basename(path1)
        ino = name_to_ino.get(base)
        if ino is None:
            # Refresh scandir once in case a concurrent startup call created the pin
            fresh_by_ino, fresh_names = _scan_pins_name_map(pdir)
            by_ino.update(fresh_by_ino)
            name_to_ino.update(fresh_names)
            ino = name_to_ino.get(base)
        if ino is not None:
            return _classify_existing_pin_via_index(
                pid=int(pid),
                ino=ino,
                pin_path=path1,
                pdir_dev=pdir_dev,
                prefixes=prefixes,
                pins_index=pins_index,
                allow_fn=allow_fn,
            )
        return {"status": "gone", "pid": int(pid)}

    # Case 1b: `proc_pidpath` resolved through a FOREIGN `.noindex` pin dir (e.g. a companion guard).
    # NEVER call `os.stat` or `os.link` on ANY `.noindex` pin path! Resolve inode via `os.scandir`
    # (`entry.inode()`, pure readdir `d_ino`, zero lookups!) and match against our own `os.scandir` map.
    # NEVER rely on the foreign link to remove our last pin when the original is deleted or unknown!
    if _is_any_noindex_pin_path(path1):
        base = os.path.basename(path1)
        fdir_str = os.path.dirname(path1)
        _f_by_ino, f_name_to_ino = _scan_foreign_pin_dir(fdir_str, cache=_foreign_dir_cache)
        f_ino = f_name_to_ino.get(base)
        if f_ino is None:
            m_ino = _PIN_FILENAME_INO_RE.match(base)
            if m_ino:
                f_ino = int(m_ino.group(1))
        if f_ino is not None:
            if f_ino in by_ino:
                return _classify_existing_pin_via_index(
                    pid=int(pid),
                    ino=f_ino,
                    pin_path=path1,
                    pdir_dev=pdir_dev,
                    prefixes=prefixes,
                    pins_index=pins_index,
                    allow_fn=allow_fn,
                )
            orig_p = pins_index.get(str(f_ino))
            if orig_p and not _is_inside_pins_dir(orig_p, prefixes) and not _is_any_noindex_pin_path(orig_p):
                _reanchor_vnode_path(orig_p, prefixes)
                if not allow_fn(orig_p):
                    return {"status": "not_allowlisted", "pid": int(pid), "path": orig_p}
                path_flipped, err_flipped = get_pidpath(int(pid))
                if err_flipped == 0 and path_flipped and not _is_any_noindex_pin_path(path_flipped):
                    path1 = path_flipped
                else:
                    return {"status": "race_retry", "pid": int(pid), "path": path1, "reason": "foreign_noindex_pin"}
            elif allow_fn is is_allowlisted_pin_target and not is_allowlisted_pin_filename(base):
                return {"status": "not_allowlisted", "pid": int(pid), "path": path1}
            else:
                return {"status": "race_retry", "pid": int(pid), "path": path1, "reason": "foreign_noindex_pin"}
        else:
            return {"status": "not_allowlisted", "pid": int(pid), "path": path1}

    # Case 2: Sealed system volume — immutable on macOS, skip silently without warning.
    if is_sealed_system_path(path1):
        return {"status": "system_immutable", "pid": int(pid), "path": path1}

    # Case 3: Fleetd launcher excluded by path.
    if _is_launcher_path(path1, launcher_paths):
        return {"status": "excluded_launcher", "pid": int(pid), "path": path1}

    # Case 3b: Strict allowlist — skip all non-CLI binaries BEFORE calling `os.link` (or `os.stat`).
    if not allow_fn(path1):
        return {"status": "not_allowlisted", "pid": int(pid), "path": path1}

    # Stat ONLY the original allowlisted program path (NEVER anything inside `.noindex`).
    try:
        st1 = os.stat(path1)
    except FileNotFoundError:
        # `path1` vanished in the sub-ms window between `proc_pidpath` and `os.stat` (e.g. a CLI
        # self-update unlinked the original binary, or a companion guard removed its pin during
        # stand-down). Immediately re-query `proc_pidpath` once so a process whose ONLY surviving
        # link is our own pin in `pins.noindex` recovers on this very sweep (via scandir only!).
        path_retry, err_retry = get_pidpath(int(pid))
        if err_retry == 0 and path_retry and _is_inside_pins_dir(path_retry, prefixes):
            base_r = os.path.basename(path_retry)
            ino_r = name_to_ino.get(base_r)
            if ino_r is None:
                fresh_by_ino, fresh_names = _scan_pins_name_map(pdir)
                by_ino.update(fresh_by_ino)
                name_to_ino.update(fresh_names)
                ino_r = name_to_ino.get(base_r)
            if ino_r is not None:
                return {"status": "already_pinned", "pid": int(pid), "inode": ino_r, "path": path_retry, "via_pin": True}
        return {"status": "race_retry", "pid": int(pid), "path": path1, "reason": "source_vanished_before_stat"}
    except OSError as exc:
        err_name = errno.errorcode.get(int(exc.errno or 0), "OSERROR")
        reason = f"{err_name}: {exc.strerror or exc}"
        _record_unpinnable_once(sd, path1, err_name, reason)
        return {"status": "unpinnable", "pid": int(pid), "path": path1, "errno": err_name, "reason": reason}

    dev1 = int(st1.st_dev)
    ino1 = int(st1.st_ino)

    # Case 4: Fleetd launcher excluded by `(st_dev, st_ino)` even if hard-linked under another path.
    if (dev1, ino1) in launcher_dev_inos:
        return {"status": "excluded_launcher", "pid": int(pid), "path": path1, "inode": ino1}

    # Case 5: Different filesystem/volume -> EXDEV (same volume only).
    if dev1 != pdir_dev:
        reason = "EXDEV: program is on a different volume from pins.noindex"
        _record_unpinnable_once(sd, path1, "EXDEV", reason)
        return {"status": "unpinnable", "pid": int(pid), "path": path1, "errno": "EXDEV", "reason": reason}

    # Case 6: Inode already present in `pins.noindex` (verified via `os.scandir` d_ino, zero stat on pin!).
    if ino1 in by_ino:
        # Still confirm the process didn't vanish/swap before we trust `ino1` as its live inode.
        path_chk, err_chk = get_pidpath(int(pid))
        if path_chk == path1 and err_chk == 0:
            return {"status": "already_pinned", "pid": int(pid), "inode": ino1, "path": path1, "via_pin": False}
        if not path_chk and err_chk == errno.ENOENT:
            return {"status": "ghost", "pid": int(pid), "errno": "ENOENT"}
        return {"status": "race_retry", "pid": int(pid), "path": path1, "reason": "pidpath_changed"}

    # Case 7: Create new hard-link pin `<inode>-<safe_basename>`.
    # Hard defense-in-depth: NEVER use any `.noindex` pin path (ours or foreign) as a link source!
    if _is_inside_pins_dir(path1, prefixes) or _is_any_noindex_pin_path(path1):
        return {"status": "race_retry", "pid": int(pid), "path": path1, "reason": "refused_noindex_source"}
    pin_name = f"{ino1}-{_safe_pin_basename(os.path.basename(path1))}"
    pin_path = os.path.join(str(pdir), pin_name)
    created_by_us = False
    try:
        os.link(path1, pin_path)
        created_by_us = True
    except FileExistsError:
        # Re-anchor XNU vnode name cache to `path1` immediately in case `link()` touched the pin name.
        _reanchor_vnode_path(path1, prefixes)
        # Another Fleet process created this pin concurrently; refresh scandir (never stat the pin!).
        fresh_by_ino, fresh_names = _scan_pins_name_map(pdir)
        by_ino.update(fresh_by_ino)
        name_to_ino.update(fresh_names)
        if ino1 in by_ino:
            path_chk, err_chk = get_pidpath(int(pid))
            if path_chk == path1 and err_chk == 0:
                return {"status": "already_pinned", "pid": int(pid), "inode": ino1, "path": path1, "via_pin": False}
        return {"status": "race_retry", "pid": int(pid), "path": path1, "reason": "link_exists_mismatch"}
    except FileNotFoundError:
        return {"status": "race_retry", "pid": int(pid), "path": path1, "reason": "source_vanished_before_link"}
    except OSError as exc:
        err_code = int(exc.errno or 0)
        err_name = errno.errorcode.get(err_code, "OSERROR")
        reason = f"{err_name}: {exc.strerror or exc}"
        if err_code in (errno.EXDEV, errno.EPERM, errno.EACCES):
            _record_unpinnable_once(sd, path1, err_name, reason)
            return {"status": "unpinnable", "pid": int(pid), "path": path1, "errno": err_name, "reason": reason}
        return {"status": "race_retry", "pid": int(pid), "path": path1, "reason": reason}

    # Rule #5: Post-link verification (NEVER call `os.stat` on `pin_path`!).
    # Stat `path1` FIRST right after `os.link(path1, pin_path)` so XNU's vnode name cache immediately
    # flips back from `pin_path` to `path1`, then verify:
    #   (a) `os.stat(path1)` still has `(dev1, ino1)`
    #   (b) `proc_pidpath(pid)` equals `path1` (or `pin_path` if an external observer flipped it mid-check,
    #       in which case we re-stat `path1` once more to flip it right back)
    #   (c) `os.scandir(pdir)` reports the newly created `pin_name`'s `d_ino == ino1`
    try:
        st2 = os.stat(path1)
    except OSError:
        st2 = None
    path2, err2 = get_pidpath(int(pid))
    if err2 == 0 and path2 == pin_path and st2 is not None and int(st2.st_dev) == dev1 and int(st2.st_ino) == ino1:
        _reanchor_vnode_path(path1, prefixes)
        path2_retry, err2_retry = get_pidpath(int(pid))
        if err2_retry == 0 and path2_retry:
            path2 = path2_retry
    fresh_by_ino, fresh_names = _scan_pins_name_map(pdir)
    created_d_ino = fresh_names.get(pin_name)
    created_entry_path = pin_path
    if created_d_ino is not None:
        for nm, ep in fresh_by_ino.get(created_d_ino, []):
            if nm == pin_name:
                created_entry_path = ep
                break

    verified = (
        err2 == 0
        and path2 in (path1, pin_path)
        and st2 is not None
        and int(st2.st_dev) == dev1
        and int(st2.st_ino) == ino1
        and created_d_ino == ino1
    )
    if not verified:
        if created_by_us:
            try:
                os.unlink(created_entry_path)
            except OSError:
                pass
            # `os.unlink(pin)` clears the vnode's cached name on macOS (`F_GETPATH` -> ENOENT);
            # immediately re-stat `path1` to re-anchor the vnode cache to the original path.
            _reanchor_vnode_path(path1, prefixes)
        _append_audit_event(
            sd,
            "pin_postlink_mismatch",
            pid=int(pid),
            path=path1,
            expected_inode=ino1,
            created_inode=created_d_ino,
            post_pidpath=path2,
            post_errno=err2,
            post_src_inode=(int(st2.st_ino) if st2 is not None else None),
        )
        return {"status": "race_retry", "pid": int(pid), "path": path1, "reason": "post_link_mismatch"}

    by_ino.setdefault(ino1, []).append((pin_name, created_entry_path))
    name_to_ino[pin_name] = ino1
    return {"status": "pinned", "pid": int(pid), "inode": ino1, "path": path1}


def pin_self(*, state_dir: Path | str | None = None) -> dict[str, Any]:
    """Best-effort startup self-pin for long-lived Fleet processes (`server`, `state_worker`, `seatd`, `pty_host`, `tap_server`)."""
    try:
        return pin_process(os.getpid(), state_dir=state_dir)
    except Exception as exc:
        return {"status": "error", "pid": os.getpid(), "error": str(exc)}


def pin_child_after_exec(
    child_pid: int,
    *,
    parent_exe: str | None = None,
    state_dir: Path | str | None = None,
    timeout_sec: float = 1.5,
) -> dict[str, Any]:
    """Wait briefly for a freshly forked child to `exec` its target CLI, then pin its executable."""
    if not child_pid or child_pid <= 1:
        return {"status": "gone", "pid": int(child_pid or 0)}
    if parent_exe is None:
        parent_exe, _ = proc_pidpath_with_errno(os.getpid())
    deadline = time.monotonic() + max(0.05, float(timeout_sec))
    last_path: str | None = None
    while time.monotonic() < deadline:
        p, err = proc_pidpath_with_errno(int(child_pid))
        if p:
            last_path = p
            if not parent_exe or p != parent_exe:
                return pin_process(int(child_pid), state_dir=state_dir)
        elif err == errno.ESRCH:
            return {"status": "gone", "pid": int(child_pid), "errno": "ESRCH"}
        time.sleep(0.04)
    if last_path:
        return pin_process(int(child_pid), state_dir=state_dir)
    return {"status": "gone", "pid": int(child_pid)}


def start_pin_child_thread(child_pid: int, *, state_dir: Path | str | None = None) -> threading.Thread:
    """Pin `child_pid` asynchronously right after `pty.fork()` so `pty_host` never blocks its PTY loop."""
    parent_exe, _ = proc_pidpath_with_errno(os.getpid())

    def _worker() -> None:
        try:
            pin_child_after_exec(child_pid, parent_exe=parent_exe, state_dir=state_dir)
        except Exception:
            pass

    t = threading.Thread(target=_worker, name=f"pin-child-{child_pid}", daemon=True)
    t.start()
    return t


# ---------------------------------------------------------------------------
# Ghost classification, relaunch parameter extraction, & backstop actions
# ---------------------------------------------------------------------------


def _load_manifest_by_name(state_dir: Path) -> dict[str, dict[str, Any]]:
    raw = _cfg.read_json(state_dir / "manifest.json", None)
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for item in raw.get("sessions") or []:
        if not isinstance(item, dict):
            continue
        nm = str(item.get("name") or "").strip()
        if nm:
            out[nm.lower()] = item
    return out


def is_default_no_auto_relaunch(name: str, role: str | None = None) -> bool:
    """True when a seat defaults to `no_auto_relaunch=True` (`chief-of-staff` / supervisor role)."""
    chief = _chief_role_name().strip().lower()
    if str(name or "").strip().lower() == chief:
        return True
    if str(role or "").strip().lower() == "supervisor":
        return True
    return False


def seat_no_auto_relaunch(
    sess_meta: dict[str, Any] | None = None,
    *,
    manifest_entry: dict[str, Any] | None = None,
    name: str | None = None,
    role: str | None = None,
) -> tuple[bool, str]:
    """Return `(no_auto_relaunch, source)` for a seat.

    Precedence:
      1. Explicit boolean `no_auto_relaunch` persisted in `manifest.json` (survives `pty_host` meta rewrites).
      2. Explicit boolean `no_auto_relaunch` on `sess_meta` (`sessions/<name>.json`).
      3. Default ON for `chief-of-staff` / supervisor role (`supervisor_default`), OFF otherwise.
    """
    if isinstance(manifest_entry, dict) and isinstance(manifest_entry.get("no_auto_relaunch"), bool):
        val = bool(manifest_entry["no_auto_relaunch"])
        return val, ("no_auto_relaunch" if val else "explicit_off")
    if isinstance(sess_meta, dict) and isinstance(sess_meta.get("no_auto_relaunch"), bool):
        val = bool(sess_meta["no_auto_relaunch"])
        return val, ("no_auto_relaunch" if val else "explicit_off")
    eff_name = (
        str(name or "").strip()
        or str((sess_meta or {}).get("name") or "").strip()
        or str((manifest_entry or {}).get("name") or "").strip()
    )
    eff_role = (
        str(role or "").strip()
        or str((sess_meta or {}).get("role") or "").strip()
        or str((manifest_entry or {}).get("role") or "").strip()
    )
    if is_default_no_auto_relaunch(eff_name, eff_role):
        return True, "supervisor_default"
    return False, ""


def _find_seat_meta_file(sd: Path, seat_name: str) -> tuple[Path | None, dict[str, Any] | None]:
    direct = sd / "sessions" / f"{seat_name}.json"
    raw = _cfg.read_json(direct, None)
    if isinstance(raw, dict) and raw.get("name"):
        return direct, dict(raw)
    low = seat_name.strip().lower()
    sdir = sd / "sessions"
    if sdir.is_dir():
        try:
            with os.scandir(str(sdir)) as it:
                for entry in it:
                    if not entry.name.endswith(".json"):
                        continue
                    data = _cfg.read_json(Path(entry.path), None)
                    if isinstance(data, dict) and str(data.get("name") or "").strip().lower() == low:
                        return Path(entry.path), dict(data)
        except OSError:
            pass
    return None, None


def get_seat_no_auto_relaunch(name: str, *, state_dir: Path | str | None = None) -> dict[str, Any]:
    """Read effective `no_auto_relaunch` state for a live or manifest seat."""
    seat_name = str(name or "").strip()
    if not seat_name:
        raise ValueError("Missing seat name")
    sd = _resolve_state_dir(state_dir)
    _, meta = _find_seat_meta_file(sd, seat_name)
    man = _load_manifest_by_name(sd).get(seat_name.lower())
    if meta is None and man is None:
        raise ValueError(f"Seat not found: {seat_name}")
    canonical = str((meta or man or {}).get("name") or seat_name)
    val, src = seat_no_auto_relaunch(meta, manifest_entry=man, name=canonical)
    return {
        "ok": True,
        "seat": canonical,
        "no_auto_relaunch": val,
        "source": src or "default",
    }


def set_seat_no_auto_relaunch(
    name: str,
    enabled: bool | None,
    *,
    state_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Set or reset per-seat `no_auto_relaunch` atomically (0600) in `manifest.json` and live session file."""
    seat_name = str(name or "").strip()
    if not seat_name:
        raise ValueError("Missing seat name")
    if enabled is not None and not isinstance(enabled, bool):
        raise ValueError("enabled must be a boolean or null")
    sd = _resolve_state_dir(state_dir)
    meta_path, meta = _find_seat_meta_file(sd, seat_name)
    low = seat_name.lower()

    man_file = sd / "manifest.json"
    updated_man_entry: dict[str, Any] | None = None
    canonical = str((meta or {}).get("name") or seat_name)

    with _cfg.state_lock("manifest"):
        m = _cfg.read_json(man_file, {"sessions": []}) or {"sessions": []}
        sessions_list = list(m.get("sessions") or [])
        found_idx: int | None = None
        for idx, item in enumerate(sessions_list):
            if isinstance(item, dict) and str(item.get("name") or "").strip().lower() == low:
                found_idx = idx
                canonical = str(item.get("name") or canonical)
                break
        if found_idx is None and meta is None:
            raise ValueError(f"Seat not found: {seat_name}")
        if found_idx is not None:
            entry = dict(sessions_list[found_idx])
        else:
            entry = {
                "name": canonical,
                "cli": str((meta or {}).get("cli") or "claude"),
                "account": str((meta or {}).get("account") or ""),
                "role": str((meta or {}).get("role") or "worker"),
                "cwd": str((meta or {}).get("cwd") or ""),
                "status": "active",
            }
        if enabled is None:
            entry.pop("no_auto_relaunch", None)
        else:
            entry["no_auto_relaunch"] = bool(enabled)
        if found_idx is not None:
            sessions_list[found_idx] = entry
        else:
            sessions_list.append(entry)
        m["sessions"] = sessions_list
        m["saved"] = time.strftime("%Y-%m-%d %H:%M")
        _cfg.write_json_atomic(man_file, m, mode=0o600)
        updated_man_entry = entry

    if meta_path is not None and meta is not None:
        fresh_meta = _cfg.read_json(meta_path, None)
        if isinstance(fresh_meta, dict):
            if enabled is None:
                fresh_meta.pop("no_auto_relaunch", None)
            else:
                fresh_meta["no_auto_relaunch"] = bool(enabled)
            try:
                _cfg.write_json_atomic(meta_path, fresh_meta, mode=0o600)
            except OSError:
                pass
            meta = fresh_meta

    val, src = seat_no_auto_relaunch(meta, manifest_entry=updated_man_entry, name=canonical)
    _append_audit_event(
        sd,
        "seat_no_auto_relaunch_set",
        seat=canonical,
        enabled=enabled,
        effective=val,
        source=src or "default",
    )
    return {
        "ok": True,
        "seat": canonical,
        "no_auto_relaunch": val,
        "source": src or "default",
    }


def _merge_seat_relaunch_meta(
    meta: dict[str, Any] | None,
    live_sess: dict[str, Any] | None = None,
    manifest_entry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Merge launch metadata from manifest -> live session -> session file without clobbering launch role or headless tty."""
    merged: dict[str, Any] = {}
    if isinstance(manifest_entry, dict):
        for k in (
            "name",
            "cli",
            "account",
            "role",
            "cwd",
            "model",
            "effort",
            "capability_tier",
            "needs_tags",
            "remote_control",
            "session_id",
            "no_auto_relaunch",
        ):
            v = manifest_entry.get(k)
            if v is not None and v != "":
                merged[k] = v
        if str(manifest_entry.get("launch_mode") or "").strip().lower() == "headless":
            merged["tty"] = None

    if isinstance(live_sess, dict):
        for k, v in live_sess.items():
            if k == "role" and merged.get("role"):
                continue
            if v is not None and v != "":
                merged[k] = v
        if "tty" in live_sess:
            merged["tty"] = live_sess["tty"]

    if isinstance(meta, dict):
        for k, v in meta.items():
            if v is not None and v != "":
                merged[k] = v
        if "tty" in meta:
            merged["tty"] = meta["tty"]
        if meta.get("role"):
            merged["role"] = meta["role"]

    if isinstance(live_sess, dict):
        if not (isinstance(meta, dict) and meta.get("session_id")) and live_sess.get("session_id"):
            merged["session_id"] = live_sess["session_id"]
        if not merged.get("cwd") and live_sess.get("cwd"):
            merged["cwd"] = live_sess["cwd"]

    return merged


def _load_session_meta_files(state_dir: Path) -> list[dict[str, Any]]:
    sdir = state_dir / "sessions"
    if not sdir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    try:
        with os.scandir(str(sdir)) as it:
            for entry in it:
                if not entry.name.endswith(".json"):
                    continue
                data = _cfg.read_json(Path(entry.path), None)
                if isinstance(data, dict) and data.get("name"):
                    out.append(data)
    except OSError:
        pass
    return out


def _extract_flag_from_argv(argv: list[str], *flag_names: str) -> str | None:
    for i, tok in enumerate(argv):
        for fn in flag_names:
            if tok == fn and i + 1 < len(argv):
                val = str(argv[i + 1]).strip().strip('"')
                if val:
                    return val
            if tok.startswith(fn + "="):
                val = tok.split("=", 1)[1].strip().strip('"')
                if val:
                    return val
    return None


def _extract_codex_resume_from_argv(argv: list[str]) -> str | None:
    for i, tok in enumerate(argv):
        if tok == "resume" and i + 1 < len(argv):
            cand = str(argv[i + 1]).strip()
            if cand and not cand.startswith("-"):
                return cand
    return None


def _extract_effort_from_argv(argv: list[str]) -> str | None:
    eff = _extract_flag_from_argv(argv, "--effort")
    if eff:
        return eff
    joined = " ".join(argv)
    m = re.search(r'model_reasoning_effort=\\?"?([A-Za-z0-9._-]+)', joined)
    if m:
        return m.group(1)
    return None


def extract_seat_relaunch_params(
    sess_meta: dict[str, Any],
    *,
    argv_fn: Callable[[int], tuple[str, list[str]]] = proc_argv,
) -> dict[str, Any]:
    """Build exact `migrate_from` + `resume_id` relaunch kwargs preserving live model/effort flags."""
    name = str(sess_meta.get("name") or "").strip()
    cli = str(sess_meta.get("cli") or "claude").strip()
    account = str(sess_meta.get("account") or "").strip()
    role = str(sess_meta.get("role") or "worker").strip()
    cwd = str(sess_meta.get("cwd") or "").strip()
    headless = not bool(sess_meta.get("tty"))

    host_pid = sess_meta.get("host_pid")
    child_pid = sess_meta.get("child_pid")
    _, host_argv = argv_fn(int(host_pid)) if isinstance(host_pid, int) and host_pid > 1 else ("", [])
    _, child_argv = argv_fn(int(child_pid)) if isinstance(child_pid, int) and child_pid > 1 else ("", [])

    # Model comes from the CLI child's own `--model` / `-m` flag ONLY (never Python's `-m fleetd.pty_host`).
    model = _extract_flag_from_argv(child_argv, "--model", "-m") or (str(sess_meta.get("model") or "").strip() or None)
    effort = _extract_effort_from_argv(child_argv) or _extract_effort_from_argv(host_argv) or (
        str(sess_meta.get("effort") or "").strip() or None
    )
    resume_id = (
        str(sess_meta.get("session_id") or "").strip()
        or _extract_flag_from_argv(child_argv, "--resume")
        or (_extract_codex_resume_from_argv(child_argv) if cli == "codex" else None)
        or _extract_flag_from_argv(host_argv, "--resume")
        or None
    )
    if not resume_id:
        try:
            from .messaging import find_exact_session

            live = find_exact_session(name)
            if isinstance(live, dict) and live.get("session_id"):
                resume_id = str(live["session_id"]).strip() or None
        except Exception:
            pass

    params: dict[str, Any] = {
        "name": name,
        "migrate_from": name,
        "cli": cli,
        "account": account,
        "cwd": cwd,
        "role": role,
        "model": model,
        "effort": effort,
        "resume_id": resume_id,
        "headless": headless,
        "confirm_remote_restart": False,
    }
    if sess_meta.get("capability_tier"):
        params["capability_tier"] = str(sess_meta["capability_tier"]).strip()
    if isinstance(sess_meta.get("needs_tags"), list) and sess_meta["needs_tags"]:
        params["needs_tags"] = [str(t) for t in sess_meta["needs_tags"] if str(t).strip()]
    if isinstance(sess_meta.get("no_auto_relaunch"), bool):
        params["no_auto_relaunch"] = bool(sess_meta["no_auto_relaunch"])
    return params


_extract_seat_relaunch_params = extract_seat_relaunch_params


class SeatBusyError(RuntimeError):
    """Raised when a seat is not safe to relaunch right now (maps to HTTP 409)."""

    def __init__(self, reason: str, *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = dict(detail or {})


class SeatRelaunchLockedError(RuntimeError):
    """Raised when a seat relaunch/migrate_from is in flight, within 10-min cooldown, or hit 2/hr cap (HTTP 409)."""

    def __init__(
        self,
        reason: str,
        *,
        kind: str = "relaunch_locked",
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.kind = kind
        self.detail = dict(detail or {})


class SeatKeeperUnavailableError(RuntimeError):
    """Raised when the permanent seat keeper (`fleet-seats`) is not running/healthy before relaunch (HTTP 409)."""

    def __init__(self, reason: str, *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = dict(detail or {})


class SeatNotEligibleError(RuntimeError):
    """Raised when a seat cannot be relaunched in place due to a precondition (e.g. missing_resume_id; HTTP 409)."""

    def __init__(self, code: str, message: str, *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.reason = code
        self.detail = dict(detail or {})


class SeatLivenessProofError(RuntimeError):
    """Raised when a relaunched seat fails the post-relaunch liveness/recovery proof (HTTP 502)."""

    def __init__(self, message: str, *, proof: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.proof = dict(proof or {})


SEAT_RELAUNCH_COOLDOWN_SEC: float = 600.0
FAILED_RELAUNCH_COOLDOWN_SEC: float = 300.0
AUTO_RELAUNCH_HOURLY_CAP: int = 2
AUTO_RELAUNCH_WINDOW_SEC: float = 3600.0
LIVENESS_PROOF_TIMEOUT_SEC: float = 30.0
_RELAUNCH_INFLIGHT_STALE_SEC: float = 300.0


def _safe_seat_lock_slug(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in str(name or "").strip().lower()) or "seat"


def seat_relaunch_lock_path(name: str, state_dir: Path | str | None = None) -> Path:
    sd = _resolve_state_dir(state_dir)
    return sd / "relaunch-locks" / f"{_safe_seat_lock_slug(name)}.json"


def _default_pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _nested_lock_set() -> set[tuple[str, str]]:
    s = getattr(_TLS, "nested_relaunch_locks", None)
    if s is None:
        s = set()
        _TLS.nested_relaunch_locks = s
    return s


def is_nested_relaunch_lock_held(name: str, *, state_dir: Path | str | None = None) -> bool:
    sd = _resolve_state_dir(state_dir)
    return (str(sd), _safe_seat_lock_slug(name)) in _nested_lock_set()


@contextlib.contextmanager
def nested_relaunch_lock_scope(name: str, *, state_dir: Path | str | None = None):
    key = (str(_resolve_state_dir(state_dir)), _safe_seat_lock_slug(name))
    held = _nested_lock_set()
    added = key not in held
    if added:
        held.add(key)
    try:
        yield
    finally:
        if added:
            held.discard(key)


def acquire_seat_relaunch_lock(
    name: str,
    *,
    state_dir: Path | str | None = None,
    source: str = "api",
    is_auto: bool = False,
    now: float | None = None,
    cooldown_sec: float = SEAT_RELAUNCH_COOLDOWN_SEC,
    hourly_cap: int = AUTO_RELAUNCH_HOURLY_CAP,
    window_sec: float = AUTO_RELAUNCH_WINDOW_SEC,
    pid_alive_fn: Callable[[int], bool] | None = None,
) -> dict[str, Any]:
    """Acquire the cross-process per-seat relaunch lock, enforcing in-flight, 10-min cooldown, and 2/hr auto cap."""
    seat_name = str(name or "").strip()
    if not seat_name:
        raise ValueError("Missing seat name for relaunch lock")
    sd = _resolve_state_dir(state_dir)
    slug = _safe_seat_lock_slug(seat_name)
    lpath = seat_relaunch_lock_path(seat_name, sd)
    ts_now = time.time() if now is None else float(now)
    check_alive = pid_alive_fn or _default_pid_alive

    with _cfg.state_lock(f"relaunch-{slug}"):
        rec = _cfg.read_json(lpath, {})
        if not isinstance(rec, dict):
            rec = {}

        # Recover stale in-flight lease left by a SIGKILL'd process
        if rec.get("in_flight"):
            holder_pid = rec.get("in_flight_pid")
            since = float(rec.get("in_flight_since") or 0.0)
            age = max(0.0, ts_now - since) if since > 0.0 else _RELAUNCH_INFLIGHT_STALE_SEC + 1.0
            alive = check_alive(int(holder_pid)) if isinstance(holder_pid, int) and holder_pid > 1 else False
            if alive and age < _RELAUNCH_INFLIGHT_STALE_SEC:
                raise SeatRelaunchLockedError(
                    f"Relaunch in progress for '{seat_name}' (started {int(age)}s ago by {rec.get('in_flight_source') or 'fleet'})",
                    kind="in_progress",
                    detail={
                        "seat": seat_name,
                        "in_flight_since": since,
                        "age_sec": round(age, 1),
                        "source": str(rec.get("in_flight_source") or ""),
                    },
                )
            rec["in_flight"] = False
            rec["in_flight_pid"] = None
            rec["in_flight_since"] = None

        # Prune auto-relaunch timestamps outside the rolling 1-hour window
        raw_auto = rec.get("auto_relaunch_times") if isinstance(rec.get("auto_relaunch_times"), list) else []
        recent_auto = [float(t) for t in raw_auto if isinstance(t, (int, float)) and (ts_now - float(t)) < window_sec]

        # Enforce 10-minute cooldown after any relaunch / migrate_from
        last_at = float(rec.get("last_relaunch_at") or 0.0)
        if last_at > 0.0 and (ts_now - last_at) < float(cooldown_sec):
            elapsed = max(0.0, ts_now - last_at)
            rem = max(1, int(round(float(cooldown_sec) - elapsed)))
            raise SeatRelaunchLockedError(
                f"Seat '{seat_name}' was just relaunched ({int(elapsed)}s ago; {rem}s cooldown remaining)",
                kind="just_relaunched",
                detail={
                    "seat": seat_name,
                    "last_relaunch_at": last_at,
                    "elapsed_sec": round(elapsed, 1),
                    "cooldown_remaining_sec": rem,
                    "source": str(rec.get("last_relaunch_source") or ""),
                },
            )

        # Enforce 2/hour cap on automatic relaunches (stops orphan/ghost/self-heal loops).
        # Applies ONLY to automatic attempts (`is_auto=True`); never blocks the owner's own Face ID press.
        if is_auto and len(recent_auto) >= int(hourly_cap):
            raise SeatRelaunchLockedError(
                f"Auto-relaunch cap reached ({int(hourly_cap)}/hour) for '{seat_name}'; switched to report-only",
                kind="hourly_cap",
                detail={
                    "seat": seat_name,
                    "auto_count_1h": len(recent_auto),
                    "hourly_cap": int(hourly_cap),
                },
            )

        # Enforce 5-minute failure backoff between automatic retries (stops 1-minute retry loops on failure).
        # Applies ONLY to automatic attempts (`is_auto=True`); never blocks the owner's own Face ID press.
        last_fail_at = float(rec.get("last_failed_at") or 0.0)
        if is_auto and last_fail_at > 0.0 and (ts_now - last_fail_at) < float(FAILED_RELAUNCH_COOLDOWN_SEC):
            elapsed_f = max(0.0, ts_now - last_fail_at)
            rem_f = max(1, int(round(float(FAILED_RELAUNCH_COOLDOWN_SEC) - elapsed_f)))
            retry_at = last_fail_at + float(FAILED_RELAUNCH_COOLDOWN_SEC)
            raise SeatRelaunchLockedError(
                f"Seat '{seat_name}' failed automatic relaunch {int(elapsed_f)}s ago; retrying in {rem_f}s",
                kind="recent_failure_backoff",
                detail={
                    "seat": seat_name,
                    "last_failed_at": last_fail_at,
                    "elapsed_sec": round(elapsed_f, 1),
                    "cooldown_remaining_sec": rem_f,
                    "retry_at": retry_at,
                    "last_failure_reason": str(rec.get("last_failure_reason") or ""),
                },
            )

        rec["seat"] = seat_name
        rec["in_flight"] = True
        rec["in_flight_pid"] = os.getpid()
        rec["in_flight_since"] = ts_now
        rec["in_flight_source"] = str(source or "api")
        rec["auto_relaunch_times"] = recent_auto
        lpath.parent.mkdir(parents=True, exist_ok=True)
        _cfg.write_json_atomic(lpath, rec, mode=0o600)
        return dict(rec)


def release_seat_relaunch_lock(
    name: str,
    *,
    state_dir: Path | str | None = None,
    succeeded: bool = True,
    is_auto: bool = False,
    source: str = "api",
    now: float | None = None,
    window_sec: float = AUTO_RELAUNCH_WINDOW_SEC,
    failure_reason: str | None = None,
) -> dict[str, Any]:
    """Release the per-seat relaunch lock, stamping 10-min cooldown on success or 5-min failure backoff + cap count on auto failure."""
    seat_name = str(name or "").strip()
    if not seat_name:
        return {}
    sd = _resolve_state_dir(state_dir)
    slug = _safe_seat_lock_slug(seat_name)
    lpath = seat_relaunch_lock_path(seat_name, sd)
    ts_now = time.time() if now is None else float(now)

    with _cfg.state_lock(f"relaunch-{slug}"):
        rec = _cfg.read_json(lpath, {})
        if not isinstance(rec, dict):
            rec = {}
        rec["seat"] = seat_name
        rec["in_flight"] = False
        rec["in_flight_pid"] = None
        rec["in_flight_since"] = None
        raw_auto = rec.get("auto_relaunch_times") if isinstance(rec.get("auto_relaunch_times"), list) else []
        recent_auto = [float(t) for t in raw_auto if isinstance(t, (int, float)) and (ts_now - float(t)) < window_sec]
        if succeeded:
            rec["last_relaunch_at"] = ts_now
            rec["last_relaunch_source"] = str(source or "api")
            rec.pop("last_failed_at", None)
            rec.pop("last_failure_reason", None)
            rec.pop("incident_key", None)
            rec.pop("alerted_incident_key", None)
            rec.pop("alerted_at", None)
            if is_auto:
                recent_auto.append(ts_now)
        else:
            rec["last_failed_at"] = ts_now
            if failure_reason:
                rec["last_failure_reason"] = str(failure_reason)[:240]
            if is_auto:
                recent_auto.append(ts_now)
        rec["auto_relaunch_times"] = recent_auto
        lpath.parent.mkdir(parents=True, exist_ok=True)
        _cfg.write_json_atomic(lpath, rec, mode=0o600)
        return dict(rec)


def read_seat_relaunch_lock(
    name: str,
    *,
    state_dir: Path | str | None = None,
    now: float | None = None,
    hourly_cap: int = AUTO_RELAUNCH_HOURLY_CAP,
    window_sec: float = AUTO_RELAUNCH_WINDOW_SEC,
    pid_alive_fn: Callable[[int], bool] | None = None,
) -> dict[str, Any]:
    """Read normalized lock/backoff/cap/alert state for `name` (treating dead-PID in_flight as False)."""
    seat_name = str(name or "").strip()
    if not seat_name:
        return {
            "in_flight": False,
            "in_flight_since": None,
            "in_flight_source": "",
            "retry_at": None,
            "gave_up": False,
            "auto_count_1h": 0,
            "last_failure_reason": "",
            "alerted_incident_key": "",
            "alerted_at": None,
        }
    sd = _resolve_state_dir(state_dir)
    rec = _cfg.read_json(seat_relaunch_lock_path(seat_name, sd), None)
    if not isinstance(rec, dict):
        return {
            "in_flight": False,
            "in_flight_since": None,
            "in_flight_source": "",
            "retry_at": None,
            "gave_up": False,
            "auto_count_1h": 0,
            "last_failure_reason": "",
            "alerted_incident_key": "",
            "alerted_at": None,
        }
    ts_now = time.time() if now is None else float(now)
    check_alive = pid_alive_fn or _default_pid_alive
    in_flight = False
    in_flight_since: float | None = None
    if rec.get("in_flight"):
        hp = rec.get("in_flight_pid")
        since = float(rec.get("in_flight_since") or 0.0)
        age = max(0.0, ts_now - since) if since > 0.0 else _RELAUNCH_INFLIGHT_STALE_SEC + 1.0
        if isinstance(hp, int) and hp > 1 and check_alive(hp) and age < _RELAUNCH_INFLIGHT_STALE_SEC:
            in_flight = True
            in_flight_since = since

    raw_auto = rec.get("auto_relaunch_times") if isinstance(rec.get("auto_relaunch_times"), list) else []
    recent_auto = [float(t) for t in raw_auto if isinstance(t, (int, float)) and (ts_now - float(t)) < window_sec]
    gave_up = len(recent_auto) >= int(hourly_cap)

    retry_at: float | None = None
    last_fail_at = float(rec.get("last_failed_at") or 0.0)
    if (not gave_up) and (not in_flight) and last_fail_at > 0.0:
        cand = last_fail_at + float(FAILED_RELAUNCH_COOLDOWN_SEC)
        if cand > ts_now:
            retry_at = cand

    return {
        "in_flight": in_flight,
        "in_flight_since": in_flight_since,
        "in_flight_source": str(rec.get("in_flight_source") or ""),
        "retry_at": retry_at,
        "gave_up": gave_up,
        "auto_count_1h": len(recent_auto),
        "last_failure_reason": str(rec.get("last_failure_reason") or ""),
        "alerted_incident_key": str(rec.get("alerted_incident_key") or ""),
        "alerted_at": rec.get("alerted_at"),
    }


def list_inflight_relaunch_locks(
    *,
    state_dir: Path | str | None = None,
    now: float | None = None,
    pid_alive_fn: Callable[[int], bool] | None = None,
) -> list[dict[str, Any]]:
    """Return every live in-flight relaunch lock record under `<state_dir>/relaunch-locks/`.

    Stale locks (dead `in_flight_pid` or older than `_RELAUNCH_INFLIGHT_STALE_SEC`) are excluded.
    """
    sd = _resolve_state_dir(state_dir)
    ldir = sd / "relaunch-locks"
    if not ldir.is_dir():
        return []
    ts_now = time.time() if now is None else float(now)
    check_alive = pid_alive_fn or _default_pid_alive
    out: list[dict[str, Any]] = []
    try:
        with os.scandir(str(ldir)) as it:
            for entry in it:
                if not entry.name.endswith(".json"):
                    continue
                rec = _cfg.read_json(Path(entry.path), None)
                if not isinstance(rec, dict) or not rec.get("in_flight"):
                    continue
                seat_name = str(rec.get("seat") or "").strip()
                if not seat_name:
                    continue
                hp = rec.get("in_flight_pid")
                since = float(rec.get("in_flight_since") or 0.0)
                age = max(0.0, ts_now - since) if since > 0.0 else _RELAUNCH_INFLIGHT_STALE_SEC + 1.0
                if not (isinstance(hp, int) and hp > 1 and check_alive(hp) and age < _RELAUNCH_INFLIGHT_STALE_SEC):
                    continue
                out.append(
                    {
                        "seat": seat_name,
                        "in_flight": True,
                        "in_flight_since": since,
                        "in_flight_source": str(rec.get("in_flight_source") or ""),
                        "retry_at": None,
                        "gave_up": False,
                    }
                )
    except OSError:
        return []
    out.sort(key=lambda r: r["seat"].lower())
    return out


def record_seat_relaunch_alert(
    name: str,
    incident_key: str,
    *,
    state_dir: Path | str | None = None,
    now: float | None = None,
) -> bool:
    """Persist `alerted_incident_key` atomically (0600). Returns True iff this incident has NOT yet been alerted."""
    seat_name = str(name or "").strip()
    ikey = str(incident_key or "").strip()
    if not seat_name or not ikey:
        return False
    sd = _resolve_state_dir(state_dir)
    slug = _safe_seat_lock_slug(seat_name)
    lpath = seat_relaunch_lock_path(seat_name, sd)
    ts_now = time.time() if now is None else float(now)
    with _cfg.state_lock(f"relaunch-{slug}"):
        rec = _cfg.read_json(lpath, {})
        if not isinstance(rec, dict):
            rec = {}
        if str(rec.get("alerted_incident_key") or "") == ikey:
            return False
        rec["seat"] = seat_name
        rec["incident_key"] = ikey
        rec["alerted_incident_key"] = ikey
        rec["alerted_at"] = ts_now
        lpath.parent.mkdir(parents=True, exist_ok=True)
        _cfg.write_json_atomic(lpath, rec, mode=0o600)
        return True


def clear_seat_relaunch_alert(
    name: str,
    *,
    state_dir: Path | str | None = None,
) -> None:
    """Clear persisted alert/incident markers once a seat recovers."""
    seat_name = str(name or "").strip()
    if not seat_name:
        return
    sd = _resolve_state_dir(state_dir)
    slug = _safe_seat_lock_slug(seat_name)
    lpath = seat_relaunch_lock_path(seat_name, sd)
    if not lpath.is_file():
        return
    with _cfg.state_lock(f"relaunch-{slug}"):
        rec = _cfg.read_json(lpath, {})
        if not isinstance(rec, dict):
            return
        changed = False
        for k in ("incident_key", "alerted_incident_key", "alerted_at", "last_failed_at", "last_failure_reason"):
            if k in rec:
                rec.pop(k, None)
                changed = True
        if changed:
            _cfg.write_json_atomic(lpath, rec, mode=0o600)


def verify_keeper_ready_for_relaunch(
    *,
    state_dir: Path | str | None = None,
    keeper_ping_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify `com.imaginativeprompting.fleet-seats` is alive and version-matched BEFORE stopping a seat."""
    sd = _resolve_state_dir(state_dir)
    if keeper_ping_fn is not None:
        resp = keeper_ping_fn(state_dir=sd)
    else:
        from .seatd import SEATD_PROTOCOL_VERSION, SEATD_VERSION, check_seat_keeper_status, ping_seat_keeper

        try:
            resp = ping_seat_keeper(state_dir=sd, timeout=2.0)
        except Exception as exc:
            st = check_seat_keeper_status(state_dir=sd)
            if st.get("ok") and not st.get("version_mismatch") and st.get("running"):
                resp = {
                    "ok": True,
                    "pid": st.get("pid"),
                    "launcher_pid": st.get("launcher_pid"),
                    "seatd_version": st.get("version") or SEATD_VERSION,
                    "version": st.get("protocol_version") or SEATD_PROTOCOL_VERSION,
                }
            else:
                resp = {"ok": False, "error": str(exc)[:200], "detail": st.get("detail")}
    if not isinstance(resp, dict) or not resp.get("ok"):
        raise SeatKeeperUnavailableError(
            "Permanent seat keeper (fleet-seats) is not running or refused ping; refusing to stop existing seat",
            detail={"keeper": resp if isinstance(resp, dict) else {"ok": False}},
        )
    if resp.get("version_mismatch"):
        raise SeatKeeperUnavailableError(
            "Permanent seat keeper (fleet-seats) has a version mismatch; refusing to stop existing seat",
            detail={"keeper": resp},
        )
    return dict(resp)


def persist_seat_resume_before_relaunch(
    params: dict[str, Any],
    *,
    state_dir: Path | str | None = None,
) -> None:
    """Persist `resume_id` and launch params to `manifest.json` (0600) and verify by re-read BEFORE stopping the old seat."""
    seat_name = str(params.get("name") or "").strip()
    if not seat_name:
        raise ValueError("Missing seat name for resume persistence")
    sd = _resolve_state_dir(state_dir)
    man_file = sd / "manifest.json"
    low = seat_name.lower()
    expected_rid = str(params.get("resume_id") or "").strip()
    with _cfg.state_lock("manifest"):
        m = _cfg.read_json(man_file, {"sessions": []}) or {"sessions": []}
        sessions_list = list(m.get("sessions") or [])
        idx = next(
            (i for i, it in enumerate(sessions_list) if isinstance(it, dict) and str(it.get("name") or "").strip().lower() == low),
            None,
        )
        entry = dict(sessions_list[idx]) if idx is not None else {"name": seat_name, "status": "active"}
        for k in ("cli", "account", "role", "cwd", "model", "effort"):
            if params.get(k):
                entry[k] = params[k]
        if expected_rid:
            entry["session_id"] = expected_rid
        entry["launch_mode"] = "headless" if params.get("headless", True) else "iterm"
        if idx is not None:
            sessions_list[idx] = entry
        else:
            sessions_list.append(entry)
        m["sessions"] = sessions_list
        m["saved"] = time.strftime("%Y-%m-%d %H:%M")
        _cfg.write_json_atomic(man_file, m, mode=0o600)

        # Re-read manifest from disk to confirm session_id == resume_id BEFORE allowing old seat teardown.
        verified = _cfg.read_json(man_file, None)
        v_sessions = verified.get("sessions") if isinstance(verified, dict) else None
        v_entry = (
            next(
                (it for it in v_sessions if isinstance(it, dict) and str(it.get("name") or "").strip().lower() == low),
                None,
            )
            if isinstance(v_sessions, list)
            else None
        )
        if not isinstance(v_entry, dict):
            raise RuntimeError(f"Manifest re-read verification failed: entry missing for '{seat_name}'")
        if expected_rid and str(v_entry.get("session_id") or "").strip() != expected_rid:
            raise RuntimeError(
                f"Manifest re-read verification failed for '{seat_name}': "
                f"expected session_id={expected_rid!r}, got {v_entry.get('session_id')!r}"
            )


def verify_relaunched_seat_liveness(
    name: str,
    *,
    old_child_pid: int | None = None,
    expected_resume_id: str | None = None,
    expected_model: str | None = None,
    expected_effort: str | None = None,
    keeper_pids: set[int] | None = None,
    state_dir: Path | str | None = None,
    timeout_sec: float = LIVENESS_PROOF_TIMEOUT_SEC,
    poll_sec: float = 1.0,
    min_settle_sec: float = 2.0,
    require_mcp_child: bool = True,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] = proc_bsdinfo,
    responsible_fn: Callable[[int], tuple[int, str | None]] = proc_responsible_info,
    argv_fn: Callable[[int], tuple[str, list[str]]] = proc_argv,
    list_pids_fn: Callable[[], list[int]] | None = None,
    sock_call_fn: Callable[[str, dict[str, Any], float], dict[str, Any] | None] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """4-check post-relaunch liveness proof (keeper anchor, ~/Documents read, fleet_list round-trip, no auth regression)."""
    sd = _resolve_state_dir(state_dir)
    t0 = time.monotonic()
    deadline = t0 + max(1.0, float(timeout_sec))

    if sock_call_fn is None:
        from .messaging import _sock_call as _default_sock_call

        def _raw_call(sp: str, req: dict[str, Any], to: float) -> dict[str, Any] | None:
            r = _default_sock_call(sp, req, timeout=to)
            return r if isinstance(r, dict) else None
    else:
        _raw_call = sock_call_fn

    def call_sock(sp: str, req: dict[str, Any], to: float) -> dict[str, Any] | None:
        try:
            r = _raw_call(sp, req, to)
            return r if isinstance(r, dict) else None
        except (OSError, ValueError, TimeoutError):
            return None

    eff_keeper_pids = set(keeper_pids or ())
    if not eff_keeper_pids:
        smeta = _cfg.read_json(sd / "seatd.json", None)
        if isinstance(smeta, dict):
            for k in ("launcher_pid", "pid"):
                v = smeta.get(k)
                if isinstance(v, int) and v > 1:
                    eff_keeper_pids.add(v)

    last_proof: dict[str, Any] = {
        "ok": False,
        "keeper_ok": False,
        "documents_ok": False,
        "fleet_list_ok": False,
        "no_auth_error": False,
        "failed_check": "session_not_ready",
        "elapsed_sec": 0.0,
    }

    while True:
        elapsed = round(time.monotonic() - t0, 2)
        _, meta = _find_seat_meta_file(sd, name)
        if isinstance(meta, dict):
            new_cpid = meta.get("child_pid")
            sock_path = str(meta.get("sock_path") or "").strip()
            c_info = bsdinfo_fn(int(new_cpid)) if isinstance(new_cpid, int) and new_cpid > 1 else None
            alive = isinstance(c_info, dict) and int(c_info.get("status", 0)) != 5
            if alive and isinstance(new_cpid, int) and (old_child_pid is None or new_cpid != int(old_child_pid)):
                # 1. Keeper anchor & preserved identity (fail closed: require non-empty keeper pids,
                #    readable argv, exact --resume <id> pair, and present+equal --model/--effort when expected)
                rpid, _ = responsible_fn(new_cpid)
                keeper_ok = (
                    bool(eff_keeper_pids)
                    and isinstance(rpid, int)
                    and rpid > 1
                    and rpid != new_cpid
                    and rpid in eff_keeper_pids
                )
                _, c_argv = argv_fn(new_cpid)
                argv_readable = bool(c_argv)
                argv_ok = argv_readable
                if argv_readable:
                    if expected_resume_id:
                        got_resume = _extract_flag_from_argv(c_argv, "--resume")
                        if got_resume is None and str(meta.get("cli") or "").strip().lower() == "codex":
                            got_resume = _extract_codex_resume_from_argv(c_argv)
                        if got_resume != expected_resume_id:
                            argv_ok = False
                    if expected_model and _extract_flag_from_argv(c_argv, "--model", "-m") != expected_model:
                        argv_ok = False
                    if expected_effort and _extract_effort_from_argv(c_argv) != expected_effort:
                        argv_ok = False

                # 2. ~/Documents read proof inside the relaunched seat's coalition + live mcp_server child
                docs_resp = call_sock(sock_path, {"op": "probe_documents"}, 3.0) if sock_path else None
                docs_ok = bool(isinstance(docs_resp, dict) and docs_resp.get("ok") and docs_resp.get("documents_readable"))
                mcp_ok = True
                if require_mcp_child:
                    ch_map = _build_children_by_ppid(list_pids_fn=list_pids_fn, bsdinfo_fn=bsdinfo_fn)
                    descendants: list[int] = []
                    stack = list(ch_map.get(new_cpid) or [])
                    seen_p: set[int] = set()
                    while stack:
                        p = stack.pop()
                        if p in seen_p:
                            continue
                        seen_p.add(p)
                        descendants.append(p)
                        stack.extend(ch_map.get(p) or [])
                    mcp_ok = any(
                        "fleetd.mcp_server" in " ".join(argv_fn(dp)[1])
                        for dp in descendants
                    )

                # 3. fleet_list round-trip proof
                fl_resp = call_sock(sock_path, {"op": "probe_fleet_list"}, 5.0) if sock_path else None
                fl_ok = bool(
                    isinstance(fl_resp, dict)
                    and fl_resp.get("ok")
                    and fl_resp.get("self_present")
                    and not fl_resp.get("self_blocked_auth")
                )

                # 4. No immediate auth regression on PTY tail (require a real peek response!)
                peek_resp = call_sock(sock_path, {"op": "peek", "lines": 8}, 2.0) if sock_path else None
                peek_ok = (
                    isinstance(peek_resp, dict)
                    and peek_resp.get("ok") is True
                    and isinstance(peek_resp.get("lines"), list)
                )
                no_auth_ok = False
                if peek_ok:
                    tail_txt = "\n".join(str(x) for x in peek_resp["lines"][-6:]).lower()
                    no_auth_ok = not ("not logged in" in tail_txt and "/login" in tail_txt)

                failed = ""
                if not keeper_ok:
                    failed = "keeper_anchor_mismatch"
                elif not argv_readable:
                    failed = "launch_flags_unreadable"
                elif not argv_ok:
                    failed = "launch_flags_mismatch"
                elif not docs_ok:
                    failed = f"documents_read_failed:{(docs_resp or {}).get('errno') or (docs_resp or {}).get('error') or 'no_response'}"
                elif not mcp_ok:
                    failed = "mcp_server_child_missing"
                elif not fl_ok:
                    failed = f"fleet_list_failed:{(fl_resp or {}).get('error') or 'missing_self'}"
                elif not peek_ok:
                    failed = "peek_no_response"
                elif not no_auth_ok:
                    failed = "immediate_auth_error"

                last_proof = {
                    "ok": not failed,
                    "keeper_ok": keeper_ok and argv_ok,
                    "documents_ok": docs_ok and mcp_ok,
                    "fleet_list_ok": fl_ok,
                    "no_auth_error": no_auth_ok,
                    "new_child_pid": new_cpid,
                    "responsible_pid": rpid,
                    "failed_check": failed or None,
                    "elapsed_sec": elapsed,
                }
                if not failed and (time.monotonic() - t0) >= min(float(min_settle_sec), float(timeout_sec)):
                    return last_proof
        if time.monotonic() >= deadline:
            last_proof["elapsed_sec"] = round(time.monotonic() - t0, 2)
            return last_proof
        sleep_fn(min(float(poll_sec), max(0.05, deadline - time.monotonic())))


def _query_live_pty_status(sock_path: str | None, *, timeout: float = 1.0) -> dict[str, Any]:
    sp = str(sock_path or "").strip()
    if not sp or not os.path.exists(sp):
        return {}
    try:
        from .messaging import _sock_call

        resp = _sock_call(sp, {"op": "status"}, timeout=timeout)
        return resp if isinstance(resp, dict) and resp.get("ok") else {}
    except Exception:
        return {}


def _build_children_by_ppid(
    *,
    list_pids_fn: Callable[[], list[int]] | None = None,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] | None = None,
) -> dict[int, list[int]]:
    get_pids = list_pids_fn or list_all_pids
    get_bsd = bsdinfo_fn or proc_bsdinfo
    children_by_ppid: dict[int, list[int]] = {}
    for p in get_pids():
        info = get_bsd(p)
        if info:
            children_by_ppid.setdefault(int(info.get("ppid") or 0), []).append(p)
    return children_by_ppid


def check_seat_safe_to_relaunch(
    seat_meta: dict[str, Any],
    *,
    live_status_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    list_pids_fn: Callable[[], list[int]] | None = None,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] | None = None,
    argv_fn: Callable[[int], tuple[str, list[str]]] = proc_argv,
    children_by_ppid: dict[int, list[int]] | None = None,
    require_empty_input: bool = True,
    min_quiet_sec: float = 10.0,
    check_transcript_turn: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    """Check if a live seat is safe to relaunch in place (idle + empty input box + helper-only tree).

    Returns `(ok, reason, detail)`. Shared by `relaunch_seat_in_place` and orphan detection.
    """
    live_st = (
        live_status_fn(seat_meta)
        if live_status_fn is not None
        else _query_live_pty_status(seat_meta.get("sock_path"))
    ) or {}

    seat_state = str(live_st.get("state") or seat_meta.get("state") or "unknown").strip().lower()
    if "queue_len" in live_st and live_st["queue_len"] is not None:
        qlen = int(live_st["queue_len"])
    else:
        qlen = int(seat_meta.get("queue_len") or 0)
    human_typing = bool(
        live_st["human_typing"] if "human_typing" in live_st else seat_meta.get("human_typing", False)
    )
    if "input_empty" in live_st:
        input_empty = live_st.get("input_empty")
    else:
        input_empty = seat_meta.get("input_empty")
    prompt_draft = str(live_st.get("prompt_draft_text") or "").strip()
    quiet_sec = live_st.get("remote_draft_quiet_sec")

    detail: dict[str, Any] = {
        "state": seat_state,
        "queue_len": qlen,
        "human_typing": human_typing,
        "input_empty": input_empty,
        "blocking_children": [],
    }

    if seat_state != "idle":
        return False, f"Seat is not idle (state={seat_state})", detail
    if qlen > 0:
        return False, f"Seat has {qlen} queued message(s)", detail
    if human_typing:
        return False, "Owner is actively typing in seat", detail
    if prompt_draft:
        return False, "Seat input box has unsent draft text", detail
    if isinstance(quiet_sec, (int, float)) and float(quiet_sec) < float(min_quiet_sec):
        detail["remote_draft_quiet_sec"] = round(float(quiet_sec), 1)
        return False, f"Recent draft activity in seat input box ({float(quiet_sec):.1f}s ago)", detail
    if input_empty is False:
        return False, "Seat input box is not empty", detail
    if input_empty is None and require_empty_input:
        return False, "Seat input box state is not confirmed empty", detail

    if check_transcript_turn and str(seat_meta.get("cli") or "").strip().lower() == "claude":
        try:
            from .messaging import _claude_transcript_path, analyze_claude_transcript

            tpath = _claude_transcript_path(seat_meta)
            if tpath and tpath.is_file() and bool(analyze_claude_transcript(tpath).get("turn_active")):
                detail["turn_active"] = True
                return False, "Seat has an active Claude turn in flight", detail
        except Exception:
            pass

    child_pid = seat_meta.get("child_pid")
    blocking: list[int] = []
    if isinstance(child_pid, int) and child_pid > 1:
        cbp = (
            children_by_ppid
            if children_by_ppid is not None
            else _build_children_by_ppid(list_pids_fn=list_pids_fn, bsdinfo_fn=bsdinfo_fn)
        )
        blocking = _seat_blocking_children(seat_meta, cbp, argv_fn=argv_fn)
    detail["blocking_children"] = blocking[:5]
    if blocking:
        return False, f"Seat has non-helper child process(es) running (pids {blocking[:5]})", detail

    return True, "ready", detail


def _load_seat_relaunch_snapshot(sd: Path, seat_name: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any]]:
    meta: dict[str, Any] | None = None
    direct_path = sd / "sessions" / f"{seat_name}.json"
    raw_direct = _cfg.read_json(direct_path, None)
    if isinstance(raw_direct, dict) and raw_direct.get("name"):
        meta = dict(raw_direct)
    else:
        low = seat_name.lower()
        for item in _load_session_meta_files(sd):
            if str(item.get("name") or "").strip().lower() == low:
                meta = dict(item)
                break

    live_sess: dict[str, Any] | None = None
    try:
        from .messaging import find_exact_session

        found = find_exact_session(meta["name"] if meta else seat_name)
        if isinstance(found, dict):
            live_sess = found
    except Exception:
        live_sess = None

    if meta is None and live_sess is None:
        raise ValueError(f"Live seat not found: {seat_name}")

    manifest_by_name = _load_manifest_by_name(sd)
    lookup_name = str((meta or live_sess or {}).get("name") or seat_name).strip().lower()
    manifest_entry = manifest_by_name.get(lookup_name)
    merged = _merge_seat_relaunch_meta(meta, live_sess=live_sess, manifest_entry=manifest_entry)
    return meta, live_sess, merged


def relaunch_seat_in_place(
    name: str,
    *,
    owner_token: str | None = None,
    state_dir: Path | str | None = None,
    dry_run: bool = False,
    confirm_remote_restart: bool = False,
    wait_idle_sec: float = 0.0,
    force: bool = False,
    now: float | None = None,
    source: str = "api",
    is_auto: bool = False,
    require_keeper: bool = False,
    require_resume_id: bool = False,
    reject_wait_idle: bool = False,
    busy_reason_override: str | None = None,
    verify_liveness: bool = False,
    _internal_stranded_chief_self_heal: bool = False,
    on_lock_acquired: Callable[[], None] | None = None,
    keeper_ping_fn: Callable[..., dict[str, Any]] | None = None,
    proof_fn: Callable[..., dict[str, Any]] | None = None,
    poll_interval_sec: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
    live_status_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    list_pids_fn: Callable[[], list[int]] | None = None,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] | None = None,
    argv_fn: Callable[[int], tuple[str, list[str]]] = proc_argv,
    relaunch_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Relaunch a live seat in place preserving CLI, account, role, cwd, model, effort, and session id.

    Reuses the exact ghost-backstop relaunch path (`extract_seat_relaunch_params` -> `spawn_session(migrate_from=...)`).
    Refuses with `SeatBusyError` (HTTP 409) unless the seat is idle with an empty input box and only
    helpers in its process tree, unless `force=True` is explicitly confirmed by the owner.
    """
    seat_name = str(name or "").strip()
    if not seat_name:
        raise ValueError("Missing seat name for relaunch")

    sd = _resolve_state_dir(state_dir)
    expected_tok = _cfg.get_or_create_auth_token()
    if owner_token is None or owner_token != expected_tok:
        raise PermissionError("Invalid or missing owner token for seat relaunch")

    _, _, merged = _load_seat_relaunch_snapshot(sd, seat_name)
    old_child_pid = merged.get("child_pid") if isinstance(merged.get("child_pid"), int) else None
    params = extract_seat_relaunch_params(merged, argv_fn=argv_fn)
    params["confirm_remote_restart"] = bool(confirm_remote_restart)
    if _internal_stranded_chief_self_heal:
        params["_internal_stranded_chief_self_heal"] = True
    if not params.get("cwd"):
        raise ValueError(f"Seat '{params['name']}' has no recorded cwd")

    is_chief_target = params["name"].strip().lower() == _chief_role_name().strip().lower()
    eff_min_quiet = 60.0 if is_chief_target else 10.0

    safe_ok, safe_reason, safe_detail = check_seat_safe_to_relaunch(
        merged,
        live_status_fn=live_status_fn,
        list_pids_fn=list_pids_fn,
        bsdinfo_fn=bsdinfo_fn,
        argv_fn=argv_fn,
        min_quiet_sec=eff_min_quiet,
        check_transcript_turn=is_chief_target,
    )
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "seat": params["name"],
            "safe_to_relaunch": safe_ok,
            "busy_reason": None if safe_ok else safe_reason,
            "readiness": safe_detail,
            "params": params,
        }

    if not force and not safe_ok:
        if reject_wait_idle:
            raise SeatBusyError(busy_reason_override or safe_reason, detail={**safe_detail, "message": safe_reason})
        wait_cap = max(0.0, float(wait_idle_sec or 0.0))
        if wait_cap <= 0.0:
            raise SeatBusyError(busy_reason_override or safe_reason, detail=safe_detail)
        deadline = time.monotonic() + wait_cap
        poll_s = max(0.01, float(poll_interval_sec or 0.5))
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                raise SeatBusyError(busy_reason_override or safe_reason, detail=safe_detail)
            sleep_fn(min(poll_s, rem))
            _, _, merged = _load_seat_relaunch_snapshot(sd, seat_name)
            safe_ok, safe_reason, safe_detail = check_seat_safe_to_relaunch(
                merged,
                live_status_fn=live_status_fn,
                list_pids_fn=list_pids_fn,
                bsdinfo_fn=bsdinfo_fn,
                argv_fn=argv_fn,
            )
            if safe_ok:
                params = extract_seat_relaunch_params(merged, argv_fn=argv_fn)
                params["confirm_remote_restart"] = bool(confirm_remote_restart)
                if _internal_stranded_chief_self_heal:
                    params["_internal_stranded_chief_self_heal"] = True
                break

    if require_resume_id and not params.get("resume_id"):
        raise SeatNotEligibleError(
            "missing_resume_id",
            f"Seat '{params['name']}' has no recoverable resume_id; refusing to cold-start and drop conversation",
            detail={"seat": params["name"]},
        )

    keeper_info: dict[str, Any] | None = None
    if require_keeper:
        keeper_info = verify_keeper_ready_for_relaunch(state_dir=sd, keeper_ping_fn=keeper_ping_fn)

    # Persist resume_id + launch params BEFORE stopping the old seat so conversation is never lost (fail closed!).
    if params.get("resume_id"):
        persist_seat_resume_before_relaunch(params, state_dir=sd)

    def _default_with_token(**kw: Any) -> dict[str, Any]:
        from .spawner import spawn_session

        return spawn_session(owner_token=owner_token, **kw)

    acquire_seat_relaunch_lock(params["name"], state_dir=sd, source=source, is_auto=is_auto, now=now)
    if on_lock_acquired is not None:
        try:
            on_lock_acquired()
        except Exception:
            pass

    succeeded = False
    failure_reason: str | None = None
    proof_res: dict[str, Any] | None = None
    try:
        do_relaunch = relaunch_fn or _default_with_token
        with nested_relaunch_lock_scope(params["name"], state_dir=sd):
            spawn_res = do_relaunch(**params)
        if verify_liveness:
            kpids: set[int] = set()
            if isinstance(keeper_info, dict):
                for k in ("launcher_pid", "pid"):
                    v = keeper_info.get(k)
                    if isinstance(v, int) and v > 1:
                        kpids.add(v)
            do_proof = proof_fn or verify_relaunched_seat_liveness
            proof_res = do_proof(
                params["name"],
                old_child_pid=old_child_pid,
                expected_resume_id=params.get("resume_id"),
                expected_model=params.get("model"),
                expected_effort=params.get("effort"),
                keeper_pids=kpids or None,
                state_dir=sd,
            )
            if not isinstance(proof_res, dict) or not proof_res.get("ok"):
                failure_reason = str((proof_res or {}).get("failed_check") or "liveness_proof_failed")
                raise SeatLivenessProofError(
                    f"Relaunched seat '{params['name']}' failed liveness proof ({failure_reason})",
                    proof=proof_res if isinstance(proof_res, dict) else {"ok": False},
                )
        succeeded = True
    except Exception as exc:
        if not failure_reason:
            failure_reason = str(exc)[:240]
        raise
    finally:
        release_seat_relaunch_lock(
            params["name"],
            state_dir=sd,
            succeeded=succeeded,
            is_auto=is_auto,
            source=source,
            now=now,
            failure_reason=failure_reason,
        )

    try:
        from .orphans import clear_seat_from_orphans_status

        clear_seat_from_orphans_status(params["name"], state_dir=sd)
    except Exception:
        pass

    _append_audit_event(
        sd,
        "seat_relaunch_in_place",
        seat=params["name"],
        cli=params["cli"],
        account=params["account"],
        role=params["role"],
        model=params["model"],
        effort=params["effort"],
        resumed=bool(params["resume_id"]),
        forced=bool(force),
        verified=bool(verify_liveness),
    )
    out_res: dict[str, Any] = {
        "ok": True,
        "seat": params["name"],
        "forced": bool(force),
        "verified": bool(verify_liveness),
        "params": params,
        "result": spawn_res,
    }
    if proof_res is not None:
        out_res["proof"] = proof_res
    return out_res


def _seat_blocking_children(
    seat_meta: dict[str, Any],
    children_by_ppid: dict[int, list[int]],
    *,
    argv_fn: Callable[[int], tuple[str, list[str]]] = proc_argv,
) -> list[int]:
    """Return non-helper descendant PIDs running under a seat's `child_pid` (matching `preflight.py`)."""
    child_pid = seat_meta.get("child_pid")
    if not isinstance(child_pid, int) or child_pid <= 1:
        return []
    blocking: list[int] = []
    stack = list(children_by_ppid.get(child_pid, []))
    seen: set[int] = {child_pid}
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        exe, argv = argv_fn(p)
        cmdline = " ".join(argv) if argv else exe
        if any(pat in cmdline for pat in SEAT_HELPER_PATTERNS):
            continue
        blocking.append(p)
        stack.extend(children_by_ppid.get(p, []))
    return blocking


def _default_notify_fleet(to: str, message: str) -> None:
    try:
        from .messaging import send_message

        send_message(to, message, sender="fleet", interrupt=False)
    except Exception:
        pass


def _default_relaunch_seat(**kwargs: Any) -> dict[str, Any]:
    from .spawner import spawn_session

    tok = _cfg.get_or_create_auth_token()
    return spawn_session(owner_token=tok, **kwargs)


def _chief_role_name() -> str:
    try:
        from .owner import role_name

        return role_name("supervisor")
    except Exception:
        return "chief-of-staff"


def _is_confirmed_ghost(
    pid: int,
    *,
    pidpath_fn: Callable[[int], tuple[str | None, int]],
    bsdinfo_fn: Callable[[int], dict[str, Any] | None],
    recheck_delay_sec: float = 0.005,
) -> dict[str, Any] | None:
    """Confirm `pid` is genuinely alive (not exited/zombie) AND still returns ENOENT on `proc_pidpath`."""
    info = bsdinfo_fn(pid)
    if not info:
        return None
    if int(info.get("status", 0)) == _SZOMB:
        return None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return None
    except PermissionError:
        pass
    except OSError:
        return None

    # Short re-check to eliminate any transient `exec()` window
    if recheck_delay_sec > 0 and pidpath_fn is proc_pidpath_with_errno:
        time.sleep(recheck_delay_sec)
        p2, err2 = pidpath_fn(pid)
        if p2 or err2 != errno.ENOENT:
            return None
        info2 = bsdinfo_fn(pid)
        if not info2 or int(info2.get("status", 0)) == _SZOMB:
            return None
        info = info2
    return info


# ---------------------------------------------------------------------------
# Coalition discovery & periodic sweep
# ---------------------------------------------------------------------------


def _discover_fleet_targets(
    state_dir: Path,
    sessions: list[dict[str, Any]],
    *,
    launchd_labels: tuple[str, ...] | None = None,
    coalition_fn: Callable[[int], int | None] = proc_coalition,
) -> tuple[set[int], set[int]]:
    """Return `(target_coalitions, seed_session_host_pids)` for Fleet's own groups."""
    coals: set[int] = set()
    session_hosts: set[int] = set()

    # 1. Include seatd's coalition directly from `<state_dir>/seatd.json` (zero subprocess!).
    smeta = _cfg.read_json(state_dir / "seatd.json", None)
    if isinstance(smeta, dict):
        for k in ("pid", "launcher_pid"):
            p = smeta.get(k)
            if isinstance(p, int) and p > 1:
                c = coalition_fn(p)
                if c:
                    coals.add(c)

    # 2. Include our own coalition (when running inside `fleetd.state_worker` / `fleetd.server`).
    my_coal = coalition_fn(os.getpid())
    if my_coal:
        coals.add(my_coal)

    # 3. Headless sessions (tty is None) -> include their coalition (covers pre-keeper seats & orphans);
    #    iTerm2 sessions (tty is set) -> track host_pid tree only (never sweep unrelated iTerm2 tabs!).
    for s in sessions:
        hp = s.get("host_pid")
        cp = s.get("child_pid")
        if not s.get("tty"):
            for p in (hp, cp):
                if isinstance(p, int) and p > 1:
                    c = coalition_fn(p)
                    if c:
                        coals.add(c)
        elif isinstance(hp, int) and hp > 1:
            session_hosts.add(hp)

    # 4. Launchd labels (cached 60s; FLEET_PINS_LAUNCHD_LABELS overrides for isolated rehearsals).
    labels = launchd_labels
    if labels is None:
        raw_env = (os.environ.get("FLEET_PINS_LAUNCHD_LABELS") or "").strip()
        if raw_env:
            labels = tuple(tok.strip() for tok in raw_env.split(",") if tok.strip())
        elif os.environ.get("FLEET_ISOLATED") == "1":
            labels = ()
        else:
            labels = DEFAULT_FLEET_LAUNCHD_LABELS
    for lbl in labels:
        c = launchd_job_coalition(lbl)
        if c:
            coals.add(c)

    return coals, session_hosts


def sweep_fleet_pins(
    *,
    state_dir: Path | str | None = None,
    target_coalitions: set[int] | None = None,
    extra_pids: set[int] | None = None,
    launchd_labels: tuple[str, ...] | None = None,
    foreign_pins_dirs: tuple[Path | str, ...] | list[Path | str] | None = None,
    handle_ghost_backstop: bool = True,
    allowlist_fn: Callable[[str], bool] | None = None,
    list_pids_fn: Callable[[], list[int]] | None = None,
    coalition_fn: Callable[[int], int | None] | None = None,
    pidpath_fn: Callable[[int], tuple[str | None, int]] | None = None,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] | None = None,
    argv_fn: Callable[[int], tuple[str, list[str]]] | None = None,
    relaunch_fn: Callable[..., dict[str, Any]] | None = None,
    notify_fn: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Scan Fleet coalitions + session trees, pin allowlisted seat CLIs, GC dead/disallowed pins, and handle ghosts."""
    t0 = time.perf_counter()
    sd = _resolve_state_dir(state_dir)
    pdir = ensure_pins_dir(sd)
    pdir_dev = int(os.stat(str(pdir)).st_dev)
    pdir_prefixes = _pins_dir_prefixes(pdir)
    launcher_paths = excluded_launcher_paths()
    launcher_dev_inos = _excluded_launcher_dev_inos(launcher_paths)
    allow_fn = allowlist_fn or is_allowlisted_pin_target

    get_all_pids = list_pids_fn or list_all_pids
    get_coal = coalition_fn or proc_coalition
    get_pidpath = pidpath_fn or proc_pidpath_with_errno
    get_bsd = bsdinfo_fn or proc_bsdinfo
    get_argv = argv_fn or proc_argv
    do_relaunch = relaunch_fn or _default_relaunch_seat
    do_notify = notify_fn or _default_notify_fleet

    sessions = _load_session_meta_files(sd)
    if target_coalitions is None:
        coals, seed_hosts = _discover_fleet_targets(
            sd, sessions, launchd_labels=launchd_labels, coalition_fn=get_coal
        )
    else:
        coals = set(target_coalitions)
        seed_hosts = set()

    extra_set = {int(p) for p in (extra_pids or ()) if int(p) > 1}
    all_pids = get_all_pids()

    # Select all processes belonging to Fleet's coalitions (and in production mode, any process
    # whose macOS responsible executable is the Fleetd launcher, matching `seat_guard.py stand-down`).
    include_launcher_resp = (
        target_coalitions is None
        and os.environ.get("FLEET_ISOLATED") != "1"
        and not (os.environ.get("FLEET_PINS_LAUNCHD_LABELS") or "").strip()
        and coalition_fn is None
        and list_pids_fn is None
    )
    launcher_path_set = set(launcher_paths)
    scoped_pids: set[int] = set(extra_set)
    pid_coalition: dict[int, int | None] = {}
    if coals or include_launcher_resp:
        for p in all_pids:
            c = get_coal(p)
            if c is None:
                continue
            if c in coals:
                scoped_pids.add(p)
                pid_coalition[p] = c
            elif include_launcher_resp:
                rp = proc_responsible_path(p)
                if rp and (os.path.normpath(rp) in launcher_path_set or rp.endswith("/Fleetd.app/Contents/MacOS/Fleetd")):
                    scoped_pids.add(p)
                    pid_coalition[p] = c

    # Also include descendants of every iTerm2 / manifest `host_pid` without widening to iTerm2's whole coalition
    if seed_hosts:
        by_ppid: dict[int, list[int]] = {}
        for p in all_pids:
            if p in scoped_pids:
                continue
            info = get_bsd(p)
            if info:
                by_ppid.setdefault(int(info["ppid"]), []).append(p)
        stack = list(seed_hosts)
        while stack:
            cur = stack.pop()
            if cur in scoped_pids:
                continue
            scoped_pids.add(cur)
            stack.extend(by_ppid.get(cur, []))

    # Scan existing pins via `os.scandir` ONLY (ZERO stat/open/realpath inside `pins.noindex`!)
    by_ino, name_to_ino = _scan_pins_name_map(pdir)
    orig_pins_index = read_pins_index(sd)
    pins_index: dict[str, str] = dict(orig_pins_index)
    foreign_dir_cache: dict[str, tuple[dict[int, list[tuple[str, str]]], dict[str, int]]] = {}

    live_inodes: set[int] = set()
    statted_normal_inos: set[int] = set()
    pinnable_count = 0
    pinned_count = 0
    newly_pinned = 0
    race_retry_count = 0
    system_skipped = 0
    launcher_skipped = 0
    not_allowlisted_skipped = 0
    unpinnable_map: dict[str, dict[str, Any]] = {}
    raw_ghosts: list[dict[str, Any]] = []

    for pid in sorted(scoped_pids):
        res = pin_process(
            pid,
            state_dir=sd,
            pidpath_fn=get_pidpath,
            allowlist_fn=allow_fn,
            _pdir=pdir,
            _pdir_dev=pdir_dev,
            _pdir_prefixes=pdir_prefixes,
            _existing_by_ino=by_ino,
            _name_to_ino=name_to_ino,
            _launcher_paths=launcher_paths,
            _launcher_dev_inos=launcher_dev_inos,
            _pins_index=pins_index,
            _foreign_dir_cache=foreign_dir_cache,
        )
        st = res.get("status")
        if st == "pinned":
            pinnable_count += 1
            pinned_count += 1
            newly_pinned += 1
            if isinstance(res.get("inode"), int):
                ino = int(res["inode"])
                live_inodes.add(ino)
                statted_normal_inos.add(ino)
                rpath = str(res.get("path") or "")
                if rpath and not _is_inside_pins_dir(rpath, pdir_prefixes) and not _is_any_noindex_pin_path(rpath):
                    pins_index[str(ino)] = rpath
        elif st == "already_pinned":
            pinnable_count += 1
            pinned_count += 1
            if isinstance(res.get("inode"), int):
                ino = int(res["inode"])
                live_inodes.add(ino)
                rpath = str(res.get("path") or "")
                if not res.get("via_pin") and rpath and not _is_inside_pins_dir(rpath, pdir_prefixes) and not _is_any_noindex_pin_path(rpath):
                    statted_normal_inos.add(ino)
                    pins_index[str(ino)] = rpath
        elif st == "not_allowlisted":
            not_allowlisted_skipped += 1
        elif st == "system_immutable":
            system_skipped += 1
        elif st == "excluded_launcher":
            launcher_skipped += 1
        elif st == "unpinnable":
            pinnable_count += 1
            upath = str(res.get("path") or "")
            if upath and not _is_inside_pins_dir(upath, pdir_prefixes) and upath not in unpinnable_map:
                unpinnable_map[upath] = {
                    "path": upath,
                    "errno": str(res.get("errno") or "OSERROR"),
                    "reason": str(res.get("reason") or "unpinnable"),
                }
        elif st == "race_retry":
            pinnable_count += 1
            race_retry_count += 1
        elif st == "ghost":
            ginfo = _is_confirmed_ghost(pid, pidpath_fn=get_pidpath, bsdinfo_fn=get_bsd)
            if ginfo is not None:
                pinnable_count += 1
                raw_ghosts.append(
                    {
                        "pid": int(pid),
                        "ppid": int(ginfo.get("ppid") or 0),
                        "program": str(ginfo.get("comm") or "unknown"),
                        "coalition": pid_coalition.get(pid) or get_coal(pid),
                    }
                )

    # Once per pass, stat each live pinned inode's remembered ORIGINAL normal path (NEVER the pin!).
    # While both names exist, macOS sometimes reports the pin path from proc_pidpath;
    # statting the original path once per pass flips the kernel back and tells us whether the original is
    # truly gone/replaced (`original_deleted`), unknown (`original_unknown`), or still intact on disk.
    original_deleted_inodes: set[int] = set()
    original_deleted_programs: list[str] = []
    kept_reasons: dict[int, tuple[str, str | None]] = {}
    for ino in sorted(live_inodes):
        if ino in statted_normal_inos:
            continue
        orig_path = pins_index.get(str(ino))
        if orig_path and not _is_inside_pins_dir(orig_path, pdir_prefixes) and not _is_any_noindex_pin_path(orig_path):
            try:
                ost = os.stat(orig_path)
                if int(ost.st_dev) != pdir_dev or int(ost.st_ino) != ino:
                    original_deleted_inodes.add(ino)
                    original_deleted_programs.append(orig_path)
                    kept_reasons[ino] = ("original_deleted", orig_path)
            except OSError:
                original_deleted_inodes.add(ino)
                original_deleted_programs.append(orig_path)
                kept_reasons[ino] = ("original_deleted", orig_path)
        else:
            # Running via pin with no remembered normal path: keep 1 pin, report as original_unknown.
            original_deleted_inodes.add(ino)
            kept_reasons[ino] = ("original_unknown", None)

    # GC & per-inode deduplication:
    #   1. Dedupe every inode in our `pins.noindex` to at most ONE pin (keep the shortest clean name;
    #      doubled/tripled `<ino>-<ino>-...` aliases go first). Keeping one link in our own dir guarantees
    #      deduping can NEVER drop the last link or manufacture a ghost.
    #   2. Unlink pins whose inode is NOT referenced by any live kept process (including pre-Reload-6.1
    #      disallowed pins whose original is intact on disk). Fleet NEVER relies on any foreign `*.noindex`
    #      link to delete its last pin for a live process whose original is deleted or unknown.
    #   3. On a `race_retry_count > 0` sweep, skip general GC so a transient stat/pidpath race during a
    #      CLI self-update can NEVER unlink a live allowlisted process's sole surviving pin — while STILL
    #      safely removing explicitly disallowed pins whose `orig_p` is verified intact on disk.
    #   4. Immediately call `os.stat(orig_path)` right after `os.unlink(pin)` so XNU does not leave the
    #      shared vnode's cached path in `ENOENT`.
    gc_removed = 0
    disallowed_gc_removed = 0
    disallowed_gc_names: list[str] = []
    scan_ok = bool(all_pids) or (target_coalitions is not None and len(extra_set) == 0)
    if scan_ok:
        fresh_pins = scan_pins(pdir)
        for ino, entries in fresh_pins.items():
            orig_p = pins_index.get(str(ino))
            if ino in live_inodes:
                # Dedupe live inode to at most ONE pin (keep shortest/cleanest; unlink aliases).
                if len(entries) > 1:
                    ranked = sorted(entries, key=_pin_keep_sort_key)
                    unlinked_dups = 0
                    for nm, epath in ranked[1:]:
                        try:
                            os.unlink(epath)
                            gc_removed += 1
                            unlinked_dups += 1
                            if is_doubled_pin_filename(nm) or (
                                allow_fn is is_allowlisted_pin_target and not is_allowlisted_pin_filename(nm)
                            ):
                                disallowed_gc_removed += 1
                                disallowed_gc_names.append(nm)
                        except FileNotFoundError:
                            pass
                        except OSError:
                            pass
                    if unlinked_dups > 0:
                        _reanchor_vnode_path(orig_p, pdir_prefixes)
                continue

            is_disallowed = bool(
                (orig_p and not allow_fn(orig_p))
                or (allow_fn is is_allowlisted_pin_target and any(not is_allowlisted_pin_filename(nm) for nm, _ in entries))
            )
            if race_retry_count > 0:
                if not is_disallowed:
                    continue
                if not (orig_p and not _is_inside_pins_dir(orig_p, pdir_prefixes) and not _is_any_noindex_pin_path(orig_p)):
                    continue
                try:
                    ost = os.stat(orig_p)
                    if int(ost.st_dev) != pdir_dev or int(ost.st_ino) != ino:
                        continue
                except OSError:
                    continue
            unlinked_here = 0
            for nm, epath in entries:
                try:
                    os.unlink(epath)
                    gc_removed += 1
                    unlinked_here += 1
                    if is_disallowed:
                        disallowed_gc_removed += 1
                        disallowed_gc_names.append(nm)
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            if unlinked_here > 0:
                _reanchor_vnode_path(orig_p, pdir_prefixes)
            pins_index.pop(str(ino), None)

    if disallowed_gc_removed > 0:
        _append_audit_event(
            sd,
            "pins_disallowed_gc",
            removed=disallowed_gc_removed,
            names=sorted(disallowed_gc_names)[:40],
        )

    final_pins_map = scan_pins(pdir)
    kept_pins: list[dict[str, Any]] = []
    for ino in sorted(kept_reasons):
        entries_kept = final_pins_map.get(ino) or []
        if not entries_kept:
            continue
        reason, prog = kept_reasons[ino]
        kept_pins.append(
            {
                "inode": int(ino),
                "pin_name": entries_kept[0][0],
                "reason": reason,
                "program": prog,
            }
        )
    # Keep `pins-index.json` strictly synchronized with pins still present in `pins.noindex`.
    pins_index = {k: v for k, v in pins_index.items() if k.isdigit() and int(k) in final_pins_map}
    if pins_index != orig_pins_index:
        try:
            _cfg.write_json_atomic(pins_index_path(sd), pins_index)
        except OSError:
            pass

    # Ghost backstop handling
    active_ghosts: list[dict[str, Any]] = []
    relaunched_seats: list[str] = []
    if raw_ghosts:
        active_ghosts, relaunched_seats = _handle_detected_ghosts(
            sd,
            raw_ghosts,
            sessions=sessions,
            scoped_pids=scoped_pids,
            handle_backstop=handle_ghost_backstop,
            bsdinfo_fn=get_bsd,
            argv_fn=get_argv,
            relaunch_fn=do_relaunch,
            notify_fn=do_notify,
        )

    final_pin_count = len(final_pins_map)
    unpinnable_list = sorted(unpinnable_map.values(), key=lambda x: x["path"])
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    now_ts = time.time()

    status_payload: dict[str, Any] = {
        "updated_at": now_ts,
        "elapsed_ms": elapsed_ms,
        "allowlist_mode": "seat_cli_only",
        "processes_scanned": len(scoped_pids),
        "pinnable_count": pinnable_count,
        "pinned_count": pinned_count,
        "newly_pinned": newly_pinned,
        "race_retry_count": race_retry_count,
        "pin_files": final_pin_count,
        "original_deleted_count": len(original_deleted_inodes),
        "original_deleted_programs": sorted(set(original_deleted_programs)),
        "original_unknown_programs": sorted(
            str(k["pin_name"]) for k in kept_pins if k.get("reason") == "original_unknown" and k.get("pin_name")
        ),
        "kept_pins": kept_pins,
        "gc_removed": gc_removed,
        "disallowed_gc_removed": disallowed_gc_removed,
        "system_skipped": system_skipped,
        "launcher_skipped": launcher_skipped,
        "not_allowlisted_skipped": not_allowlisted_skipped,
        "unpinnable": unpinnable_list,
        "unpinnable_count": len(unpinnable_list),
        "ghosts": active_ghosts,
        "ghost_count": len(active_ghosts),
        "ghost_seats": sorted({str(g["seat"]) for g in active_ghosts if g.get("seat")}),
        "relaunched_seats": relaunched_seats,
        "ok": (len(active_ghosts) == 0 and len(unpinnable_list) == 0 and pinned_count >= pinnable_count),
    }

    try:
        _cfg.write_json_atomic(pins_status_path(sd), status_payload)
    except OSError:
        pass

    return status_payload


def _handle_detected_ghosts(
    state_dir: Path,
    raw_ghosts: list[dict[str, Any]],
    *,
    sessions: list[dict[str, Any]],
    scoped_pids: set[int],
    handle_backstop: bool,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None],
    argv_fn: Callable[[int], tuple[str, list[str]]],
    relaunch_fn: Callable[..., dict[str, Any]],
    notify_fn: Callable[[str, str], None],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Classify each ghost (idle seat / busy seat / non-seat child), relaunch idle seats, notify & audit."""
    sd_key = str(state_dir)
    now_ts = time.time()
    now_m = time.monotonic()

    pid_to_seat: dict[int, dict[str, Any]] = {}
    for s in sessions:
        for k in ("host_pid", "child_pid"):
            p = s.get(k)
            if isinstance(p, int) and p > 1:
                pid_to_seat[p] = s

    # Build parent/child map across scoped PIDs (only needed when a ghost actually exists!)
    bsd_cache: dict[int, dict[str, Any] | None] = {}
    children_by_ppid: dict[int, list[int]] = {}
    for p in scoped_pids:
        info = bsdinfo_fn(p)
        bsd_cache[p] = info
        if info and int(info.get("ppid") or 0) > 1:
            children_by_ppid.setdefault(int(info["ppid"]), []).append(p)

    def _find_owning_seat(pid: int) -> dict[str, Any] | None:
        cur = pid
        seen: set[int] = set()
        for _ in range(20):
            if cur <= 1 or cur in seen:
                break
            seen.add(cur)
            if cur in pid_to_seat:
                return pid_to_seat[cur]
            info = bsd_cache.get(cur) if cur in bsd_cache else bsdinfo_fn(cur)
            bsd_cache[cur] = info
            if not info:
                break
            cur = int(info.get("ppid") or 0)
        return None

    chief = _chief_role_name()
    active_ghosts: list[dict[str, Any]] = []
    relaunched_seats: list[str] = []
    handled_seats: set[str] = set()

    for g in raw_ghosts:
        pid = int(g["pid"])
        program = str(g.get("program") or "unknown")
        with _CACHE_LOCK:
            first_seen = _GHOST_FIRST_SEEN.setdefault((sd_key, pid), now_ts)

        direct_seat = pid_to_seat.get(pid)
        if direct_seat is not None:
            seat_name = str(direct_seat.get("name") or "")
            if seat_name in handled_seats:
                continue
            handled_seats.add(seat_name)

            seat_state = str(direct_seat.get("state") or "unknown").strip().lower()
            qlen = int(direct_seat.get("queue_len") or 0)
            blocking = _seat_blocking_children(direct_seat, children_by_ppid, argv_fn=argv_fn)
            is_idle = (seat_state == "idle") and (qlen == 0) and (len(blocking) == 0)

            man_entry = _load_manifest_by_name(state_dir).get(seat_name.strip().lower())
            is_protected, prot_reason = seat_no_auto_relaunch(direct_seat, manifest_entry=man_entry)

            record: dict[str, Any] = {
                "pid": pid,
                "kind": "seat",
                "seat": seat_name,
                "program": program,
                "busy": not is_idle,
                "protected": is_protected,
                "notice": (
                    "Excluded from auto-relaunch; relaunch manually when safe to prevent the next Documents lockout."
                    if is_protected
                    else "Ghost executable detected; relaunching prevents the next Documents lockout."
                ),
                "since": first_seen,
            }

            if not handle_backstop:
                active_ghosts.append(record)
                continue

            if is_protected:
                # Never auto-relaunch chief-of-staff (supervisor role) or any seat with `no_auto_relaunch`:
                # report on Deck + one fleet line to chief-of-staff if it can still receive, never act on it.
                nkey = (sd_key, pid, "seat_protected")
                with _CACHE_LOCK:
                    should_notify = nkey not in _NOTIFIED_GHOSTS
                    if should_notify:
                        _NOTIFIED_GHOSTS.add(nkey)
                if should_notify:
                    _append_audit_event(
                        state_dir,
                        "ghost_detected",
                        kind="seat_protected",
                        seat=seat_name,
                        pid=pid,
                        program=program,
                        reason=prot_reason,
                        note="manual relaunch prevents the next Documents lockout (does not end an ongoing lockout)",
                    )
                    notify_fn(
                        chief,
                        f"Ghost seat '{seat_name}' (pid {pid}, program {program}) is excluded from auto-relaunch ({prot_reason}); marked on Deck — relaunch manually when safe to prevent the next Documents lockout.",
                    )
                active_ghosts.append(record)
                continue

            if is_idle:
                _append_audit_event(
                    state_dir,
                    "ghost_detected",
                    kind="seat_idle",
                    seat=seat_name,
                    pid=pid,
                    program=program,
                    note="relaunching idle ghost seat to prevent the next Documents lockout",
                )
                with _CACHE_LOCK:
                    last_try = _RELAUNCH_ATTEMPTS.get((sd_key, seat_name), 0.0)
                    can_try = (now_m - last_try) >= _RELAUNCH_COOLDOWN_SEC
                    if can_try:
                        _RELAUNCH_ATTEMPTS[(sd_key, seat_name)] = now_m

                if can_try:
                    manifest_entry = _load_manifest_by_name(state_dir).get(seat_name.strip().lower())
                    merged_seat = _merge_seat_relaunch_meta(direct_seat, manifest_entry=manifest_entry)
                    params = extract_seat_relaunch_params(merged_seat, argv_fn=argv_fn)
                    try:
                        acquire_seat_relaunch_lock(
                            seat_name,
                            state_dir=state_dir,
                            source="ghost_backstop",
                            is_auto=True,
                            now=now_ts,
                        )
                    except SeatRelaunchLockedError as lock_exc:
                        if lock_exc.kind == "hourly_cap":
                            record["protected"] = True
                            record["notice"] = "Auto-relaunch cap reached (2/hour); report-only — relaunch manually when safe."
                            _append_audit_event(
                                state_dir,
                                "ghost_auto_relaunch_capped",
                                seat=seat_name,
                                pid=pid,
                                program=program,
                                reason=lock_exc.reason,
                            )
                            nkey = (sd_key, pid, "seat_auto_capped")
                            with _CACHE_LOCK:
                                should_notify = nkey not in _NOTIFIED_GHOSTS
                                if should_notify:
                                    _NOTIFIED_GHOSTS.add(nkey)
                            if should_notify:
                                notify_fn(
                                    chief,
                                    f"Ghost seat '{seat_name}' hit the auto-relaunch cap (2/hour); switched to report-only — inspect before relaunching.",
                                )
                        else:
                            _append_audit_event(
                                state_dir,
                                "ghost_relaunch_skipped_locked",
                                seat=seat_name,
                                pid=pid,
                                program=program,
                                kind=lock_exc.kind,
                                reason=lock_exc.reason,
                            )
                        active_ghosts.append(record)
                        continue
                    ghost_ok = False
                    try:
                        with nested_relaunch_lock_scope(seat_name, state_dir=state_dir):
                            relaunch_fn(**params)
                        ghost_ok = True
                        relaunched_seats.append(seat_name)
                        _append_audit_event(
                            state_dir,
                            "ghost_relaunch_ok",
                            seat=seat_name,
                            pid=pid,
                            program=program,
                            cli=params["cli"],
                            account=params["account"],
                            role=params["role"],
                            model=params["model"],
                            effort=params["effort"],
                            resumed=bool(params["resume_id"]),
                            note="relaunch prevents the next Documents lockout (does not end an ongoing lockout)",
                        )
                        continue  # Relaunched cleanly; no longer an active ghost
                    except Exception as exc:
                        err_msg = str(exc)[:240]
                        _append_audit_event(
                            state_dir,
                            "ghost_relaunch_failed",
                            seat=seat_name,
                            pid=pid,
                            program=program,
                            error=err_msg,
                            note="manual relaunch prevents the next Documents lockout",
                        )
                        nkey = (sd_key, pid, "seat_relaunch_failed")
                        with _CACHE_LOCK:
                            should_notify = nkey not in _NOTIFIED_GHOSTS
                            if should_notify:
                                _NOTIFIED_GHOSTS.add(nkey)
                        if should_notify:
                            notify_fn(
                                chief,
                                f"Ghost seat '{seat_name}' (pid {pid}, program {program}): auto-relaunch failed ({err_msg}); relaunch manually to prevent the next Documents lockout.",
                            )
                    finally:
                        release_seat_relaunch_lock(
                            seat_name,
                            state_dir=state_dir,
                            succeeded=ghost_ok,
                            is_auto=True,
                            source="ghost_backstop",
                            now=now_ts,
                        )
                active_ghosts.append(record)
            else:
                # Busy ghost seat: report to chief-of-staff once, surface on Deck, relaunch at first idle moment.
                nkey = (sd_key, pid, "seat_busy")
                with _CACHE_LOCK:
                    should_notify = nkey not in _NOTIFIED_GHOSTS
                    if should_notify:
                        _NOTIFIED_GHOSTS.add(nkey)
                if should_notify:
                    _append_audit_event(
                        state_dir,
                        "ghost_detected",
                        kind="seat_busy",
                        seat=seat_name,
                        pid=pid,
                        program=program,
                        state=seat_state,
                        queue_len=qlen,
                        blocking_children=blocking[:5],
                        note="queued for relaunch at first idle moment to prevent the next Documents lockout",
                    )
                    notify_fn(
                        chief,
                        f"Ghost seat '{seat_name}' (pid {pid}, program {program}) is busy right now; marked on Deck and will auto-relaunch at its first idle moment to prevent the next Documents lockout.",
                    )
                active_ghosts.append(record)
        else:
            # Non-seat ghost (child process, MCP server, etc.): NEVER kill; notify owning seat + chief-of-staff.
            owner_seat_obj = _find_owning_seat(pid)
            owning_seat = str(owner_seat_obj.get("name") or "") if owner_seat_obj else ""
            record = {
                "pid": pid,
                "kind": "non_seat",
                "seat": "",
                "owning_seat": owning_seat,
                "program": program,
                "busy": False,
                "since": first_seen,
            }
            active_ghosts.append(record)
            if not handle_backstop:
                continue

            nkey = (sd_key, pid, "non_seat")
            with _CACHE_LOCK:
                should_notify = nkey not in _NOTIFIED_GHOSTS
                if should_notify:
                    _NOTIFIED_GHOSTS.add(nkey)
            if should_notify:
                _append_audit_event(
                    state_dir,
                    "ghost_detected",
                    kind="non_seat",
                    owning_seat=owning_seat or None,
                    pid=pid,
                    program=program,
                    note="restarting prevents the next Documents lockout (does not end an ongoing lockout)",
                )
                if owning_seat:
                    notify_fn(
                        owning_seat,
                        f"Ghost child process detected under your seat: program '{program}' (pid {pid}) has a deleted executable; restart it cleanly to prevent the next macOS Documents lockout (Fleet will not kill it automatically).",
                    )
                    notify_fn(
                        chief,
                        f"Ghost non-seat process '{program}' (pid {pid}) under seat '{owning_seat}' has a deleted executable; notified '{owning_seat}' (not killed automatically — restarting prevents the next Documents lockout).",
                    )
                else:
                    notify_fn(
                        chief,
                        f"Ghost non-seat Fleet process '{program}' (pid {pid}) has a deleted executable; not killed automatically (restarting prevents the next Documents lockout).",
                    )

    return active_ghosts, relaunched_seats


# ---------------------------------------------------------------------------
# Status readers, Deck annotation, and `fleet doctor` check
# ---------------------------------------------------------------------------


def read_pins_status(state_dir: Path | str | None = None) -> dict[str, Any] | None:
    sd = _resolve_state_dir(state_dir)
    data = _cfg.read_json(pins_status_path(sd), None)
    return data if isinstance(data, dict) else None


def annotate_sessions_with_ghosts(
    sessions: list[dict[str, Any]],
    *,
    state_dir: Path | str | None = None,
    pins_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Attach non-private `ghost` metadata onto any live session whose process is currently a ghost."""
    st = pins_status if isinstance(pins_status, dict) else read_pins_status(state_dir)
    ghosts_by_seat: dict[str, dict[str, Any]] = {}
    if isinstance(st, dict):
        for g in st.get("ghosts") or []:
            if not isinstance(g, dict):
                continue
            sname = str(g.get("seat") or "").strip().lower()
            if sname:
                ghosts_by_seat[sname] = {
                    "program": str(g.get("program") or "unknown"),
                    "busy": bool(g.get("busy", True)),
                    "protected": bool(g.get("protected", False)),
                    "notice": str(g.get("notice") or ""),
                    "since": g.get("since"),
                }
    for s in sessions:
        if not isinstance(s, dict):
            continue
        sname = str(s.get("name") or "").strip().lower()
        if sname in ghosts_by_seat:
            s["ghost"] = ghosts_by_seat[sname]
        else:
            s.pop("ghost", None)
    return summarize_pins_for_deck(st)


def summarize_pins_for_deck(st: dict[str, Any] | None) -> dict[str, Any]:
    """Return a clean, host-path-free summary of program pins for the Deck state payload."""
    if not isinstance(st, dict):
        return {
            "ok": False,
            "available": False,
            "pinnable_count": 0,
            "pinned_count": 0,
            "pin_files": 0,
            "original_deleted_count": 0,
            "ghost_count": 0,
            "ghost_seats": [],
            "unpinnable_count": 0,
            "updated_at": None,
        }
    return {
        "ok": bool(st.get("ok", False)),
        "available": True,
        "pinnable_count": int(st.get("pinnable_count") or 0),
        "pinned_count": int(st.get("pinned_count") or 0),
        "pin_files": int(st.get("pin_files") or 0),
        "original_deleted_count": int(st.get("original_deleted_count") or 0),
        "ghost_count": int(st.get("ghost_count") or 0),
        "ghost_seats": [str(x) for x in (st.get("ghost_seats") or []) if str(x).strip()],
        "unpinnable_count": int(st.get("unpinnable_count") or 0),
        "updated_at": st.get("updated_at"),
    }


def check_program_pins_status(
    *,
    state_dir: Path | str | None = None,
    max_age_sec: float = 120.0,
) -> dict[str, Any]:
    """Build the `fleet doctor` `"Program pins"` check dict."""
    sd = _resolve_state_dir(state_dir)
    st = read_pins_status(sd)
    if not isinstance(st, dict):
        return {
            "name": "Program pins",
            "ok": False,
            "detail": "no pin sweep recorded yet (is fleetd running?)",
        }

    updated_at = float(st.get("updated_at") or 0.0)
    age = time.time() - updated_at if updated_at > 0 else float("inf")
    if age > max_age_sec:
        return {
            "name": "Program pins",
            "ok": False,
            "detail": f"pin sweep stale ({int(age)}s old — state_worker may not be running)",
        }

    pinnable = int(st.get("pinnable_count") or 0)
    pinned = int(st.get("pinned_count") or 0)
    pin_files = int(st.get("pin_files") or 0)
    ghosts = [g for g in (st.get("ghosts") or []) if isinstance(g, dict)]
    unpinnable = [u for u in (st.get("unpinnable") or []) if isinstance(u, dict)]

    if ghosts:
        labels: list[str] = []
        for g in ghosts[:8]:
            if g.get("seat"):
                labels.append(f"{g['seat']} ({g.get('program', 'unknown')})")
            elif g.get("owning_seat"):
                labels.append(f"{g.get('program', 'unknown')} pid {g.get('pid')} under {g['owning_seat']}")
            else:
                labels.append(f"{g.get('program', 'unknown')} pid {g.get('pid')}")
        return {
            "name": "Program pins",
            "ok": False,
            "detail": (
                f"GHOST DETECTED ({len(ghosts)}): {', '.join(labels)} — "
                f"relaunching prevents the next Documents lockout (does not end an ongoing one); "
                f"{pinnable} processes, {pinned} pinned"
            ),
        }

    if unpinnable:
        parts = [
            f"{u.get('path', '?')} ({u.get('reason') or u.get('errno') or 'unpinnable'})"
            for u in unpinnable[:5]
            if PINS_DIR_NAME not in str(u.get("path") or "")
        ]
        more = f" +{len(unpinnable) - 5} more" if len(unpinnable) > 5 else ""
        return {
            "name": "Program pins",
            "ok": False,
            "detail": f"{pinnable} processes, {pinned} pinned, 0 ghosts; unpinnable: {', '.join(parts)}{more}",
        }

    if pinned < pinnable:
        return {
            "name": "Program pins",
            "ok": False,
            "detail": f"{pinnable} processes, {pinned} pinned ({pinnable - pinned} unpinned), 0 ghosts",
        }

    orig_del = int(st.get("original_deleted_count") or 0)
    saved_note = f", {orig_del} saved after update" if orig_del > 0 else ""
    return {
        "name": "Program pins",
        "ok": True,
        "detail": f"{pinnable} processes, {pinned} pinned, 0 ghosts ({pin_files} pins{saved_note})",
    }
