#!/usr/bin/env python3
"""Low-priority (`nice 10`) out-of-process state snapshot, watchdog, and sweeper worker for `fleetd`.

Running heavy state collection (`ps`, `lsof`, 40+ JSONL transcript scans, watchdog ticks,
and agent-browser auto-hide checks) in a separate `nice 10` process eliminates Python GIL
contention in `fleetd.server`, keeping `/health`, `/api/state`, SSE, and Tailscale HTTPS
instant even when Mac load averages exceed 100+.

Orphan prevention:
- `fleetd.server` passes its own PID explicitly (`--parent-pid <pid>` and `FLEET_PARENT_PID`).
- When launched as `python -m fleetd.state_worker`, the worker checks that its kernel parent
  still matches that PID (and is > 1) FIRST, before any heavy `fleetd.*` imports, starts a
  lightweight parent-watchdog thread to cover the import window itself, and re-checks on every
  loop iteration and sleep slice.
"""
from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any


def _parse_expected_parent_pid(argv: list[str] | None = None, env: Any = None) -> int | None:
    """Read explicit expected parent PID from `--parent-pid` argv or `FLEET_PARENT_PID` env."""
    args = list(sys.argv[1:] if argv is None else argv)
    for i, tok in enumerate(args):
        if tok == "--parent-pid" and i + 1 < len(args):
            try:
                val = int(args[i + 1])
                return val if val > 1 else None
            except ValueError:
                return None
        if tok.startswith("--parent-pid="):
            try:
                val = int(tok.split("=", 1)[1])
                return val if val > 1 else None
            except ValueError:
                return None
    raw_env = (os.environ if env is None else env).get("FLEET_PARENT_PID", "")
    if str(raw_env).strip():
        try:
            val = int(str(raw_env).strip())
            return val if val > 1 else None
        except ValueError:
            return None
    return None


def _parent_is_alive(expected_parent_pid: int | None) -> bool:
    """True only while kernel ppid > 1 and (when given) still equals `expected_parent_pid`."""
    ppid = os.getppid()
    if ppid <= 1:
        return False
    if expected_parent_pid is not None and ppid != expected_parent_pid:
        return False
    return True


def _start_parent_watchdog(expected_parent_pid: int | None, *, poll_sec: float = 0.2) -> None:
    """Exit immediately if parent dies even while heavy `fleetd.*` imports or scans are running."""
    def _watch() -> None:
        while True:
            if not _parent_is_alive(expected_parent_pid):
                os._exit(0)
            time.sleep(poll_sec)

    t = threading.Thread(target=_watch, name="state-worker-parent-watchdog", daemon=True)
    t.start()


# Checked FIRST, BEFORE any heavy `fleetd.*` imports, when run as a worker process.
_EXPECTED_PARENT_PID: int | None = None
if __name__ == "__main__":
    _EXPECTED_PARENT_PID = _parse_expected_parent_pid()
    if not _parent_is_alive(_EXPECTED_PARENT_PID):
        raise SystemExit(0)
    _start_parent_watchdog(_EXPECTED_PARENT_PID)

from .agent_browser import maybe_auto_hide_agent_browser  # noqa: E402
from .config import ensure_dirs, get_state_dir  # noqa: E402
from .messaging import flush_stale_legacy_queues  # noqa: E402
from .orphans import sweep_orphaned_seats  # noqa: E402
from .pins import pin_self, sweep_fleet_pins  # noqa: E402
from .server import _disk_state_signature, build_state_payload  # noqa: E402
from .watchdog import _load_cached_usage_accounts, run_watchdog_tick  # noqa: E402
from .webpush import nonblocking_alert_delivery  # noqa: E402


def snapshot_path() -> Path:
    ensure_dirs()
    return get_state_dir() / "state-snapshot.json"


def bump_marker_path() -> Path:
    ensure_dirs()
    return get_state_dir() / "state-bump"


def _write_bytes_atomic(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _stat_mtime_ns(path: Path) -> int:
    try:
        return int(path.stat().st_mtime_ns)
    except OSError:
        return 0


def run_worker_once(*, force_usage_refresh: bool = False) -> bytes:
    """Build one full Fleet Deck state snapshot and write it atomically to `state-snapshot.json`."""
    built_started_at = time.time()
    payload = build_state_payload(force_usage_refresh=force_usage_refresh)
    if isinstance(payload, dict):
        payload["built_started_at"] = built_started_at
    raw = json.dumps(payload).encode("utf-8")
    _write_bytes_atomic(snapshot_path(), raw, mode=0o600)
    return raw


def main(argv: list[str] | None = None) -> int:
    expected_parent = _parse_expected_parent_pid(argv)
    if expected_parent is None:
        expected_parent = _EXPECTED_PARENT_PID
    if not _parent_is_alive(expected_parent):
        return 0
    parent_pid = expected_parent if expected_parent is not None else os.getppid()
    if parent_pid <= 1:
        return 0

    # Run worker at nice 10 so fleetd.server (nice 0) and Tailscale IPNExtension always win CPU.
    try:
        target_nice = int(os.environ.get("FLEET_WORKER_NICE", "10"))
        if os.getpriority(os.PRIO_PROCESS, 0) < target_nice:
            os.setpriority(os.PRIO_PROCESS, 0, target_nice)
    except (OSError, ValueError):
        pass

    stop = False

    def _on_stop(_sig: int, _frame: Any) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)

    ensure_dirs()
    pin_self()
    bpath = bump_marker_path()
    last_sig: tuple[Any, ...] | None = None
    last_bump_ns = _stat_mtime_ns(bpath)
    last_build_mono = 0.0
    last_sweep_mono = 0.0
    last_pins_mono = 0.0
    last_pins_alert_sig: tuple[Any, ...] | None = None
    last_orphans_mono = 0.0
    last_orphans_sig: tuple[Any, ...] | None = None
    last_autohide_mono = 0.0
    last_watchdog_mono = 0.0
    pins_interval_sec = max(1.0, float(os.environ.get("FLEET_PINS_SWEEP_SEC", "5.0") or 5.0))
    pins_ghost_backstop = (
        os.environ.get("FLEET_ISOLATED") != "1"
        or os.environ.get("FLEET_ENABLE_GHOST_BACKSTOP") == "1"
    )
    orphans_interval_sec = max(5.0, float(os.environ.get("FLEET_ORPHAN_SWEEP_SEC", "60.0") or 60.0))
    orphans_auto_override: bool | None = (
        None
        if (os.environ.get("FLEET_ISOLATED") != "1" or os.environ.get("FLEET_ENABLE_ORPHAN_SWEEP") == "1")
        else False
    )
    chief_heal_override: str | None = (
        None
        if (os.environ.get("FLEET_ISOLATED") != "1" or os.environ.get("FLEET_ENABLE_ORPHAN_SWEEP") == "1")
        else "off"
    )

    while not stop:
        # Exit immediately if fleetd.server parent exited so we never orphan.
        if not _parent_is_alive(parent_pid):
            break

        now_m = time.monotonic()
        if (last_pins_mono <= 0.0 or (now_m - last_pins_mono) >= pins_interval_sec) and _parent_is_alive(parent_pid):
            last_pins_mono = now_m
            try:
                pres = sweep_fleet_pins(handle_ghost_backstop=pins_ghost_backstop)
                alert_sig = (
                    bool(pres.get("ok", False)),
                    tuple(pres.get("ghost_seats") or ()),
                    int(pres.get("ghost_count") or 0),
                    int(pres.get("unpinnable_count") or 0),
                )
                if last_pins_alert_sig is not None and alert_sig != last_pins_alert_sig:
                    last_build_mono = 0.0
                last_pins_alert_sig = alert_sig
            except Exception:
                pass

        if stop or not _parent_is_alive(parent_pid):
            break

        now_m = time.monotonic()
        if (last_orphans_mono <= 0.0 or (now_m - last_orphans_mono) >= orphans_interval_sec) and _parent_is_alive(parent_pid):
            last_orphans_mono = now_m
            try:
                cached_accts = _load_cached_usage_accounts()
                with nonblocking_alert_delivery():
                    ores = sweep_orphaned_seats(
                        auto_relaunch=orphans_auto_override,
                        chief_self_heal=chief_heal_override,
                        accounts=cached_accts,
                    )
                osig = (
                    bool(ores.get("ok", True)),
                    tuple(ores.get("orphan_seats") or ()),
                    int(ores.get("orphan_count") or 0),
                    tuple(
                        (str(a.get("id") or ""), str(a.get("kind") or ""))
                        for a in (ores.get("urgent_alerts") or ())
                        if isinstance(a, dict)
                    ),
                )
                if last_orphans_sig is None or osig != last_orphans_sig:
                    last_build_mono = 0.0
                last_orphans_sig = osig
            except Exception:
                pass

        if stop or not _parent_is_alive(parent_pid):
            break

        now_m = time.monotonic()
        try:
            cur_bump_ns = _stat_mtime_ns(bpath)
            bumped = cur_bump_ns != last_bump_ns
            sig = _disk_state_signature()
            need_build = (
                last_build_mono <= 0.0
                or bumped
                or sig != last_sig
                or (now_m - last_build_mono) >= 6.0
            )
            if need_build and _parent_is_alive(parent_pid):
                run_worker_once(force_usage_refresh=False)
                last_sig = sig
                last_bump_ns = cur_bump_ns
                last_build_mono = time.monotonic()
        except Exception:
            pass

        if stop or not _parent_is_alive(parent_pid):
            break

        now_m = time.monotonic()
        if (now_m - last_sweep_mono) >= 8.0:
            last_sweep_mono = now_m
            try:
                flush_stale_legacy_queues(5.0)
            except Exception:
                pass

        if stop or not _parent_is_alive(parent_pid):
            break

        if (now_m - last_autohide_mono) >= 18.0:
            last_autohide_mono = now_m
            try:
                maybe_auto_hide_agent_browser()
            except Exception:
                pass

        if stop or not _parent_is_alive(parent_pid):
            break

        if (now_m - last_watchdog_mono) >= 25.0:
            last_watchdog_mono = now_m
            try:
                with nonblocking_alert_delivery():
                    run_watchdog_tick()
            except Exception:
                pass

        # Sleep in short slices so parent exit, bumps, & SIGTERM are responsive without busy-spinning.
        sleep_until = time.monotonic() + 2.5
        while not stop and time.monotonic() < sleep_until:
            if not _parent_is_alive(parent_pid):
                stop = True
                break
            if _stat_mtime_ns(bpath) != last_bump_ns:
                break
            time.sleep(0.25)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
