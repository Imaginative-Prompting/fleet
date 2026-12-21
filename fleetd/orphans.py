"""Orphaned seat detection, Deck reporting, and safe idle in-place relaunch for Fleet.

A live seat is **orphaned** when macOS will deny `~/Documents` access (or misattribute TCC
responsibility) because any of the following holds:
  1. Its CLI child's responsible PID (`responsibility_get_responsible_for_pid`) is itself
     (or its own `pty_host`).
  2. Its CLI child's responsible PID is dead or is neither a live Fleet launcher
     (`com.imaginativeprompting.fleetd` or `com.imaginativeprompting.fleet-seats`'s `Fleetd`)
     nor a live `iTerm2` process.
  3. The seat's CLI (or `pty_host`) started before the current macOS `gui/<uid>` login domain.

An orphaned seat is surfaced on Fleet Deck as `state: "orphaned"` (never `blocked:auth`).
It is auto-relaunched in place ONLY when ALL safety gates pass:
  - idle (`state == "idle"` and `queue_len == 0`)
  - confirmed empty input box (`input_empty is True`, not typing, no unsent draft)
  - only helper processes in its process tree
  - no active or queued `gpu.py` ticket
  - NOT excluded by per-seat `no_auto_relaunch` (default ON for `chief-of-staff` -> report-only)
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import config as _cfg
from . import pins as _pins
from .launchd import launchctl_print_gui_domain, launchd_job_pid
from .projects import extract_gpu_ticket_holders
from .test_fence import is_test_mode
from .usage import _parse_gpu_status

ORPHANS_STATUS_FILENAME = "orphans-status.json"
ORPHANS_AUDIT_REL = "logs/orphans-audit.jsonl"

FLEET_LAUNCHER_LABELS: tuple[str, ...] = (
    "com.imaginativeprompting.fleetd",
    "com.imaginativeprompting.fleet-seats",
)

_AUTH_SNIPPET_RE = re.compile(
    r"^\s*(?:not\s+logged\s+in|invalid\s+api\s+key)\s*[·•\-:]\s*(?:please\s+)?run\s+/login\s*\.?\s*$",
    re.IGNORECASE,
)

_SZOMB = 5
_GUI_DOMAIN_CLOCK_TOLERANCE_SEC = 2.0
_GUI_DOMAIN_CACHE_TTL_SEC = 30.0
_ORPHAN_RELAUNCH_COOLDOWN_SEC = 60.0
_ORPHAN_DOCS_PROBE_TIMEOUT_SEC = 1.0

_CACHE_LOCK = threading.Lock()
_GUI_DOMAIN_START_CACHE: tuple[float, float | None] | None = None
_ORPHAN_FIRST_SEEN: dict[tuple[str, str, int], float] = {}
_NOTIFIED_ORPHANS: set[tuple[str, str, int, str]] = set()
_RELAUNCH_ATTEMPTS: dict[tuple[str, str], float] = {}


def reset_runtime_caches() -> None:
    """Clear in-process caches and dedup sets (for unit tests)."""
    global _GUI_DOMAIN_START_CACHE
    with _CACHE_LOCK:
        _GUI_DOMAIN_START_CACHE = None
        _ORPHAN_FIRST_SEEN.clear()
        _NOTIFIED_ORPHANS.clear()
        _RELAUNCH_ATTEMPTS.clear()


def _resolve_state_dir(state_dir: Path | str | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir).expanduser()
    return _cfg.get_state_dir()


def orphans_status_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / ORPHANS_STATUS_FILENAME


def orphans_audit_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / ORPHANS_AUDIT_REL


def _append_audit_event(state_dir: Path, event: str, **fields: Any) -> None:
    path = orphans_audit_path(state_dir)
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


def _is_alive_bsd(info: dict[str, Any] | None) -> bool:
    if not isinstance(info, dict):
        return False
    return int(info.get("status", 0)) != _SZOMB


def is_fleet_launcher_executable(path: str | None) -> bool:
    raw = str(path or "").strip()
    if not raw or _pins._is_any_noindex_pin_path(raw):
        return False
    norm = os.path.normpath(raw)
    if norm.endswith("/Fleetd.app/Contents/MacOS/Fleetd"):
        return True
    return norm in set(_pins.excluded_launcher_paths())


def is_iterm_executable(path: str | None, comm: str | None = None) -> bool:
    """True when responsible path (or `comm` if path is absent or inside `*.noindex`) is iTerm2."""
    raw = str(path or "").strip()
    is_pin = bool(raw and _pins._is_any_noindex_pin_path(raw))
    if raw and not is_pin:
        norm = os.path.normpath(raw)
        low = norm.lower()
        if low.endswith("/iterm.app/contents/macos/iterm2") or low.endswith("/iterm2.app/contents/macos/iterm2"):
            return True
        if os.path.basename(norm) == "iTerm2" and "iterm" in low:
            return True
    if (not raw or is_pin) and str(comm or "").strip() == "iTerm2":
        return True
    return False


def discover_live_fleet_launcher_pids(
    *,
    state_dir: Path | str | None = None,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] = _pins.proc_bsdinfo,
    pidpath_fn: Callable[[int], tuple[str | None, int]] = _pins.proc_pidpath_with_errno,
    job_pid_fn: Callable[[str], int | None] | None = None,
) -> set[int]:
    """Return live PIDs of Fleet's active launchd launchers (`fleetd` and `fleet-seats`)."""
    sd = _resolve_state_dir(state_dir)
    candidates: set[int] = set()

    # 1. `seatd.json` records the live keeper launcher PID without invoking launchctl.
    smeta = _cfg.read_json(sd / "seatd.json", None)
    if isinstance(smeta, dict):
        for key in ("launcher_pid", "pid"):
            p = smeta.get(key)
            if isinstance(p, int) and p > 1:
                candidates.add(p)

    # 2. Query launchd job PIDs via safe helper (skipped in isolated/test mode unless injected).
    get_job_pid = job_pid_fn
    if get_job_pid is None and os.environ.get("FLEET_ISOLATED") != "1" and not is_test_mode():
        get_job_pid = lambda lbl: launchd_job_pid(lbl, launchctl_bin="/bin/launchctl", timeout=2.0)  # noqa: E731
    if get_job_pid is not None:
        for lbl in FLEET_LAUNCHER_LABELS:
            try:
                jp = get_job_pid(lbl)
                if isinstance(jp, int) and jp > 1:
                    candidates.add(jp)
            except Exception:
                pass

    live: set[int] = set()
    for p in candidates:
        info = bsdinfo_fn(p)
        if not _is_alive_bsd(info):
            continue
        exe, _ = pidpath_fn(p)
        if exe is None or is_fleet_launcher_executable(exe) or str((info or {}).get("comm") or "") == "Fleetd":
            live.add(p)
    return live


def current_gui_domain_start_ts(
    *,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] = _pins.proc_bsdinfo,
    domain_print_fn: Callable[[], str | None] | None = None,
    use_cache: bool = True,
) -> float | None:
    """Return Unix timestamp when the current macOS `gui/<uid>` login domain started, or None."""
    global _GUI_DOMAIN_START_CACHE
    now_m = time.monotonic()
    if use_cache and domain_print_fn is None:
        with _CACHE_LOCK:
            if _GUI_DOMAIN_START_CACHE is not None and (now_m - _GUI_DOMAIN_START_CACHE[0]) < _GUI_DOMAIN_CACHE_TTL_SEC:
                return _GUI_DOMAIN_START_CACHE[1]

    out_text: str | None = None
    if domain_print_fn is not None:
        try:
            out_text = domain_print_fn()
        except Exception:
            out_text = None
    elif os.environ.get("FLEET_ISOLATED") != "1" and not is_test_mode():
        try:
            r = launchctl_print_gui_domain(launchctl_bin="/bin/launchctl", timeout=2.0)
            if r.returncode == 0:
                out_text = r.stdout or ""
        except Exception:
            out_text = None

    start_ts: float | None = None
    if out_text:
        m = re.search(r"creator\s*=\s*loginwindow\[(\d+)\]", out_text)
        if m:
            creator_pid = int(m.group(1))
            info = bsdinfo_fn(creator_pid)
            if isinstance(info, dict) and float(info.get("start") or 0.0) > 0.0:
                start_ts = float(info["start"])

    if use_cache and domain_print_fn is None:
        with _CACHE_LOCK:
            _GUI_DOMAIN_START_CACHE = (now_m, start_ts)
    return start_ts


def active_gpu_ticket_holders(
    *,
    gpu_status_fn: Callable[[], Any] | None = None,
) -> tuple[set[str], bool]:
    """Return `(lowercase_seat_names_with_gpu_tickets, check_ok)`.

    Fails closed (`check_ok=False`) if `gpu.py` is configured on this machine and querying it fails.
    """
    if gpu_status_fn is not None:
        try:
            raw = gpu_status_fn()
        except Exception:
            return set(), False
        if isinstance(raw, (set, list, tuple)):
            return {str(x).strip().lower() for x in raw if str(x).strip()}, True
        if isinstance(raw, dict):
            return extract_gpu_ticket_holders(raw), True
        if isinstance(raw, str):
            return extract_gpu_ticket_holders(_parse_gpu_status(raw)), True
        return set(), False

    if os.environ.get("FLEET_ISOLATED") == "1" or is_test_mode():
        return set(), True

    gpu_py = _cfg.get_gpu_script()
    if gpu_py is None or not gpu_py.exists():
        return set(), True
    try:
        r = subprocess.run(
            [sys.executable, str(gpu_py), "status"],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        if r.returncode != 0:
            return set(), False
        return extract_gpu_ticket_holders(_parse_gpu_status(r.stdout)), True
    except Exception:
        return set(), False


def classify_seat_orphan(
    seat_meta: dict[str, Any],
    *,
    live_launcher_pids: set[int],
    gui_domain_start_ts: float | None,
    responsible_fn: Callable[[int], tuple[int, str | None]] = _pins.proc_responsible_info,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] = _pins.proc_bsdinfo,
    pidpath_fn: Callable[[int], tuple[str | None, int]] = _pins.proc_pidpath_with_errno,
) -> dict[str, Any] | None:
    """Return orphan classification dict if `seat_meta` is orphaned, or `None` if healthy/not running."""
    seat_name = str(seat_meta.get("name") or "").strip()
    child_pid = seat_meta.get("child_pid")
    host_pid = seat_meta.get("host_pid")
    if not seat_name or not isinstance(child_pid, int) or child_pid <= 1:
        return None

    child_info = bsdinfo_fn(child_pid)
    if not _is_alive_bsd(child_info):
        return None
    host_info = bsdinfo_fn(host_pid) if isinstance(host_pid, int) and host_pid > 1 else None

    reasons: list[str] = []

    # Check 1: Responsible PID of the CLI child
    resp_pid, resp_path = responsible_fn(child_pid)
    resp_info = bsdinfo_fn(resp_pid) if isinstance(resp_pid, int) and resp_pid > 0 else None
    resp_alive = _is_alive_bsd(resp_info)

    if not isinstance(resp_pid, int) or resp_pid <= 0:
        reasons.append("responsible_unknown")
    elif resp_pid == child_pid or (isinstance(host_pid, int) and host_pid > 1 and resp_pid == host_pid):
        reasons.append("responsible_self")
    else:
        resp_exe = resp_path
        if not resp_exe and resp_alive:
            resp_exe, _ = pidpath_fn(resp_pid)
        resp_comm = str((resp_info or {}).get("comm") or "")
        is_live_fleet = resp_alive and (resp_pid in live_launcher_pids)
        is_live_iterm = resp_alive and is_iterm_executable(resp_exe, resp_comm)
        if not (is_live_fleet or is_live_iterm):
            reasons.append("responsible_not_live_launcher")

    # Check 2: Seat CLI or pty_host started BEFORE the current gui/<uid> domain
    if gui_domain_start_ts is not None and gui_domain_start_ts > 0.0:
        cutoff = float(gui_domain_start_ts) - _GUI_DOMAIN_CLOCK_TOLERANCE_SEC
        cli_start = float((child_info or {}).get("start") or 0.0)
        host_start = float((host_info or {}).get("start") or 0.0) if _is_alive_bsd(host_info) else 0.0
        if (cli_start > 0.0 and cli_start < cutoff) or (host_start > 0.0 and host_start < cutoff):
            reasons.append("started_before_gui_domain")

    if not reasons:
        return None

    return {
        "seat": seat_name,
        "child_pid": int(child_pid),
        "host_pid": int(host_pid) if isinstance(host_pid, int) and host_pid > 1 else None,
        "reason": reasons[0],
        "reasons": reasons,
        "responsible_pid": int(resp_pid) if isinstance(resp_pid, int) else -1,
        "responsible_alive": bool(resp_alive),
    }


def _reason_notice(
    reason: str,
    *,
    protected: bool,
    held: bool,
    hold_reason: str,
    access_lost: bool | None = None,
) -> str:
    cause_text = {
        "responsible_self": "Seat is its own responsible process (orphaned from Fleet's launcher)",
        "responsible_unknown": "Seat responsible process could not be verified",
        "responsible_not_live_launcher": "Seat is not under a live Fleet launcher or iTerm2",
        "started_before_gui_domain": "Seat started before the current macOS login session",
        "functional_stranding": "Seat lost macOS Documents/Keychain access while its account is still signed in",
    }.get(reason, "Seat is orphaned from Fleet's launcher")
    if protected:
        return f"{cause_text}; excluded from auto-relaunch — relaunch manually when safe."
    if held and hold_reason:
        return f"{cause_text}; waiting before auto-relaunch ({hold_reason})."
    if access_lost is True:
        return f"{cause_text}; lost ~/Documents access — relaunch in place to restore access."
    if access_lost is False:
        return f"{cause_text}; still reading ~/Documents — relaunch in place when idle to anchor under Fleet's keeper."
    return f"{cause_text}; relaunch in place when idle to anchor under Fleet's keeper."


def _default_probe_documents(
    meta: dict[str, Any],
    *,
    timeout: float = _ORPHAN_DOCS_PROBE_TIMEOUT_SEC,
) -> dict[str, Any] | None:
    """Bounded read-only in-coalition ~/Documents probe over a flagged orphan's pty_host UDS socket."""
    sp = str(meta.get("sock_path") or "").strip()
    if not sp or not os.path.exists(sp):
        return None
    try:
        from .messaging import _sock_call

        resp = _sock_call(sp, {"op": "probe_documents"}, timeout=max(0.05, float(timeout)))
        return resp if isinstance(resp, dict) else None
    except Exception:
        return None


def _eval_orphan_access_lost(
    meta: dict[str, Any],
    *,
    reason: str,
    probe_docs_fn: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    timeout: float = _ORPHAN_DOCS_PROBE_TIMEOUT_SEC,
) -> bool | None:
    """Return True if ~/Documents access is confirmed lost, False if confirmed readable, or None if unknown/timed out."""
    if reason == "functional_stranding":
        return True
    try:
        if probe_docs_fn is not None:
            resp = probe_docs_fn(meta)
        else:
            resp = _default_probe_documents(meta, timeout=timeout)
    except Exception:
        return None
    if not isinstance(resp, dict):
        return None
    readable = resp.get("documents_readable")
    if isinstance(readable, bool):
        return not readable
    return None


def _has_registered_passkeys(state_dir: Path) -> bool:
    raw = _cfg.read_json(state_dir / "passkeys.json", [])
    return isinstance(raw, list) and any(isinstance(x, dict) for x in raw)


def _keeper_meta_alive(
    state_dir: Path,
    *,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] | None = None,
) -> bool:
    smeta = _cfg.read_json(state_dir / "seatd.json", None)
    if not isinstance(smeta, dict):
        return False
    pid = smeta.get("pid")
    if not isinstance(pid, int) or pid <= 1:
        return False
    if bsdinfo_fn is not None:
        if not _is_alive_bsd(bsdinfo_fn(pid)):
            return False
    else:
        if not _pins._default_pid_alive(pid):
            return False
    try:
        from .seatd import SEATD_PROTOCOL_VERSION, SEATD_VERSION

        ver = smeta.get("version")
        proto = smeta.get("protocol_version")
        if ver is not None and str(ver) != SEATD_VERSION:
            return False
        if proto is not None and proto != SEATD_PROTOCOL_VERSION:
            return False
    except Exception:
        pass
    return True


def _compute_seat_can_restart(
    seat_name: str,
    *,
    is_chief: bool,
    remote_node: bool = False,
    healing: bool = False,
    passkey_enforced: bool = False,
    keeper_alive: bool = False,
) -> bool:
    if not seat_name or remote_node or healing:
        return False
    if is_chief:
        return bool(passkey_enforced and keeper_alive)
    return True


def _account_logged_in_state(account: str | None, accounts: list[dict[str, Any]] | None) -> bool | None:
    acc_id = str(account or "").strip()
    if not acc_id or not accounts:
        return None
    for a in accounts:
        if isinstance(a, dict) and str(a.get("id") or "").strip() == acc_id:
            val = a.get("logged_in")
            if isinstance(val, bool):
                return val
    return None


def classify_seat_auth_vs_stranding(
    sess: dict[str, Any],
    *,
    sessions: list[dict[str, Any]] | None = None,
    accounts: list[dict[str, Any]] | None = None,
    has_auth_error: bool = False,
    documents_eperm: bool = False,
    is_structurally_orphaned: bool | None = None,
    auth_error_names: set[str] | None = None,
    probe_fn: Callable[[str], dict[str, Any]] | None = None,
) -> str:
    """Distinguish seat-local stranding ('stranded') from genuine account logout ('logged_out') or 'healthy'.

    Uses already-cached account state, sibling seat health on the same account, structural orphan
    classification, and optional local auth probe — never polls api.anthropic.com/api/oauth/usage.
    """
    struct_orph = bool(sess.get("orphaned")) if is_structurally_orphaned is None else bool(is_structurally_orphaned)
    acct_id = str(sess.get("account") or "").strip()
    acct_logged_in = _account_logged_in_state(acct_id, accounts)

    if acct_logged_in is False:
        if has_auth_error:
            return "logged_out"
        return "stranded" if (struct_orph or documents_eperm) else "healthy"

    if not has_auth_error:
        return "stranded" if (struct_orph or documents_eperm) else "healthy"

    if struct_orph or documents_eperm:
        return "stranded"

    # Count non-orphaned siblings on the same account (excluding self)
    self_low = str(sess.get("name") or "").strip().lower()
    err_low = {str(x).strip().lower() for x in (auth_error_names or ()) if str(x).strip()}
    healthy_siblings = 0
    active_healthy_siblings = 0
    auth_err_siblings = 0
    for sib in sessions or ():
        if not isinstance(sib, dict):
            continue
        sib_low = str(sib.get("name") or "").strip().lower()
        if not sib_low or sib_low == self_low:
            continue
        if str(sib.get("account") or "").strip() != acct_id:
            continue
        if sib.get("orphaned"):
            continue
        sib_state = str(sib.get("state") or "").strip().lower()
        sib_snip = str(sib.get("last_snippet") or "").strip()
        sib_has_auth = (
            (sib_low in err_low)
            or bool(sib.get("blocked_auth"))
            or sib_state == "blocked:auth"
            or bool(_AUTH_SNIPPET_RE.match(sib_snip))
        )
        if sib_has_auth:
            auth_err_siblings += 1
        elif sib_state in ("working", "busy"):
            healthy_siblings += 1
            active_healthy_siblings += 1
        elif sib_state in ("idle", "idle+bg"):
            healthy_siblings += 1

    if acct_logged_in is None and probe_fn is not None and acct_id:
        try:
            pr = probe_fn(acct_id)
            if isinstance(pr, dict) and isinstance(pr.get("logged_in"), bool):
                acct_logged_in = bool(pr["logged_in"])
        except Exception:
            pass

    if acct_logged_in is False:
        return "logged_out"

    if acct_logged_in is True:
        # Even if cached logged_in was True, if sibling non-orphaned seats ALSO fail auth with 0 healthy siblings,
        # treat it as an account-wide logout rather than seat-local stranding.
        if auth_err_siblings > 0 and healthy_siblings == 0:
            return "logged_out"
        return "stranded"

    # Unknown account login state: treat as stranded only when an actively working non-orphaned sibling proves the account works.
    if active_healthy_siblings > 0 and auth_err_siblings == 0:
        return "stranded"
    return "logged_out"


def _default_relaunch(**kw: Any) -> dict[str, Any]:
    from .spawner import spawn_session

    return spawn_session(owner_token=_cfg.get_or_create_auth_token(), **kw)


def _default_notify(to: str, msg: str) -> None:
    try:
        from .messaging import send_message

        send_message(to, msg, sender="fleet-orphans", interrupt=False)
    except Exception:
        pass


def _default_post_brief(**kw: Any) -> dict[str, Any]:
    from .briefs import post_brief

    return post_brief(**kw)


def _sanitize_urgent_alert(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    aid = str(item.get("id") or "").strip()
    kind = str(item.get("kind") or "").strip()
    seat = str(item.get("seat") or "").strip()
    if not aid or not kind or not seat:
        return None
    tab = str(item.get("tab") or "agents").strip() or "agents"
    ts_raw = item.get("ts")
    ts = round(float(ts_raw), 3) if isinstance(ts_raw, (int, float)) else round(time.time(), 3)
    return {
        "id": aid,
        "kind": kind,
        "seat": seat,
        "tab": tab,
        "ts": ts,
    }


def get_urgent_alerts(state_dir: Path | str | None = None) -> list[dict[str, Any]]:
    """Return privacy-safe structured urgent alerts (`[{id, kind, seat, tab, ts}]`) from `orphans-status.json`."""
    st = read_orphans_status(state_dir)
    if not isinstance(st, dict):
        return []
    out: list[dict[str, Any]] = []
    for item in st.get("urgent_alerts") or []:
        clean = _sanitize_urgent_alert(item)
        if clean is not None:
            out.append(clean)
    return out


def sweep_orphaned_seats(
    *,
    state_dir: Path | str | None = None,
    auto_relaunch: bool | None = None,
    chief_self_heal: str | bool | None = None,
    accounts: list[dict[str, Any]] | None = None,
    now: float | None = None,
    list_pids_fn: Callable[[], list[int]] | None = None,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] | None = None,
    pidpath_fn: Callable[[int], tuple[str | None, int]] | None = None,
    argv_fn: Callable[[int], tuple[str, list[str]]] | None = None,
    responsible_fn: Callable[[int], tuple[int, str | None]] | None = None,
    live_launcher_pids: set[int] | None = None,
    job_pid_fn: Callable[[str], int | None] | None = None,
    gui_domain_start_ts: float | None = None,
    domain_print_fn: Callable[[], str | None] | None = None,
    live_status_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    gpu_holders_fn: Callable[[], tuple[set[str], bool]] | None = None,
    relaunch_fn: Callable[..., dict[str, Any]] | None = None,
    notify_fn: Callable[[str, str], None] | None = None,
    brief_fn: Callable[..., dict[str, Any]] | None = None,
    keeper_ping_fn: Callable[..., dict[str, Any]] | None = None,
    proof_fn: Callable[..., dict[str, Any]] | None = None,
    probe_docs_fn: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    docs_probe_timeout_sec: float = _ORPHAN_DOCS_PROBE_TIMEOUT_SEC,
    passkey_enforced: bool | None = None,
    keeper_alive: bool | None = None,
) -> dict[str, Any]:
    """Scan all live seats for orphans/stranding, report them on Deck, and safely auto-relaunch ready ones."""
    t0 = time.perf_counter()
    sd = _resolve_state_dir(state_dir)
    sd_key = str(sd)
    eff_auto_relaunch = (
        bool(auto_relaunch)
        if auto_relaunch is not None
        else (_cfg.get_orphan_auto_relaunch(state_dir=sd) == "on")
    )
    eff_mode = "on" if eff_auto_relaunch else "report-only"
    if isinstance(chief_self_heal, bool):
        eff_chief_self_heal = "on" if chief_self_heal else "off"
    elif isinstance(chief_self_heal, str) and chief_self_heal.strip().lower() in _cfg.CHIEF_SELF_HEAL_MODES:
        eff_chief_self_heal = chief_self_heal.strip().lower()
    else:
        eff_chief_self_heal = _cfg.get_chief_self_heal(state_dir=sd)

    get_pids = list_pids_fn or _pins.list_all_pids
    get_bsd = bsdinfo_fn or _pins.proc_bsdinfo
    get_pidpath = pidpath_fn or _pins.proc_pidpath_with_errno
    get_argv = argv_fn or _pins.proc_argv
    get_resp = responsible_fn or _pins.proc_responsible_info
    do_relaunch = relaunch_fn or _default_relaunch
    do_notify = notify_fn or _default_notify
    do_brief = brief_fn or _default_post_brief

    sessions = _pins._load_session_meta_files(sd)
    manifest_by_name = _pins._load_manifest_by_name(sd)
    launchers = (
        set(live_launcher_pids)
        if live_launcher_pids is not None
        else discover_live_fleet_launcher_pids(
            state_dir=sd,
            bsdinfo_fn=get_bsd,
            pidpath_fn=get_pidpath,
            job_pid_fn=job_pid_fn,
        )
    )
    gui_start = (
        gui_domain_start_ts
        if gui_domain_start_ts is not None
        else current_gui_domain_start_ts(bsdinfo_fn=get_bsd, domain_print_fn=domain_print_fn)
    )

    chief = _pins._chief_role_name()
    chief_low = chief.strip().lower()
    eff_passkey = _has_registered_passkeys(sd) if passkey_enforced is None else bool(passkey_enforced)
    eff_keeper = _keeper_meta_alive(sd, bsdinfo_fn=get_bsd) if keeper_alive is None else bool(keeper_alive)

    # First pass: classify every live seat (structural orphan + optional functional stranding probe)
    raw_orphans: list[tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]]] = []
    seats_scanned = 0
    chief_scanned = False
    chief_stranded = False
    for meta in sessions:
        cp = meta.get("child_pid")
        if not isinstance(cp, int) or cp <= 1:
            continue
        if not _is_alive_bsd(get_bsd(cp)):
            continue
        seats_scanned += 1
        sname = str(meta.get("name") or "")
        is_chief_meta = sname.strip().lower() == chief_low
        if is_chief_meta:
            chief_scanned = True
        cls = classify_seat_orphan(
            meta,
            live_launcher_pids=launchers,
            gui_domain_start_ts=gui_start,
            responsible_fn=get_resp,
            bsdinfo_fn=get_bsd,
            pidpath_fn=get_pidpath,
        )
        # Never probe healthy non-chief seats; ONLY probe chief-of-staff (1 seat) for functional
        # stranding (Documents EPERM while still anchored under a live keeper).
        if cls is None and is_chief_meta:
            chief_lost = _eval_orphan_access_lost(
                meta,
                reason="",
                probe_docs_fn=probe_docs_fn,
                timeout=docs_probe_timeout_sec,
            )
            if chief_lost is True:
                cls = {
                    "seat": sname,
                    "child_pid": int(cp),
                    "host_pid": int(meta["host_pid"]) if isinstance(meta.get("host_pid"), int) and meta["host_pid"] > 1 else None,
                    "reason": "functional_stranding",
                    "reasons": ["functional_stranding"],
                    "responsible_pid": -1,
                    "responsible_alive": True,
                }
        if cls is not None:
            if is_chief_meta:
                chief_stranded = True
            man_entry = manifest_by_name.get(sname.strip().lower())
            raw_orphans.append((meta, man_entry, cls))

    # If chief is live and no longer stranded, clear any prior self-heal failure alert markers.
    if chief_scanned and not chief_stranded:
        _pins.clear_seat_relaunch_alert(chief, state_dir=sd)

    # Build process tree & GPU holders ONCE only when at least one orphan is found
    children_by_ppid: dict[int, list[int]] = {}
    gpu_holders: set[str] = set()
    gpu_check_ok = True
    if raw_orphans:
        children_by_ppid = _pins._build_children_by_ppid(list_pids_fn=get_pids, bsdinfo_fn=get_bsd)
        if gpu_holders_fn is not None:
            gpu_holders, gpu_check_ok = gpu_holders_fn()
        else:
            gpu_holders, gpu_check_ok = active_gpu_ticket_holders()

    now_ts = time.time() if now is None else float(now)
    active_orphans: list[dict[str, Any]] = []
    relaunched_seats: list[str] = []
    urgent_alerts: list[dict[str, Any]] = []

    def _emit_chief_self_heal_failed_alert(seat_nm: str, cpid_val: int, lock_info: dict[str, Any], why: str) -> None:
        prev_ikey = str(lock_info.get("alerted_incident_key") or "").strip()
        prev_at = lock_info.get("alerted_at")
        if prev_ikey and isinstance(prev_at, (int, float)) and (now_ts - float(prev_at)) < _pins.AUTO_RELAUNCH_WINDOW_SEC:
            ikey = prev_ikey
            alert_ts = float(prev_at)
        else:
            ikey = f"chief_self_heal_failed:{seat_nm}:{cpid_val}"
            alert_ts = now_ts
        newly_alerted = _pins.record_seat_relaunch_alert(seat_nm, ikey, state_dir=sd, now=now_ts)
        if newly_alerted:
            _append_audit_event(
                sd,
                "chief_self_heal_alert_emitted",
                seat=seat_nm,
                pid=cpid_val,
                incident_key=ikey,
                reason=why,
            )
            try:
                do_brief(
                    session="fleet-orphans",
                    title="chief-of-staff could not recover automatically",
                    summary=(
                        f"Automatic self-heal for `{seat_nm}` stopped after hitting the 2/hour cap (`{why}`).\n\n"
                        "- Use **Restart** on Fleet Deck (behind Face ID) or `fleet seats relaunch chief-of-staff --i-am-owner` on the Mac.\n"
                        "- No further automatic restarts will be attempted during this hour."
                    ),
                    project="fleet-deck",
                    options=["Restart chief-of-staff from Deck", "Inspect on Mac", "Ignore"],
                    kind="blocker",
                    replace_previous=False,
                )
            except Exception:
                pass
        clean_alert = _sanitize_urgent_alert(
            {
                "id": ikey,
                "kind": "chief_self_heal_failed",
                "seat": seat_nm,
                "tab": "agents",
                "ts": alert_ts,
            }
        )
        if clean_alert is not None and not any(a["id"] == clean_alert["id"] for a in urgent_alerts):
            urgent_alerts.append(clean_alert)

    for meta, man_entry, cls in raw_orphans:
        seat_name = cls["seat"]
        cpid = cls["child_pid"]
        reason = cls["reason"]
        reasons = list(cls["reasons"])
        is_chief = seat_name.strip().lower() == chief_low
        with _CACHE_LOCK:
            first_seen = _ORPHAN_FIRST_SEEN.setdefault((sd_key, seat_name, cpid), now_ts)

        is_protected, prot_reason = _pins.seat_no_auto_relaunch(meta, manifest_entry=man_entry)
        explicit_owner_pin = bool(is_protected and prot_reason == "no_auto_relaunch")
        acc_logged_out = _account_confirmed_logged_out(meta.get("account"), accounts)
        chief_heal_enabled = bool(is_chief and eff_chief_self_heal == "on" and not explicit_owner_pin)

        live_st_cache: dict[str, Any] = {}
        if live_status_fn is not None:
            try:
                live_st_cache = live_status_fn(meta) or {}
            except Exception:
                live_st_cache = {}
            st_fn_for_check: Callable[[dict[str, Any]], dict[str, Any]] | None = lambda _m: live_st_cache  # noqa: E731
        else:
            live_st_cache = _pins._query_live_pty_status(meta.get("sock_path"))
            st_fn_for_check = lambda _m: live_st_cache  # noqa: E731

        safe_ok, safe_reason, _ = _pins.check_seat_safe_to_relaunch(
            meta,
            live_status_fn=st_fn_for_check,
            argv_fn=get_argv,
            children_by_ppid=children_by_ppid,
            require_empty_input=True,
            min_quiet_sec=(60.0 if is_chief else 10.0),
            check_transcript_turn=is_chief,
        )
        has_gpu_ticket = seat_name.strip().lower() in gpu_holders

        merged = _pins._merge_seat_relaunch_meta(meta, manifest_entry=man_entry)
        params = _pins.extract_seat_relaunch_params(merged, argv_fn=get_argv)

        owner_guard_hold = False
        owner_guard_reason = ""
        if chief_heal_enabled and not acc_logged_out:
            from .spawner import _check_remote_owner_guard

            owner_guard_hold, owner_guard_reason = _check_remote_owner_guard(
                merged,
                live_st_cache,
                allow_stranded_chief_self_heal=True,
            )

        hold_reason = ""
        if acc_logged_out:
            hold_reason = "account is logged out"
        elif is_chief:
            if explicit_owner_pin:
                hold_reason = "no_auto_relaunch"
            elif not chief_heal_enabled:
                hold_reason = "chief_self_heal is off"
            elif not safe_ok:
                hold_reason = safe_reason
            elif owner_guard_hold:
                hold_reason = owner_guard_reason
            elif not gpu_check_ok:
                hold_reason = "gpu.py status unavailable"
            elif has_gpu_ticket:
                hold_reason = "Seat holds or is queued for a gpu.py ticket"
            elif not params.get("resume_id"):
                hold_reason = "missing_resume_id"
        else:
            if is_protected:
                hold_reason = prot_reason or "no_auto_relaunch"
            elif not eff_auto_relaunch:
                hold_reason = "orphan_auto_relaunch is report-only"
            elif not safe_ok:
                hold_reason = safe_reason
            elif not gpu_check_ok:
                hold_reason = "gpu.py status unavailable"
            elif has_gpu_ticket:
                hold_reason = "Seat holds or is queued for a gpu.py ticket"

        if is_chief:
            can_relaunch_now = bool(
                chief_heal_enabled
                and not acc_logged_out
                and safe_ok
                and not owner_guard_hold
                and gpu_check_ok
                and not has_gpu_ticket
                and bool(params.get("resume_id"))
            )
        else:
            can_relaunch_now = bool(
                eff_auto_relaunch
                and not is_protected
                and not acc_logged_out
                and safe_ok
                and gpu_check_ok
                and not has_gpu_ticket
            )

        keeper_info: dict[str, Any] | None = None
        if can_relaunch_now and is_chief:
            try:
                keeper_info = _pins.verify_keeper_ready_for_relaunch(
                    state_dir=sd,
                    keeper_ping_fn=keeper_ping_fn,
                )
            except _pins.SeatKeeperUnavailableError as k_exc:
                can_relaunch_now = False
                hold_reason = "keeper_unavailable"
                _append_audit_event(
                    sd,
                    "chief_self_heal_keeper_unavailable",
                    seat=seat_name,
                    pid=cpid,
                    reason=reason,
                    error=str(k_exc)[:200],
                )

        if can_relaunch_now:
            lock_acquired = False
            lock_source = "chief_self_heal" if is_chief else "orphan_sweep"
            try:
                _pins.acquire_seat_relaunch_lock(
                    seat_name,
                    state_dir=sd,
                    source=lock_source,
                    is_auto=True,
                    now=now_ts,
                )
                lock_acquired = True
            except _pins.SeatRelaunchLockedError as lock_exc:
                if lock_exc.kind == "hourly_cap":
                    is_protected = True
                    hold_reason = "Auto-relaunch cap reached (2/hour); report-only"
                    _append_audit_event(
                        sd,
                        "orphan_auto_relaunch_capped",
                        seat=seat_name,
                        pid=cpid,
                        reason=reason,
                        reasons=reasons,
                        detail=lock_exc.detail,
                    )
                    if is_chief:
                        cur_lk = _pins.read_seat_relaunch_lock(seat_name, state_dir=sd, now=now_ts)
                        _emit_chief_self_heal_failed_alert(
                            seat_name,
                            cpid,
                            cur_lk,
                            cur_lk.get("last_failure_reason") or "hourly_cap",
                        )
                    else:
                        nkey = (sd_key, seat_name, cpid, "orphan_hourly_cap")
                        with _CACHE_LOCK:
                            should_notify = nkey not in _NOTIFIED_ORPHANS
                            if should_notify:
                                _NOTIFIED_ORPHANS.add(nkey)
                        if should_notify:
                            do_notify(
                                chief,
                                f"Orphaned seat '{seat_name}' hit the auto-relaunch cap (2/hour); switched to report-only — inspect before relaunching.",
                            )
                elif lock_exc.kind == "recent_failure_backoff":
                    hold_reason = lock_exc.reason
                    _append_audit_event(
                        sd,
                        "orphan_relaunch_skipped_backoff",
                        seat=seat_name,
                        pid=cpid,
                        reason=reason,
                        retry_at=lock_exc.detail.get("retry_at"),
                    )
                else:
                    hold_reason = lock_exc.reason
                    _append_audit_event(
                        sd,
                        "orphan_relaunch_skipped_locked",
                        seat=seat_name,
                        pid=cpid,
                        reason=reason,
                        lock_kind=lock_exc.kind,
                        lock_reason=lock_exc.reason,
                    )

            if lock_acquired:
                params["confirm_remote_restart"] = False
                if is_chief:
                    params["_internal_stranded_chief_self_heal"] = True
                _append_audit_event(
                    sd,
                    "orphan_detected",
                    kind=("chief_self_heal" if is_chief else "seat_auto_relaunch"),
                    seat=seat_name,
                    pid=cpid,
                    reason=reason,
                    reasons=reasons,
                )
                relaunch_ok = False
                failure_reason: str | None = None
                try:
                    if is_chief:
                        try:
                            _pins.persist_seat_resume_before_relaunch(params, state_dir=sd)
                        except Exception as persist_exc:
                            failure_reason = "resume_persist_failed"
                            raise RuntimeError(f"resume_persist_failed: {persist_exc}") from persist_exc
                    with _pins.nested_relaunch_lock_scope(seat_name, state_dir=sd):
                        do_relaunch(**params)
                    if is_chief:
                        kpids: set[int] = set(launchers)
                        if isinstance(keeper_info, dict):
                            for k in ("launcher_pid", "pid"):
                                v = keeper_info.get(k)
                                if isinstance(v, int) and v > 1:
                                    kpids.add(v)
                        do_proof = proof_fn or _pins.verify_relaunched_seat_liveness
                        proof_res = do_proof(
                            seat_name,
                            old_child_pid=cpid,
                            expected_resume_id=params.get("resume_id"),
                            expected_model=params.get("model"),
                            expected_effort=params.get("effort"),
                            keeper_pids=kpids or None,
                            state_dir=sd,
                        )
                        if not isinstance(proof_res, dict) or not proof_res.get("ok"):
                            failure_reason = str((proof_res or {}).get("failed_check") or "liveness_proof_failed")
                            raise _pins.SeatLivenessProofError(
                                f"Chief liveness proof failed ({failure_reason})",
                                proof=proof_res if isinstance(proof_res, dict) else {"ok": False},
                            )
                    relaunch_ok = True
                    relaunched_seats.append(seat_name)
                    if is_chief:
                        _pins.clear_seat_relaunch_alert(seat_name, state_dir=sd)
                    _append_audit_event(
                        sd,
                        "orphan_relaunch_ok",
                        seat=seat_name,
                        pid=cpid,
                        reason=reason,
                        cli=params["cli"],
                        account=params["account"],
                        role=params["role"],
                        model=params["model"],
                        effort=params["effort"],
                        resumed=bool(params["resume_id"]),
                    )
                    continue
                except Exception as exc:
                    err_msg = str(exc)[:240]
                    if not failure_reason:
                        failure_reason = err_msg
                    hold_reason = f"auto-relaunch failed: {err_msg}"
                    _append_audit_event(
                        sd,
                        "orphan_relaunch_failed",
                        seat=seat_name,
                        pid=cpid,
                        reason=reason,
                        failure_reason=failure_reason,
                        error=err_msg,
                    )
                    if not is_chief:
                        nkey = (sd_key, seat_name, cpid, "orphan_relaunch_failed")
                        with _CACHE_LOCK:
                            should_notify = nkey not in _NOTIFIED_ORPHANS
                            if should_notify:
                                _NOTIFIED_ORPHANS.add(nkey)
                        if should_notify:
                            do_notify(
                                chief,
                                f"Orphaned seat '{seat_name}' ({reason}): auto-relaunch failed ({err_msg}); marked orphaned on Deck — relaunch manually when safe.",
                            )
                finally:
                    _pins.release_seat_relaunch_lock(
                        seat_name,
                        state_dir=sd,
                        succeeded=relaunch_ok,
                        is_auto=True,
                        source=lock_source,
                        now=now_ts,
                        failure_reason=failure_reason,
                    )
                if is_chief and not relaunch_ok:
                    post_lk = _pins.read_seat_relaunch_lock(seat_name, state_dir=sd, now=now_ts)
                    if post_lk["gave_up"]:
                        is_protected = True
                        hold_reason = "Auto-relaunch cap reached (2/hour); report-only"
                        _emit_chief_self_heal_failed_alert(
                            seat_name,
                            cpid,
                            post_lk,
                            failure_reason or "liveness_proof_failed",
                        )
        elif eff_auto_relaunch and not is_chief:
            kind = "seat_protected" if is_protected else "seat_held"
            nkey = (sd_key, seat_name, cpid, kind)
            with _CACHE_LOCK:
                should_notify = nkey not in _NOTIFIED_ORPHANS
                if should_notify:
                    _NOTIFIED_ORPHANS.add(nkey)
            if should_notify:
                _append_audit_event(
                    sd,
                    "orphan_detected",
                    kind=kind,
                    seat=seat_name,
                    pid=cpid,
                    reason=reason,
                    reasons=reasons,
                    hold_reason=hold_reason,
                )
                if is_protected:
                    do_notify(
                        chief,
                        f"Orphaned seat '{seat_name}' ({reason}) is report-only ({hold_reason}); marked orphaned on Deck — relaunch manually when safe.",
                    )
                else:
                    do_notify(
                        chief,
                        f"Orphaned seat '{seat_name}' ({reason}) held from auto-relaunch ({hold_reason}); marked orphaned on Deck and will relaunch once ready.",
                    )

        lock_st = _pins.read_seat_relaunch_lock(seat_name, state_dir=sd, now=now_ts)
        if is_chief and chief_heal_enabled and lock_st["gave_up"] and not acc_logged_out:
            _emit_chief_self_heal_failed_alert(
                seat_name,
                cpid,
                lock_st,
                lock_st.get("last_failure_reason") or "hourly_cap",
            )

        access_lost = _eval_orphan_access_lost(
            meta,
            reason=reason,
            probe_docs_fn=probe_docs_fn,
            timeout=docs_probe_timeout_sec,
        )
        held = bool(not is_protected and hold_reason)
        can_restart = _compute_seat_can_restart(
            seat_name,
            is_chief=is_chief,
            remote_node=False,
            healing=bool(lock_st["in_flight"]),
            passkey_enforced=eff_passkey,
            keeper_alive=eff_keeper,
        )
        will_auto = (
            bool(chief_heal_enabled and not acc_logged_out and not lock_st["gave_up"])
            if is_chief
            else bool(eff_auto_relaunch and not is_protected and not acc_logged_out and not lock_st["gave_up"])
        )
        active_orphans.append(
            {
                "seat": seat_name,
                "reason": reason,
                "reasons": reasons,
                "access_lost": access_lost,
                "protected": bool(is_protected),
                "can_restart": can_restart,
                "held": held,
                "hold_reason": hold_reason,
                "healing": bool(lock_st["in_flight"]),
                "will_auto_relaunch": will_auto,
                "retry_at": lock_st["retry_at"],
                "gave_up": bool(lock_st["gave_up"]),
                "notice": _reason_notice(
                    reason,
                    protected=is_protected,
                    held=held,
                    hold_reason=hold_reason,
                    access_lost=access_lost,
                ),
                "since": first_seen,
            }
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    payload: dict[str, Any] = {
        "updated_at": now_ts,
        "elapsed_ms": elapsed_ms,
        "mode": eff_mode,
        "chief_self_heal": eff_chief_self_heal,
        "seats_scanned": seats_scanned,
        "orphan_count": len(active_orphans),
        "orphan_seats": sorted({str(o["seat"]) for o in active_orphans if o.get("seat")}),
        "relaunched_seats": relaunched_seats,
        "orphans": active_orphans,
        "urgent_alerts": urgent_alerts,
        "ok": len(active_orphans) == 0,
    }
    try:
        _cfg.write_json_atomic(orphans_status_path(sd), payload, mode=0o600)
    except OSError:
        pass
    return payload


def read_orphans_status(state_dir: Path | str | None = None) -> dict[str, Any] | None:
    sd = _resolve_state_dir(state_dir)
    data = _cfg.read_json(orphans_status_path(sd), None)
    return data if isinstance(data, dict) else None


def summarize_orphans_for_deck(raw: Any) -> dict[str, Any]:
    """Return a privacy-safe Deck summary (zero host paths, zero PIDs)."""
    if not isinstance(raw, dict):
        return {
            "ok": True,
            "mode": _cfg.get_orphan_auto_relaunch(),
            "orphan_count": 0,
            "orphan_seats": [],
            "updated_at": None,
        }
    seats = [str(s) for s in (raw.get("orphan_seats") or []) if str(s).strip()]
    return {
        "ok": bool(raw.get("ok", len(seats) == 0)),
        "mode": str(raw.get("mode") or _cfg.get_orphan_auto_relaunch()),
        "orphan_count": int(raw.get("orphan_count") or len(seats)),
        "orphan_seats": seats,
        "updated_at": raw.get("updated_at"),
    }


def _account_confirmed_logged_out(account: str | None, accounts: list[dict[str, Any]] | None) -> bool:
    """True only when `accounts` explicitly confirms this seat's account has `logged_in is False`."""
    acc_id = str(account or "").strip()
    if not acc_id or not accounts:
        return False
    for a in accounts:
        if isinstance(a, dict) and str(a.get("id") or "").strip() == acc_id:
            return a.get("logged_in") is False
    return False


def clear_seat_from_orphans_status(
    seat_name: str,
    *,
    state_dir: Path | str | None = None,
) -> dict[str, Any] | None:
    """Immediately remove a freshly relaunched seat from `orphans-status.json` so Deck never invites a second restart."""
    clean = str(seat_name or "").strip().lower()
    if not clean:
        return None
    sd = _resolve_state_dir(state_dir)
    spath = orphans_status_path(sd)
    with _cfg.state_lock("orphans-status"):
        st = _cfg.read_json(spath, None)
        if not isinstance(st, dict):
            return None
        old_orphans = [o for o in (st.get("orphans") or []) if isinstance(o, dict)]
        new_orphans = [o for o in old_orphans if str(o.get("seat") or "").strip().lower() != clean]
        old_seats = [str(s) for s in (st.get("orphan_seats") or []) if str(s).strip()]
        new_seats = [s for s in old_seats if s.strip().lower() != clean]
        old_alerts = [a for a in (st.get("urgent_alerts") or []) if isinstance(a, dict)]
        new_alerts = [a for a in old_alerts if str(a.get("seat") or "").strip().lower() != clean]
        if (
            len(new_orphans) == len(old_orphans)
            and len(new_seats) == len(old_seats)
            and len(new_alerts) == len(old_alerts)
        ):
            return st
        updated = dict(st)
        updated["orphans"] = new_orphans
        updated["orphan_seats"] = sorted({str(o["seat"]) for o in new_orphans if o.get("seat")}) or new_seats
        updated["orphan_count"] = len(updated["orphan_seats"])
        updated["urgent_alerts"] = new_alerts
        updated["ok"] = updated["orphan_count"] == 0
        updated["updated_at"] = time.time()
        try:
            _cfg.write_json_atomic(spath, updated, mode=0o600)
        except OSError:
            pass
        return updated


def annotate_sessions_with_orphans(
    sessions: list[dict[str, Any]],
    *,
    state_dir: Path | str | None = None,
    accounts: list[dict[str, Any]] | None = None,
    passkey_enforced: bool | None = None,
    keeper_alive: bool | None = None,
) -> dict[str, Any]:
    """Attach `owner_restart`, `can_restart`, `orphaned`, and `orphan` metadata onto `sessions` WITHOUT overwriting `state`.

    Clears false `blocked:auth` / `blocked_auth` only when the orphan is the cause (i.e. the seat's
    account is NOT confirmed `logged_in is False`).
    While an in-flight relaunch lock exists on a merely-idle seat, keeps `orphaned: False` and attaches
    `orphan` with `healing: True` so the Deck renders healing uniformly even across phone disconnects.
    """
    sd = _resolve_state_dir(state_dir)
    status = read_orphans_status(sd)
    chief_low = _pins._chief_role_name().strip().lower()
    eff_passkey = _has_registered_passkeys(sd) if passkey_enforced is None else bool(passkey_enforced)
    eff_keeper = _keeper_meta_alive(sd) if keeper_alive is None else bool(keeper_alive)
    eff_chief_heal_on = _cfg.get_chief_self_heal(state_dir=sd) == "on"
    eff_auto_relaunch = _cfg.get_orphan_auto_relaunch(state_dir=sd) == "on"

    by_seat: dict[str, dict[str, Any]] = {}
    if isinstance(status, dict):
        for o in status.get("orphans") or []:
            if not isinstance(o, dict):
                continue
            sn = str(o.get("seat") or "").strip().lower()
            if sn:
                by_seat[sn] = {
                    "reason": str(o.get("reason") or "responsible_not_live_launcher"),
                    "reasons": [str(r) for r in (o.get("reasons") or []) if str(r).strip()],
                    "access_lost": o.get("access_lost") if isinstance(o.get("access_lost"), bool) else None,
                    "protected": bool(o.get("protected", False)),
                    "can_restart": bool(o.get("can_restart", sn != chief_low)),
                    "held": bool(o.get("held", False)),
                    "hold_reason": str(o.get("hold_reason") or ""),
                    "healing": bool(o.get("healing", False)),
                    "will_auto_relaunch": bool(o.get("will_auto_relaunch", False)),
                    "retry_at": o.get("retry_at"),
                    "gave_up": bool(o.get("gave_up", False)),
                    "notice": str(o.get("notice") or ""),
                    "since": o.get("since"),
                }

    live_orphans: list[str] = []
    seen_names: set[str] = set()
    for s in sessions:
        if not isinstance(s, dict):
            continue
        sn = str(s.get("name") or "").strip()
        sn_low = sn.lower()
        if sn_low:
            seen_names.add(sn_low)
        is_chief = sn_low == chief_low
        is_remote = bool(s.get("remote_node"))
        lock_st = (
            _pins.read_seat_relaunch_lock(sn, state_dir=sd)
            if (sn and not is_remote)
            else {
                "in_flight": False,
                "in_flight_since": None,
                "retry_at": None,
                "gave_up": False,
            }
        )
        healing = bool(lock_st.get("in_flight", False))
        can_restart = _compute_seat_can_restart(
            sn,
            is_chief=is_chief,
            remote_node=is_remote,
            healing=healing,
            passkey_enforced=eff_passkey,
            keeper_alive=eff_keeper,
        )
        s["owner_restart"] = bool(is_chief)
        s["can_restart"] = can_restart

        hit = by_seat.get(sn_low)
        if hit:
            acc_logged_out = _account_confirmed_logged_out(s.get("account"), accounts)
            o_obj = dict(hit)
            o_obj["healing"] = healing
            o_obj["can_restart"] = can_restart
            o_obj["retry_at"] = lock_st.get("retry_at")
            o_obj["gave_up"] = bool(lock_st.get("gave_up", False))
            if o_obj["gave_up"] or acc_logged_out:
                o_obj["will_auto_relaunch"] = False
            elif is_chief:
                explicit_pin = o_obj["protected"] and o_obj.get("hold_reason") == "no_auto_relaunch"
                o_obj["will_auto_relaunch"] = bool(eff_chief_heal_on and not explicit_pin)
            else:
                o_obj["will_auto_relaunch"] = bool(eff_auto_relaunch and not o_obj["protected"])
            s["orphaned"] = True
            s["orphan"] = o_obj
            # Never overwrite live `state` (e.g. `working`, `busy`, `idle`, `stalled`).
            # Only clear a false `blocked:auth` caused by the orphan when the account isn't genuinely logged out.
            if not acc_logged_out:
                if str(s.get("state") or "").strip().lower() == "blocked:auth":
                    s["state"] = "idle"
                s["blocked_auth"] = False
                if str(s.get("blocked_dialog") or "").strip().lower() == "auth":
                    s["blocked_dialog"] = None
            live_orphans.append(sn)
        elif healing:
            # Merely-idle restart in flight: keep `orphaned: False` while exposing `orphan.healing: True`.
            s["orphaned"] = False
            s["orphan"] = {
                "reason": "owner_relaunch",
                "reasons": ["owner_relaunch"],
                "access_lost": False,
                "protected": bool(is_chief),
                "can_restart": False,
                "held": False,
                "hold_reason": "",
                "healing": True,
                "will_auto_relaunch": False,
                "retry_at": None,
                "gave_up": False,
                "notice": "",
                "since": lock_st.get("in_flight_since"),
            }
        else:
            s["orphaned"] = False
            s["orphan"] = None

    # Keep any seat whose relaunch is actively in flight visible in `/api/state` during the brief
    # process swap (after the old `pty_host` stops and before the new `pty_host` registers), so the
    # Deck never loses the seat or shows "That session has ended" even across a page reload.
    inflight_locks = _pins.list_inflight_relaunch_locks(state_dir=sd)
    if inflight_locks:
        manifest_by_name = _pins._load_manifest_by_name(sd)
        for lk in inflight_locks:
            seat_name = str(lk.get("seat") or "").strip()
            seat_low = seat_name.lower()
            if not seat_low or seat_low in seen_names:
                continue
            seen_names.add(seat_low)
            is_chief = seat_low == chief_low
            man = manifest_by_name.get(seat_low) or {}
            hit = by_seat.get(seat_low)
            if hit:
                o_obj = dict(hit)
                o_obj["healing"] = True
                o_obj["can_restart"] = False
                o_obj["retry_at"] = None
                o_obj["gave_up"] = bool(hit.get("gave_up", False))
                is_orphaned = True
                live_orphans.append(seat_name)
            else:
                o_obj = {
                    "reason": "owner_relaunch",
                    "reasons": ["owner_relaunch"],
                    "access_lost": False,
                    "protected": bool(is_chief),
                    "can_restart": False,
                    "held": False,
                    "hold_reason": "",
                    "healing": True,
                    "will_auto_relaunch": False,
                    "retry_at": None,
                    "gave_up": False,
                    "notice": "",
                    "since": lk.get("in_flight_since"),
                }
                is_orphaned = False
            sessions.append(
                {
                    "name": str(man.get("name") or seat_name),
                    "cli": str(man.get("cli") or "claude"),
                    "account": str(man.get("account") or ""),
                    "role": str(man.get("role") or ("director" if is_chief else "worker")),
                    "cwd": str(man.get("cwd") or ""),
                    "state": "restarting",
                    "queue_len": 0,
                    "stalled": False,
                    "blocked_auth": False,
                    "limit": None,
                    "owner_restart": bool(is_chief),
                    "can_restart": False,
                    "orphaned": is_orphaned,
                    "orphan": o_obj,
                    "last_activity": lk.get("in_flight_since") or time.time(),
                }
            )

    summary = summarize_orphans_for_deck(status)
    # Keep summary consistent with live sessions actually present
    if sessions:
        summary["orphan_seats"] = sorted(set(live_orphans))
        summary["orphan_count"] = len(summary["orphan_seats"])
        summary["ok"] = summary["orphan_count"] == 0
    return summary


def check_orphaned_seats_status(*, state_dir: Path | str | None = None) -> dict[str, Any]:
    """Return `fleet doctor` check dict for orphaned seats."""
    st = read_orphans_status(state_dir)
    if not st:
        return {
            "name": "Orphaned seats",
            "ok": True,
            "detail": "not yet scanned (starts automatically with fleetd)",
        }
    seats = [str(s) for s in (st.get("orphan_seats") or []) if str(s).strip()]
    if seats:
        return {
            "name": "Orphaned seats",
            "ok": False,
            "detail": f"{len(seats)} orphaned seat(s): {', '.join(seats[:8])} — relaunch in place (`fleet seats relaunch <name>`)",
        }
    scanned = int(st.get("seats_scanned") or 0)
    return {
        "name": "Orphaned seats",
        "ok": True,
        "detail": f"0 orphaned across {scanned} live seat(s)",
    }
