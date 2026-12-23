"""Safe `launchctl` wrapper for Fleet LaunchAgents (stdlib-only, zero repo imports).

Never lets an empty, whitespace, or unknown label reach `launchctl bootout gui/<uid>/`,
which on macOS ends the user's entire login session and every program in it.
Modeled on Vault's `scripts/launchd.sh` `named()` / `job()` allowlist.
"""
from __future__ import annotations

import os
import plistlib
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

FLEET_LAUNCHD_LABELS: frozenset[str] = frozenset(
    {
        "com.imaginativeprompting.fleetd",
        "com.imaginativeprompting.fleet-seats",
        "com.imaginativeprompting.fleet-one-tap",
        "com.imaginativeprompting.fleet-awake",
        "com.imaginativeprompting.fleet-vapid-signer",
    }
)

# Read-only status checks (action="print" ONLY) may query Vault's companion LaunchAgent.
FLEET_READONLY_COMPANION_LABELS: frozenset[str] = frozenset(
    {
        "com.imaginative-prompting.vault",
    }
)

# Strictly anchored rehearsal & test-mode label patterns (never empty, whitespace, or slash).
REHEARSAL_LABEL_RE = re.compile(
    r"^com\.imaginativeprompting\.rehearsal\.[a-z0-9][a-z0-9._-]{0,64}$"
)
TEST_LABEL_RE = re.compile(
    r"^com\.imaginativeprompting\.(?:test|nonexistent\.test)\.[a-z0-9][a-z0-9._-]{0,64}$"
)

ALLOWED_ACTIONS: frozenset[str] = frozenset({"print", "bootout", "kickstart", "bootstrap"})


def _in_test_mode() -> bool:
    return bool((os.environ.get("FLEET_TEST_ROOT") or "").strip())


def validate_launchd_label(
    label: Any,
    *,
    action: str = "print",
    allow_rehearsal: bool = False,
    allow_readonly_companion: bool = False,
) -> str:
    """Validate and return an allowlisted Fleet launchd label, or raise ValueError."""
    if not isinstance(label, str) or not label:
        raise ValueError(f"Refused empty or non-string launchd label: {label!r}. Nothing was done.")
    if label != label.strip() or re.search(r"\s", label) or "/" in label or ".." in label:
        raise ValueError(f"Refused invalid launchd label (whitespace/path chars): {label!r}. Nothing was done.")
    if label in FLEET_LAUNCHD_LABELS:
        return label
    if allow_readonly_companion and action == "print" and label in FLEET_READONLY_COMPANION_LABELS:
        return label
    if allow_rehearsal and REHEARSAL_LABEL_RE.fullmatch(label):
        return label
    if _in_test_mode() and TEST_LABEL_RE.fullmatch(label):
        return label
    raise ValueError(f"Refused unknown launchd label: {label!r}. Nothing was done.")


def gui_domain(uid: int | None = None) -> str:
    """Return validated `gui/<uid>` domain string."""
    u = os.getuid() if uid is None else int(uid)
    if u < 0:
        raise ValueError(f"Refused negative uid: {u!r}")
    return f"gui/{u}"


def gui_target(
    label: str,
    *,
    action: str = "print",
    uid: int | None = None,
    allow_rehearsal: bool = False,
    allow_readonly_companion: bool = False,
) -> str:
    """Build validated `gui/<uid>/<label>` target; refuses empty, whitespace, or unknown labels."""
    clean = validate_launchd_label(
        label,
        action=action,
        allow_rehearsal=allow_rehearsal,
        allow_readonly_companion=allow_readonly_companion,
    )
    dom = gui_domain(uid)
    target = f"{dom}/{clean}"
    parts = target.split("/")
    if len(parts) != 3 or parts[0] != "gui" or not parts[1].isdigit() or not parts[2]:
        raise ValueError(f"Refused malformed launchd target: {target!r}. Nothing was done.")
    return target


def _validate_bootstrap_plist(plist: str | Path | None, expected_label: str) -> str:
    if plist is None:
        raise ValueError(f"Refused bootstrap for {expected_label!r}: missing plist path.")
    raw = str(plist).strip()
    if not raw or raw != str(plist):
        raise ValueError(f"Refused bootstrap for {expected_label!r}: empty or whitespace plist path.")
    p = Path(raw)
    if not p.is_file():
        raise ValueError(f"Refused bootstrap for {expected_label!r}: plist does not exist ({raw}).")
    try:
        data = plistlib.loads(p.read_bytes())
    except Exception as exc:
        raise ValueError(f"Refused bootstrap for {expected_label!r}: unreadable plist ({exc}).") from exc
    plist_label = data.get("Label") if isinstance(data, dict) else None
    if plist_label != expected_label:
        raise ValueError(
            f"Refused bootstrap for {expected_label!r}: plist Label is {plist_label!r}, not {expected_label!r}."
        )
    return raw


def launchctl_job(
    action: str,
    label: str,
    *,
    plist: str | Path | None = None,
    uid: int | None = None,
    allow_rehearsal: bool = False,
    allow_readonly_companion: bool = False,
    kickstart_k: bool = True,
    launchctl_bin: str | None = None,
    timeout: float | None = None,
    check: bool = False,
    capture_output: bool = True,
    text: bool = True,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> subprocess.CompletedProcess[Any]:
    """Run an allowlisted `launchctl` command (`print|bootout|kickstart|bootstrap`) safely.

    Refuses empty, whitespace, or unknown labels BEFORE invoking `launchctl`.
    """
    act = str(action or "").strip().lower()
    if act not in ALLOWED_ACTIONS:
        raise ValueError(f"Refused unknown launchctl action: {action!r}. Nothing was done.")

    clean = validate_launchd_label(
        label,
        action=act,
        allow_rehearsal=allow_rehearsal,
        allow_readonly_companion=allow_readonly_companion,
    )
    exe = launchctl_bin or shutil.which("launchctl") or "/bin/launchctl"

    if act in ("print", "bootout"):
        target = gui_target(
            clean,
            action=act,
            uid=uid,
            allow_rehearsal=allow_rehearsal,
            allow_readonly_companion=allow_readonly_companion,
        )
        argv = [exe, act, target]
    elif act == "kickstart":
        target = gui_target(clean, action=act, uid=uid, allow_rehearsal=allow_rehearsal)
        argv = [exe, "kickstart", "-k", target] if kickstart_k else [exe, "kickstart", target]
    else:  # bootstrap
        plist_str = _validate_bootstrap_plist(plist, clean)
        dom = gui_domain(uid)
        argv = [exe, "bootstrap", dom, plist_str]

    kwargs: dict[str, Any] = {
        "capture_output": capture_output,
        "text": text,
        "check": check,
    }
    if timeout is not None:
        kwargs["timeout"] = timeout
    return run_fn(argv, **kwargs)


def launchctl_kickstart_async(
    label: str,
    *,
    uid: int | None = None,
    allow_rehearsal: bool = False,
    launchctl_bin: str | None = None,
) -> subprocess.Popen[bytes]:
    """Start an allowlisted LaunchAgent via `launchctl kickstart` (NEVER `-k`) without waiting.

    Validates `label` through `validate_launchd_label` / `gui_target` before spawning and reaps the
    child on a daemon thread so long-running callers never accumulate zombies while short-lived CLI
    callers still let `launchctl` run in its own session.
    """
    import threading

    clean = validate_launchd_label(label, action="kickstart", allow_rehearsal=allow_rehearsal)
    target = gui_target(clean, action="kickstart", uid=uid, allow_rehearsal=allow_rehearsal)
    exe = launchctl_bin or shutil.which("launchctl") or "/bin/launchctl"
    proc = subprocess.Popen(
        [exe, "kickstart", target],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    threading.Thread(target=proc.wait, daemon=True).start()
    return proc


def launchctl_print_gui_domain(
    *,
    uid: int | None = None,
    launchctl_bin: str | None = None,
    timeout: float = 2.0,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> subprocess.CompletedProcess[Any]:
    """Read-only `launchctl print gui/<uid>` helper (hardcoded to `print`, never mutates domain)."""
    dom = gui_domain(uid)
    exe = launchctl_bin or shutil.which("launchctl") or "/bin/launchctl"
    return run_fn(
        [exe, "print", dom],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def launchd_job_pid(
    label: str,
    *,
    uid: int | None = None,
    allow_rehearsal: bool = False,
    launchctl_bin: str | None = None,
    timeout: float = 2.0,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int | None:
    """Return the live PID reported by `launchctl print gui/<uid>/<label>`, or None."""
    r = launchctl_job(
        "print",
        label,
        uid=uid,
        allow_rehearsal=allow_rehearsal,
        launchctl_bin=launchctl_bin,
        timeout=timeout,
        run_fn=run_fn,
    )
    if r.returncode != 0:
        return None
    m = re.search(r"^\s*pid\s*=\s*(\d+)\s*$", r.stdout or "", re.M)
    if not m:
        return None
    val = int(m.group(1))
    return val if val > 1 else None
