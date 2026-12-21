"""Permanent, never-reloaded seat keeper daemon (`com.imaginativeprompting.fleet-seats`).

Owns the birth of every headless `fleetd.pty_host` seat so macOS anchors each seat's
responsible process on the keeper's signed `Fleetd.app` launcher rather than on the
reloaded `fleetd.server` job.

Design invariants:
- Pure Python 3 standard library + minimal `fleetd.config` helpers; NEVER imports `fleetd.server`,
  `fleetd.spawner`, or CLI flag/env builders into the long-lived process.
- Argv never contains `fleetd.server` (so Vault's `BrokerText.who` never labels a seat "Fleet Deck"),
  and child `pty_host` argv stays exact (so Vault's `IdentityResolver` resolves sessions identically).
- Accepts Unix-socket requests ONLY from the live `fleetd` LaunchAgent process or its own
  descendant as `launchd` records it (kernel `LOCAL_PEERPID` + `getpeereid` + `PROC_PIDTBSDINFO`
  + `KERN_PROCARGS2`). Fails closed and logs every refusal to `logs/seatd-audit.jsonl`.
- Takes a strict, versioned fixed request shape and invokes a fresh short-lived
  `python3 -m fleetd.seat_command` helper per spawn (calling the single canonical
  `spawner.build_child_command` on disk) before wrapping it in `fleetd.pty_host`;
  never runs an argv or arbitrary environment sent over the socket.
- Reaps its own finished `pty_host` children so no zombie processes accumulate.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import config as _cfg
from .launchd import launchctl_job
from .pins import pin_self
from .test_fence import assert_socket_allowed

SEATD_VERSION = "1.0.0"
SEATD_PROTOCOL_VERSION = 1

SEATD_LAUNCHD_LABEL = "com.imaginativeprompting.fleet-seats"
FLEETD_LAUNCHD_LABEL = "com.imaginativeprompting.fleetd"

ALLOWED_CLIS = frozenset({"claude", "codex", "agy"})
ALLOWED_ROLES = frozenset({"worker", "director"})
ALLOWED_PING_KEYS = frozenset({"version", "op"})
ALLOWED_SPAWN_KEYS = frozenset(
    {
        "version",
        "op",
        "name",
        "cli",
        "account",
        "role",
        "cwd",
        "resume_id",
        "model",
        "effort",
        "remote_control",
        "prompt_file",
        "needs_tags",
        "inject_rules",
    }
)

MAX_REQUEST_BYTES = 16_384
MAX_PROMPT_BYTES = 262_144
MAX_CONCURRENT_CONNS = 16
MAX_ANCESTOR_DEPTH = 16

# macOS XNU socket & proc_info constants
_SOL_LOCAL = 0
_LOCAL_PEERPID = 0x002
_CTL_KERN = 1
_KERN_PROCARGS2 = 49
_PROC_PIDTBSDINFO = 3
_PROC_BSDINFO_MIN_SIZE = 136

_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+\-]{0,127}$")
_SAFE_EFFORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,31}$")
_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,63}$")
_SAFE_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")
_SAFE_RESUME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,199}$")
_DISALLOWED_AGENT_BASENAMES = frozenset({"claude", "codex", "agy", "antigravity"})

_LIBSYSTEM: ctypes.CDLL | None = None
_LIBSYSTEM_LOCK = threading.Lock()


class SeatKeeperError(RuntimeError):
    """Raised when the seat keeper is unreachable or refuses a headless seat spawn."""


def _get_libsystem() -> ctypes.CDLL | None:
    global _LIBSYSTEM
    if _LIBSYSTEM is not None:
        return _LIBSYSTEM
    with _LIBSYSTEM_LOCK:
        if _LIBSYSTEM is not None:
            return _LIBSYSTEM
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            lib.getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]
            lib.getpeereid.restype = ctypes.c_int
            lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
            lib.proc_pidinfo.restype = ctypes.c_int
            lib.sysctl.argtypes = [
                ctypes.POINTER(ctypes.c_int),
                ctypes.c_uint,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_size_t),
                ctypes.c_void_p,
                ctypes.c_size_t,
            ]
            lib.sysctl.restype = ctypes.c_int
            _LIBSYSTEM = lib
        except (OSError, AttributeError):
            _LIBSYSTEM = None
        return _LIBSYSTEM


def seatd_socket_path(state_dir: Path | None = None) -> Path:
    """Return the seat keeper Unix domain socket path."""
    override = (os.environ.get("FLEET_SEATD_SOCK") or "").strip()
    if override and state_dir is None:
        return Path(override).expanduser()
    base = state_dir if state_dir is not None else _cfg.get_state_dir()
    return Path(base) / "seatd.sock"


def seatd_lock_path(state_dir: Path | None = None) -> Path:
    base = state_dir if state_dir is not None else _cfg.get_state_dir()
    return Path(base) / "seatd.lock"


def seatd_meta_path(state_dir: Path | None = None) -> Path:
    base = state_dir if state_dir is not None else _cfg.get_state_dir()
    return Path(base) / "seatd.json"


def _preferred_python() -> str:
    hb = "/opt/homebrew/bin/python3"
    if os.path.isfile(hb) and os.access(hb, os.X_OK):
        return hb
    return sys.executable or "python3"


def _safe_slug(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in name) or "session"


# ---------------------------------------------------------------------------
# Kernel peer credential & launchd ancestry verification
# ---------------------------------------------------------------------------

def get_peer_credentials(conn: socket.socket) -> tuple[int | None, int | None]:
    """Return `(peer_pid, peer_euid)` from the macOS kernel for an accepted AF_UNIX socket."""
    peer_pid: int | None = None
    peer_uid: int | None = None
    try:
        raw = conn.getsockopt(_SOL_LOCAL, _LOCAL_PEERPID, 4)
        pid = int(struct.unpack("i", raw)[0])
        if pid > 0:
            peer_pid = pid
    except OSError:
        return None, None

    lib = _get_libsystem()
    if lib is None:
        return None, None
    try:
        euid = ctypes.c_uint32(0)
        egid = ctypes.c_uint32(0)
        rc = lib.getpeereid(conn.fileno(), ctypes.byref(euid), ctypes.byref(egid))
        if rc == 0:
            peer_uid = int(euid.value)
    except OSError:
        return None, None

    return peer_pid, peer_uid


def proc_bsdinfo(pid: int) -> dict[str, Any] | None:
    """Read kernel `proc_bsdinfo` (pid, ppid, uid, start time) via XNU `proc_pidinfo`."""
    if not pid or pid <= 0:
        return None
    lib = _get_libsystem()
    if lib is None:
        return None
    buf = ctypes.create_string_buffer(256)
    sz = lib.proc_pidinfo(int(pid), _PROC_PIDTBSDINFO, 0, buf, 256)
    if sz < _PROC_BSDINFO_MIN_SIZE:
        return None
    pbi_pid, pbi_ppid, pbi_uid = struct.unpack_from("<III", buf.raw, 12)
    tv_sec, tv_usec = struct.unpack_from("<QQ", buf.raw, 120)
    if int(pbi_pid) != int(pid):
        return None
    return {
        "pid": int(pbi_pid),
        "ppid": int(pbi_ppid),
        "uid": int(pbi_uid),
        "start": float(tv_sec) + float(tv_usec) / 1_000_000.0,
    }


def proc_argv(pid: int) -> tuple[str, list[str]]:
    """Read exact kernel `(exec_path, argv)` via macOS `sysctl(CTL_KERN, KERN_PROCARGS2, pid)`."""
    if not pid or pid <= 1:
        return "", []
    lib = _get_libsystem()
    if lib is None:
        return "", []
    try:
        mib = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, int(pid))
        size = ctypes.c_size_t(0)
        if lib.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or size.value < 4:
            return "", []
        buf = ctypes.create_string_buffer(size.value)
        if lib.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
            return "", []
        raw = buf.raw[: size.value]
        argc = int.from_bytes(raw[:4], "little")
        if argc < 0 or argc > 4096:
            return "", []
        pos = raw.find(b"\x00", 4)
        if pos < 0:
            return "", []
        exec_path = raw[4:pos].decode("utf-8", "replace")
        while pos < len(raw) and raw[pos] == 0:
            pos += 1
        argv: list[str] = []
        for _ in range(argc):
            nxt = raw.find(b"\x00", pos)
            if nxt < 0:
                break
            argv.append(raw[pos:nxt].decode("utf-8", "replace"))
            pos = nxt + 1
        return exec_path, argv
    except Exception:
        return "", []


def parse_launchctl_print_pid(stdout: str) -> int | None:
    """Parse the top-level job PID from `launchctl print gui/<uid>/<label>` output (requires `state = running`)."""
    if not stdout:
        return None
    running = False
    pid: int | None = None
    for line in stdout.splitlines():
        if re.match(r"^\tstate\s*=\s*running\s*$", line):
            running = True
        else:
            m = re.match(r"^\tpid\s*=\s*(\d+)\s*$", line)
            if m:
                val = int(m.group(1))
                if val > 1:
                    pid = val
    if not running or pid is None:
        return None
    return pid


def launchd_job_pid(label: str) -> int | None:
    """Ask `launchd` directly for the running PID of `gui/<uid>/<label>` (fail closed)."""
    clean_label = (label or "").strip()
    if not clean_label:
        return None
    try:
        r = launchctl_job(
            "print",
            clean_label,
            allow_rehearsal=True,
            launchctl_bin="/bin/launchctl",
            capture_output=True,
            text=True,
            timeout=2.0,
            run_fn=subprocess.run,
        )
        if r.returncode != 0:
            return None
        return parse_launchctl_print_pid(r.stdout or "")
    except Exception:
        return None


def _argv_is_fleetd_server(argv: list[str]) -> bool:
    """True if kernel argv runs `-m fleetd.server`."""
    for i in range(len(argv) - 1):
        if argv[i] == "-m" and argv[i + 1] == "fleetd.server":
            return True
    return False


def _argv_is_pty_host(argv: list[str]) -> bool:
    """True if kernel argv is `fleetd.pty_host`."""
    for i, tok in enumerate(argv):
        if tok == "fleetd.pty_host" and i > 0 and argv[i - 1] == "-m":
            return True
        if tok.endswith("/fleetd/pty_host.py") or tok == "fleetd/pty_host.py":
            return True
    return False


def verify_fleetd_peer(
    peer_pid: int | None,
    peer_uid: int | None,
    *,
    fleetd_label: str = FLEETD_LAUNCHD_LABEL,
    launchd_pid_fn: Callable[[str], int | None] | None = None,
    bsdinfo_fn: Callable[[int], dict[str, Any] | None] | None = None,
    argv_fn: Callable[[int], tuple[str, list[str]]] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Fail-closed check that `peer_pid` is the live `fleetd` launchd job or its own descendant."""
    euid = os.geteuid()
    meta: dict[str, Any] = {
        "peer_pid": peer_pid,
        "peer_uid": peer_uid,
        "fleetd_label": fleetd_label,
        "expected_fleetd_pid": None,
        "peer_exe": "",
    }
    if peer_uid is None or int(peer_uid) != int(euid):
        return False, "peer_uid_mismatch", meta
    if peer_pid is None or int(peer_pid) <= 1:
        return False, "invalid_peer_pid", meta

    get_job_pid = launchd_pid_fn or launchd_job_pid
    get_info = bsdinfo_fn or proc_bsdinfo
    get_argv = argv_fn or proc_argv

    peer_exe, _ = get_argv(int(peer_pid))
    meta["peer_exe"] = peer_exe

    expected_pid = get_job_pid(fleetd_label)
    meta["expected_fleetd_pid"] = expected_pid
    if not expected_pid or int(expected_pid) <= 1:
        return False, "fleetd_launchd_job_not_running", meta

    expected_info = get_info(int(expected_pid))
    if not expected_info or int(expected_info.get("uid", -1)) != int(euid):
        return False, "fleetd_job_proc_unavailable", meta

    peer_info = get_info(int(peer_pid))
    if not peer_info or int(peer_info.get("uid", -1)) != int(euid):
        return False, "peer_proc_unavailable", meta

    cur = int(peer_pid)
    seen: set[int] = set()
    saw_fleetd_server = False
    reached_expected = False

    for _ in range(MAX_ANCESTOR_DEPTH):
        if cur <= 1 or cur in seen:
            break
        seen.add(cur)
        info = peer_info if cur == int(peer_pid) else get_info(cur)
        if not info or int(info.get("uid", -1)) != int(euid):
            return False, "ancestor_proc_unavailable", meta
        exe, argv = get_argv(cur)
        base = os.path.basename(exe).lower() if exe else ""
        if _argv_is_pty_host(argv) or base in _DISALLOWED_AGENT_BASENAMES:
            return False, "agent_process_in_ancestry", meta
        if _argv_is_fleetd_server(argv):
            saw_fleetd_server = True
        if cur == int(expected_pid):
            reached_expected = True
            break
        cur = int(info.get("ppid") or 0)

    if not reached_expected:
        return False, "peer_not_fleetd_descendant", meta
    if not saw_fleetd_server:
        return False, "fleetd_server_argv_not_found", meta

    # Guard against PID reuse between launchctl print and ancestry walk.
    if float(peer_info["start"]) + 0.05 < float(expected_info["start"]):
        return False, "peer_older_than_fleetd_job", meta
    recheck_info = get_info(int(expected_pid))
    if not recheck_info or abs(float(recheck_info["start"]) - float(expected_info["start"])) > 0.01:
        return False, "fleetd_job_pid_changed", meta

    return True, "ok", meta


# ---------------------------------------------------------------------------
# Strict request validation & fresh per-spawn command builder delegation
# ---------------------------------------------------------------------------

_CLEAN_CHILD_DROP_ENV = (
    "SSH_CLIENT",
    "SSH_CONNECTION",
    "SSH_TTY",
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "FLEET_SESSION_NAME",
    "FLEET_ACCOUNT",
    "FLEET_SEATD_FLEETD_LABEL",
    "FLEET_SEATD_LABEL",
    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
)

_SAFE_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")


def _validate_brief_file(prompt_file: str, state_dir: Path) -> str:
    """Validate `prompt_file` is a regular non-symlink file inside `<state_dir>/briefs/` and return its text."""
    raw_path = prompt_file.strip()
    if not raw_path or "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise ValueError("Invalid prompt_file")
    p = Path(raw_path)
    if not p.is_absolute():
        raise ValueError("prompt_file must be an absolute path")
    if p.is_symlink():
        raise ValueError("prompt_file must not be a symlink")
    briefs_root = (state_dir / "briefs").resolve()
    try:
        resolved = p.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"prompt_file not found: {exc}") from exc
    if not resolved.is_relative_to(briefs_root):
        raise ValueError("prompt_file must reside inside <state_dir>/briefs/")
    if not resolved.is_file():
        raise ValueError("prompt_file must be a regular file")
    st = resolved.lstat()
    if st.st_size > MAX_PROMPT_BYTES:
        raise ValueError(f"prompt_file exceeds maximum size ({MAX_PROMPT_BYTES} bytes)")
    return resolved.read_text(encoding="utf-8").strip()


def validate_spawn_request(raw: Any, *, state_dir: Path | None = None) -> dict[str, Any]:
    """Strictly validate a versioned `spawn` request against the fixed schema (fail closed)."""
    if not isinstance(raw, dict):
        raise ValueError("Request must be a JSON object")
    unknown = sorted(set(raw.keys()) - ALLOWED_SPAWN_KEYS)
    if unknown:
        raise ValueError(f"Unexpected request field(s): {', '.join(unknown)}")

    ver = raw.get("version")
    if type(ver) is not int or ver != SEATD_PROTOCOL_VERSION:
        raise ValueError(f"Unsupported request version: {ver!r} (expected {SEATD_PROTOCOL_VERSION})")
    if raw.get("op") != "spawn":
        raise ValueError(f"Unexpected op: {raw.get('op')!r}")

    name = raw.get("name")
    if not isinstance(name, str):
        raise ValueError("name must be a string")
    name = name.strip()
    if not name or len(name) > 60:
        raise ValueError("name must be 1..60 characters")
    if (
        any(ch in name for ch in ("/", "\\"))
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
        or name.startswith((".", "-"))
    ):
        raise ValueError("name contains disallowed characters")

    cli = raw.get("cli")
    if not isinstance(cli, str) or cli not in ALLOWED_CLIS:
        raise ValueError(f"cli must be one of {sorted(ALLOWED_CLIS)}")

    account = raw.get("account")
    if not isinstance(account, str) or not _SAFE_ACCOUNT_RE.match(account.strip()):
        raise ValueError("Invalid account identifier")
    account = account.strip()
    acc = _cfg.get_account(account)
    if not acc:
        raise ValueError(f"Unknown account: {account}")
    if str(acc.get("cli") or "") != cli:
        raise ValueError(f"Account '{account}' belongs to '{acc.get('cli')}', not '{cli}'")

    role = raw.get("role", "worker")
    if not isinstance(role, str) or role not in ALLOWED_ROLES:
        raise ValueError(f"role must be one of {sorted(ALLOWED_ROLES)}")

    cwd = raw.get("cwd")
    if not isinstance(cwd, str) or not cwd.strip() or any(ch in cwd for ch in ("\x00", "\n", "\r")):
        raise ValueError("Invalid cwd")
    abs_cwd = os.path.abspath(os.path.expanduser(cwd.strip()))
    if not os.path.isdir(abs_cwd):
        raise ValueError(f"Working directory does not exist: {abs_cwd}")

    resume_id = raw.get("resume_id")
    if resume_id is not None:
        if not isinstance(resume_id, str):
            raise ValueError("resume_id must be a string or null")
        resume_id = resume_id.strip() or None
        if resume_id is not None and not _SAFE_RESUME_RE.match(resume_id):
            raise ValueError("Invalid resume_id")

    model = raw.get("model")
    if model is not None:
        if not isinstance(model, str):
            raise ValueError("model must be a string or null")
        model = model.strip() or None
        if model is not None and not _SAFE_MODEL_RE.match(model):
            raise ValueError("Invalid model")

    effort = raw.get("effort")
    if effort is not None:
        if not isinstance(effort, str):
            raise ValueError("effort must be a string or null")
        effort = effort.strip() or None
        if effort is not None and not _SAFE_EFFORT_RE.match(effort):
            raise ValueError("Invalid effort")

    remote_control = raw.get("remote_control", True)
    if type(remote_control) is not bool:
        raise ValueError("remote_control must be a boolean")
    if cli == "codex":
        remote_control = False

    inject_rules = raw.get("inject_rules", True)
    if type(inject_rules) is not bool:
        raise ValueError("inject_rules must be a boolean")

    sd = Path(state_dir) if state_dir is not None else _cfg.get_state_dir()
    prompt_file = raw.get("prompt_file")
    prompt_text = ""
    if prompt_file is not None:
        if not isinstance(prompt_file, str):
            raise ValueError("prompt_file must be a string or null")
        if prompt_file.strip():
            prompt_text = _validate_brief_file(prompt_file, sd)

    raw_tags = raw.get("needs_tags")
    needs_tags: list[str] = []
    if raw_tags is not None:
        if not isinstance(raw_tags, list) or len(raw_tags) > 16:
            raise ValueError("needs_tags must be a list of at most 16 tags")
        for t in raw_tags:
            if not isinstance(t, str) or not _SAFE_TAG_RE.match(t.strip()):
                raise ValueError(f"Invalid needs_tag: {t!r}")
            needs_tags.append(t.strip())

    return {
        "name": name,
        "cli": cli,
        "account": account,
        "role": role,
        "cwd": abs_cwd,
        "resume_id": resume_id,
        "model": model,
        "effort": effort,
        "remote_control": remote_control,
        "prompt_text": prompt_text,
        "needs_tags": needs_tags,
        "inject_rules": inject_rules,
    }


def _sanitized_child_env(state_dir: Path, *, pythonpath: str | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for drop_key in _CLEAN_CHILD_DROP_ENV:
        env.pop(drop_key, None)
    py_path = (pythonpath or "").strip() or str(_cfg.REPO_ROOT)
    env["PYTHONPATH"] = py_path
    env["FLEET_STATE_DIR"] = str(state_dir)
    return env


def resolve_seat_command(
    spec: dict[str, Any],
    *,
    state_dir: Path | None = None,
    python_bin: str | None = None,
    pythonpath: str | None = None,
    timeout: float = 15.0,
) -> tuple[list[str], dict[str, str]]:
    """Build exact `fleetd.pty_host` argv + env by invoking fresh `python3 -m fleetd.seat_command`.

    The long-lived seat keeper never caches CLI flags, MCP config logic, or standing-brief rules;
    every spawn delegates to the single canonical `fleetd.spawner.build_child_command` loaded fresh
    from disk in a short-lived child process whose responsibility stays the keeper's.
    """
    sd = Path(state_dir) if state_dir is not None else _cfg.get_state_dir()
    py_bin = python_bin or _preferred_python()
    child_env = _sanitized_child_env(sd, pythonpath=pythonpath)

    helper_spec = {
        "name": spec["name"],
        "cli": spec["cli"],
        "account": spec["account"],
        "role": spec["role"],
        "cwd": spec["cwd"],
        "resume_id": spec["resume_id"],
        "model": spec["model"],
        "effort": spec["effort"],
        "remote_control": bool(spec["remote_control"]),
        "prompt_text": spec["prompt_text"],
        "needs_tags": list(spec.get("needs_tags") or []),
        "inject_rules": bool(spec.get("inject_rules", True)),
    }
    py_entries = [p for p in child_env["PYTHONPATH"].split(os.pathsep) if p and os.path.isdir(p)]
    helper_cwd = py_entries[0] if py_entries else str(_cfg.REPO_ROOT)
    try:
        r = subprocess.run(
            [py_bin, "-B", "-m", "fleetd.seat_command"],
            input=json.dumps(helper_spec),
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=helper_cwd,
            env=child_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"fleetd.seat_command timed out after {timeout:.0f}s") from exc
    except OSError as exc:
        raise RuntimeError(f"Failed to invoke fleetd.seat_command: {exc}") from exc

    raw_out = (r.stdout or "").strip()
    parsed: Any = None
    if raw_out:
        try:
            parsed = json.loads(raw_out.splitlines()[-1])
        except ValueError:
            parsed = None

    if r.returncode != 0 or not isinstance(parsed, dict) or not parsed.get("ok"):
        err_msg = ""
        if isinstance(parsed, dict) and parsed.get("error"):
            err_msg = str(parsed["error"]).strip()
        elif (r.stderr or "").strip():
            err_msg = (r.stderr or "").strip().splitlines()[-1]
        else:
            err_msg = f"exit {r.returncode}"
        raise RuntimeError(f"fleetd.seat_command failed: {err_msg}")

    cli_argv = parsed.get("cli_argv")
    env_pairs = parsed.get("env_pairs")
    if (
        not isinstance(cli_argv, list)
        or not cli_argv
        or not all(isinstance(a, str) and "\x00" not in a for a in cli_argv)
        or not cli_argv[0].strip()
    ):
        raise RuntimeError("fleetd.seat_command returned invalid cli_argv")
    if not isinstance(env_pairs, dict):
        raise RuntimeError("fleetd.seat_command returned invalid env_pairs")
    clean_env_pairs: dict[str, str] = {}
    for k, v in env_pairs.items():
        if not isinstance(k, str) or not _SAFE_ENV_KEY_RE.match(k):
            raise RuntimeError(f"fleetd.seat_command returned invalid env key: {k!r}")
        if not isinstance(v, str) or "\x00" in v:
            raise RuntimeError(f"fleetd.seat_command returned invalid env value for {k}")
        clean_env_pairs[k] = v

    # Preserve exact `python -m fleetd.pty_host --name <name> ... -- <cli>` shape for Vault IdentityResolver.
    host_cmd = [
        py_bin,
        "-m",
        "fleetd.pty_host",
        "--name",
        spec["name"],
        "--cli",
        spec["cli"],
        "--account",
        spec["account"],
        "--role",
        spec["role"],
        "--cwd",
        spec["cwd"],
    ]
    for k, v in clean_env_pairs.items():
        host_cmd += ["--env", f"{k}={v}"]
    host_cmd += ["--", *cli_argv]
    return host_cmd, child_env


# ---------------------------------------------------------------------------
# Seat Keeper Daemon
# ---------------------------------------------------------------------------

class SeatDaemon:
    """Owner-only Unix socket daemon that owns every headless `fleetd.pty_host` seat."""

    def __init__(
        self,
        *,
        state_dir: Path | None = None,
        sock_path: Path | None = None,
        fleetd_label: str | None = None,
        label: str | None = None,
        peer_authorizer: Callable[[socket.socket], tuple[bool, str, dict[str, Any]]] | None = None,
        popen_fn: Callable[..., Any] | None = None,
        pythonpath: str | None = None,
    ) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else _cfg.get_state_dir()
        self.sock_path = Path(sock_path) if sock_path is not None else seatd_socket_path(self.state_dir)
        self.lock_path = seatd_lock_path(self.state_dir)
        self.meta_path = seatd_meta_path(self.state_dir)
        self.fleetd_label = (
            fleetd_label
            or (os.environ.get("FLEET_SEATD_FLEETD_LABEL") or "").strip()
            or FLEETD_LAUNCHD_LABEL
        )
        self.label = (
            label
            or (os.environ.get("FLEET_SEATD_LABEL") or "").strip()
            or SEATD_LAUNCHD_LABEL
        )
        self._peer_authorizer = peer_authorizer
        self._popen_fn = popen_fn or subprocess.Popen
        self._pythonpath = pythonpath

        self._stop_event = threading.Event()
        self._children_lock = threading.Lock()
        self._children: list[Any] = []
        self._audit_lock = threading.Lock()
        self._conn_sem = threading.BoundedSemaphore(MAX_CONCURRENT_CONNS)
        self._lock_fh: Any = None
        self._srv_sock: socket.socket | None = None
        self.started_at = time.time()
        self.pid = os.getpid()
        self.launcher_pid = os.getppid()
        self.version = SEATD_VERSION
        self.protocol_version = SEATD_PROTOCOL_VERSION

    def _audit(self, event: str, **fields: Any) -> None:
        rec = {
            "ts": time.time(),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "event": event,
            "seatd_pid": self.pid,
            "seatd_version": self.version,
            **fields,
        }
        line = json.dumps(rec, sort_keys=True)
        with self._audit_lock:
            try:
                log_dir = self.state_dir / "logs"
                log_dir.mkdir(parents=True, exist_ok=True)
                audit_file = log_dir / "seatd-audit.jsonl"
                with open(audit_file, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
                try:
                    os.chmod(audit_file, 0o600)
                except OSError:
                    pass
            except OSError:
                pass
            if event in ("refused", "spawn_error"):
                try:
                    sys.stderr.write(f"[fleetd.seatd] {line}\n")
                    sys.stderr.flush()
                except Exception:
                    pass

    def reap_children(self) -> int:
        """Reap all finished `pty_host` children so zero zombies accumulate. Returns count reaped."""
        reaped = 0
        with self._children_lock:
            alive: list[Any] = []
            for proc in self._children:
                poll_fn = getattr(proc, "poll", None)
                if callable(poll_fn) and poll_fn() is None:
                    alive.append(proc)
                else:
                    reaped += 1
            self._children = alive
        return reaped

    def active_children_count(self) -> int:
        self.reap_children()
        with self._children_lock:
            return len(self._children)

    def _acquire_lock(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass
        fh = open(self.lock_path, "a+")
        try:
            os.chmod(self.lock_path, 0o600)
        except OSError:
            pass
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            fh.close()
            raise RuntimeError(f"Another seatd holds {self.lock_path}") from exc
        fh.seek(0)
        fh.truncate()
        fh.write(f"{self.pid}\n")
        fh.flush()
        self._lock_fh = fh

    def _release_lock(self) -> None:
        fh = self._lock_fh
        self._lock_fh = None
        if fh is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                fh.close()
            except OSError:
                pass

    def _write_meta(self) -> None:
        _cfg.write_json_atomic(
            self.meta_path,
            {
                "pid": self.pid,
                "launcher_pid": self.launcher_pid,
                "version": self.version,
                "protocol_version": self.protocol_version,
                "label": self.label,
                "fleetd_label": self.fleetd_label,
                "sock_path": str(self.sock_path),
                "started_at": self.started_at,
            },
            mode=0o600,
        )

    def _authorize_conn(self, conn: socket.socket) -> tuple[bool, str, dict[str, Any]]:
        if self._peer_authorizer is not None:
            return self._peer_authorizer(conn)
        peer_pid, peer_uid = get_peer_credentials(conn)
        return verify_fleetd_peer(peer_pid, peer_uid, fleetd_label=self.fleetd_label)

    def _spawn_from_request(self, raw_req: dict[str, Any], peer_meta: dict[str, Any]) -> dict[str, Any]:
        spec = validate_spawn_request(raw_req, state_dir=self.state_dir)
        host_cmd, child_env = resolve_seat_command(spec, state_dir=self.state_dir, pythonpath=self._pythonpath)

        log_dir = self.state_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / f"pty-{_safe_slug(spec['name'])}.log"

        self.reap_children()
        log_fh = open(log_path, "ab", buffering=0)
        try:
            try:
                os.chmod(log_path, 0o600)
            except OSError:
                pass
            proc = self._popen_fn(
                host_cmd,
                cwd=spec["cwd"],
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=log_fh,
                start_new_session=True,
            )
            with self._children_lock:
                self._children.append(proc)
        finally:
            log_fh.close()

        child_pid = int(getattr(proc, "pid", 0) or 0)
        self._audit(
            "spawned",
            name=spec["name"],
            cli=spec["cli"],
            account=spec["account"],
            role=spec["role"],
            pid=child_pid,
            peer_pid=peer_meta.get("peer_pid"),
            protocol_version=SEATD_PROTOCOL_VERSION,
        )
        return {
            "ok": True,
            "version": self.protocol_version,
            "seatd_version": self.version,
            "pid": child_pid,
            "log_path": str(log_path),
        }

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            ok_peer, reason, peer_meta = self._authorize_conn(conn)
            if not ok_peer:
                self._audit("refused", reason=reason, **peer_meta)
                self._send_reply(
                    conn,
                    {
                        "ok": False,
                        "version": SEATD_PROTOCOL_VERSION,
                        "error": f"Refused by seat keeper ({reason}): only the live fleetd LaunchAgent may request headless seats.",
                    },
                )
                return

            chunks: list[bytes] = []
            total = 0
            while total <= MAX_REQUEST_BYTES:
                part = conn.recv(4096)
                if not part:
                    break
                total += len(part)
                if total > MAX_REQUEST_BYTES:
                    self._audit("spawn_error", reason="request_too_large", peer_pid=peer_meta.get("peer_pid"))
                    self._send_reply(conn, {"ok": False, "version": SEATD_PROTOCOL_VERSION, "error": "Request too large"})
                    return
                chunks.append(part)
                if b"\n" in part:
                    break

            raw_bytes = b"".join(chunks).split(b"\n", 1)[0].strip()
            if not raw_bytes:
                self._send_reply(conn, {"ok": False, "version": SEATD_PROTOCOL_VERSION, "error": "Empty request"})
                return
            try:
                req = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._audit("spawn_error", reason="invalid_json", peer_pid=peer_meta.get("peer_pid"))
                self._send_reply(conn, {"ok": False, "version": SEATD_PROTOCOL_VERSION, "error": "Invalid JSON request"})
                return

            if not isinstance(req, dict):
                self._send_reply(conn, {"ok": False, "version": SEATD_PROTOCOL_VERSION, "error": "Request must be an object"})
                return

            ver = req.get("version")
            if type(ver) is not int or ver != SEATD_PROTOCOL_VERSION:
                self._audit("spawn_error", reason="bad_version", got_version=ver, peer_pid=peer_meta.get("peer_pid"))
                self._send_reply(
                    conn,
                    {
                        "ok": False,
                        "version": SEATD_PROTOCOL_VERSION,
                        "error": f"Unsupported protocol version {ver!r} (expected {SEATD_PROTOCOL_VERSION})",
                    },
                )
                return

            op = req.get("op")
            if op == "ping":
                unknown = sorted(set(req.keys()) - ALLOWED_PING_KEYS)
                if unknown:
                    self._send_reply(
                        conn,
                        {"ok": False, "version": SEATD_PROTOCOL_VERSION, "error": f"Unexpected field(s): {', '.join(unknown)}"},
                    )
                    return
                self._send_reply(
                    conn,
                    {
                        "ok": True,
                        "version": self.protocol_version,
                        "seatd_version": self.version,
                        "pid": self.pid,
                        "launcher_pid": self.launcher_pid,
                        "label": self.label,
                        "fleetd_label": self.fleetd_label,
                        "started_at": self.started_at,
                        "active_children": self.active_children_count(),
                    },
                )
                return

            if op == "spawn":
                try:
                    resp = self._spawn_from_request(req, peer_meta)
                except Exception as exc:
                    self._audit(
                        "spawn_error",
                        reason=str(exc),
                        name=str(req.get("name") or "")[:60],
                        peer_pid=peer_meta.get("peer_pid"),
                    )
                    self._send_reply(conn, {"ok": False, "version": SEATD_PROTOCOL_VERSION, "error": str(exc)})
                    return
                self._send_reply(conn, resp)
                return

            self._audit("spawn_error", reason=f"unknown_op:{op!r}", peer_pid=peer_meta.get("peer_pid"))
            self._send_reply(conn, {"ok": False, "version": SEATD_PROTOCOL_VERSION, "error": f"Unknown op: {op!r}"})
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._conn_sem.release()

    @staticmethod
    def _send_reply(conn: socket.socket, payload: dict[str, Any]) -> None:
        try:
            conn.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        except OSError:
            pass

    def start_listening(self) -> None:
        self._acquire_lock()
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if self.sock_path.exists() or self.sock_path.is_symlink():
                self.sock_path.unlink()
        except OSError:
            pass

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o077)
        try:
            srv.bind(str(self.sock_path))
            os.chmod(self.sock_path, 0o600)
        except Exception:
            srv.close()
            self._release_lock()
            raise
        finally:
            os.umask(old_umask)
        srv.listen(32)
        srv.setblocking(False)
        self._srv_sock = srv
        self._write_meta()
        self._audit("started", label=self.label, fleetd_label=self.fleetd_label, launcher_pid=self.launcher_pid)

    def stop(self) -> None:
        self._stop_event.set()

    def close(self) -> None:
        srv = self._srv_sock
        self._srv_sock = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        for p in (self.sock_path, self.meta_path):
            try:
                if p.exists() or p.is_symlink():
                    p.unlink()
            except OSError:
                pass
        self.reap_children()
        self._release_lock()

    def serve_forever(self) -> int:
        if self._srv_sock is None:
            self.start_listening()
        assert self._srv_sock is not None
        try:
            while not self._stop_event.is_set():
                try:
                    rlist, _, _ = select.select([self._srv_sock], [], [], 1.0)
                except InterruptedError:
                    self.reap_children()
                    continue
                except OSError:
                    break
                if rlist:
                    while not self._stop_event.is_set():
                        try:
                            conn, _ = self._srv_sock.accept()
                        except BlockingIOError:
                            break
                        except OSError as exc:
                            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                                break
                            return 1
                        if not self._conn_sem.acquire(blocking=False):
                            try:
                                self._send_reply(
                                    conn,
                                    {"ok": False, "version": SEATD_PROTOCOL_VERSION, "error": "Seat keeper busy"},
                                )
                                conn.close()
                            except OSError:
                                pass
                            continue
                        t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
                        t.start()
                self.reap_children()
        finally:
            self._audit("stopped", active_children=self.active_children_count())
            self.close()
        return 0


# ---------------------------------------------------------------------------
# Client helpers used by fleetd.spawner and fleetd.trip (doctor)
# ---------------------------------------------------------------------------

def _seatd_rpc(
    payload: dict[str, Any],
    *,
    state_dir: Path | None = None,
    sock_path: Path | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    sp = Path(sock_path) if sock_path is not None else seatd_socket_path(state_dir)
    assert_socket_allowed(sp)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(sp))
        s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_REQUEST_BYTES:
            part = s.recv(4096)
            if not part:
                break
            total += len(part)
            chunks.append(part)
            if b"\n" in part:
                break
        raw = b"".join(chunks).split(b"\n", 1)[0].strip()
        if not raw:
            raise SeatKeeperError("Seat keeper closed connection without a reply.")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise SeatKeeperError("Seat keeper returned an invalid response.")
        return data
    finally:
        s.close()


def request_seat_spawn(
    *,
    name: str,
    cli: str,
    account: str,
    cwd: str,
    role: str = "worker",
    resume_id: str | None = None,
    model: str | None = None,
    effort: str | None = None,
    remote_control: bool = True,
    prompt_file: str | None = None,
    needs_tags: list[str] | None = None,
    inject_rules: bool = True,
    state_dir: Path | None = None,
    sock_path: Path | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Request the seat keeper to start a headless `fleetd.pty_host` seat. Never falls back locally."""
    req: dict[str, Any] = {
        "version": SEATD_PROTOCOL_VERSION,
        "op": "spawn",
        "name": name,
        "cli": cli,
        "account": account,
        "role": role,
        "cwd": cwd,
        "resume_id": resume_id or None,
        "model": model or None,
        "effort": effort or None,
        "remote_control": bool(remote_control),
        "prompt_file": str(prompt_file) if prompt_file else None,
        "needs_tags": list(needs_tags or []),
        "inject_rules": bool(inject_rules),
    }
    try:
        resp = _seatd_rpc(req, state_dir=state_dir, sock_path=sock_path, timeout=timeout)
    except SeatKeeperError:
        raise
    except (OSError, ValueError) as exc:
        raise SeatKeeperError(
            f"Seat keeper ({SEATD_LAUNCHD_LABEL}) is not running; cannot start headless seat '{name}'."
        ) from exc

    if not resp.get("ok"):
        err = str(resp.get("error") or "unknown error").strip()
        raise SeatKeeperError(f"Seat keeper refused headless seat '{name}': {err}")
    return {
        "pid": int(resp.get("pid") or 0),
        "log_path": str(resp.get("log_path") or ""),
        "seatd_version": str(resp.get("seatd_version") or ""),
        "via": "seatd",
    }


def ping_seat_keeper(
    *,
    state_dir: Path | None = None,
    sock_path: Path | None = None,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Ping the running seat keeper over its Unix socket (succeeds only from live `fleetd`)."""
    return _seatd_rpc(
        {"version": SEATD_PROTOCOL_VERSION, "op": "ping"},
        state_dir=state_dir,
        sock_path=sock_path,
        timeout=timeout,
    )


def _pid_is_alive(pid: Any) -> bool:
    try:
        p = int(pid)
        if p <= 1:
            return False
        os.kill(p, 0)
        return True
    except (TypeError, ValueError, OSError):
        return False


def check_seat_keeper_status(*, state_dir: Path | None = None, sock_path: Path | None = None) -> dict[str, Any]:
    """Return a structured `fleet doctor` check dict for the seat keeper, flagging any version mismatch."""
    sd = Path(state_dir) if state_dir is not None else _cfg.get_state_dir()
    sp = Path(sock_path) if sock_path is not None else seatd_socket_path(sd)
    base_out: dict[str, Any] = {
        "name": "Seat keeper (fleet-seats)",
        "ok": False,
        "running": False,
        "version": None,
        "expected_version": SEATD_VERSION,
        "protocol_version": None,
        "expected_protocol_version": SEATD_PROTOCOL_VERSION,
        "version_mismatch": False,
        "detail": f"NOT RUNNING — headless spawns are refused; start {SEATD_LAUNCHD_LABEL}",
    }

    if not sp.exists():
        return base_out

    # 1. Preferred: live UDS ping (works whenever doctor runs inside live fleetd.server).
    try:
        resp = ping_seat_keeper(state_dir=sd, sock_path=sp, timeout=2.0)
        if resp.get("ok"):
            ver = str(resp.get("seatd_version") or "")
            proto = resp.get("version")
            mismatch = (ver != SEATD_VERSION) or (proto != SEATD_PROTOCOL_VERSION)
            pid = resp.get("pid")
            lpid = resp.get("launcher_pid")
            kids = resp.get("active_children", 0)
            out = {
                **base_out,
                "running": True,
                "version": ver or None,
                "protocol_version": proto,
                "pid": pid,
                "launcher_pid": lpid,
                "active_children": kids,
                "version_mismatch": mismatch,
            }
            if mismatch:
                out["ok"] = False
                out["detail"] = (
                    f"VERSION MISMATCH: running v{ver or '?'} (proto {proto}) != expected v{SEATD_VERSION} "
                    f"(proto {SEATD_PROTOCOL_VERSION}) — follow docs/seat-keeper.md to park & resume seats"
                )
            else:
                out["ok"] = True
                out["detail"] = f"running v{ver} (pid {pid}, launcher {lpid}, children {kids})"
            return out
    except Exception:
        pass

    # 2. Fallback when doctor runs outside fleetd (CLI refused by peer check): inspect live PID + seatd.json.
    meta = _cfg.read_json(seatd_meta_path(sd), None)
    if isinstance(meta, dict) and _pid_is_alive(meta.get("pid")):
        ver = str(meta.get("version") or "")
        proto = meta.get("protocol_version")
        mismatch = (ver != SEATD_VERSION) or (proto != SEATD_PROTOCOL_VERSION)
        pid = meta.get("pid")
        lpid = meta.get("launcher_pid")
        out = {
            **base_out,
            "running": True,
            "version": ver or None,
            "protocol_version": proto,
            "pid": pid,
            "launcher_pid": lpid,
            "version_mismatch": mismatch,
        }
        if mismatch:
            out["ok"] = False
            out["detail"] = (
                f"VERSION MISMATCH: running v{ver or '?'} (proto {proto}) != expected v{SEATD_VERSION} "
                f"(proto {SEATD_PROTOCOL_VERSION}) — follow docs/seat-keeper.md to park & resume seats"
            )
        else:
            out["ok"] = True
            out["detail"] = f"running v{ver} (pid {pid}, launcher {lpid}; live UDS ping via fleetd)"
        return out

    base_out["detail"] = f"NOT RESPONDING (stale socket at {sp.name}) — restart {SEATD_LAUNCHD_LABEL}"
    return base_out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fleet permanent seat keeper (fleetd.seatd)")
    ap.add_argument("--state-dir", default="", help="Override FLEET_STATE_DIR")
    ap.add_argument("--sock", default="", help="Override seatd Unix socket path")
    ap.add_argument("--fleetd-label", default="", help="Authorized fleetd LaunchAgent label")
    ap.add_argument("--label", default="", help="This seat keeper LaunchAgent label")
    args = ap.parse_args(argv)

    daemon = SeatDaemon(
        state_dir=Path(args.state_dir).expanduser() if args.state_dir else None,
        sock_path=Path(args.sock).expanduser() if args.sock else None,
        fleetd_label=args.fleetd_label or None,
        label=args.label or None,
    )
    # Pin seatd's own Python executable at startup (pin_self excludes the Fleetd launcher by path + inode).
    pin_self(state_dir=daemon.state_dir)

    def _on_signal(_sig: int, _frame: Any) -> None:
        daemon.stop()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    return daemon.serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
