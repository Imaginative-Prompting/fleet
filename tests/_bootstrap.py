"""Shared test bootstrap imported first by every test file.

Sets process-wide isolated `FLEET_TEST_ROOT`, `FLEET_PROFILE_ROOT`, `FLEET_TEST_CALLER`,
`TMPDIR`, and `FLEET_STATE_DIR` ONCE before any `fleetd` module is imported, and strips
inherited parent-session markers so unit tests can NEVER discover, probe, or message live
agent sessions outside `FLEET_TEST_ROOT`.
"""
from __future__ import annotations

import atexit
import ctypes
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_BOOTSTRAPPED = False
TEST_ROOT: Path
PROFILE_ROOT: Path
DEFAULT_STATE_DIR: Path
DIAGNOSTIC_REPORTS_DIR: Path = Path.home() / "Library" / "Logs" / "DiagnosticReports"
DIAGNOSTIC_REPORT_HEAD_BYTES = 16384
INITIAL_DIAGNOSTIC_REPORTS: frozenset[str] = frozenset()
SUITE_START_TS: float = 0.0
TEST_RUNNER_PID: int = os.getpid()

_IPS_PROC_PATH_RE = re.compile(r'"procPath"\s*:\s*("(?:\\.|[^"\\])*")')
_IPS_PROC_NAME_RE = re.compile(r'"procName"\s*:\s*("(?:\\.|[^"\\])*")')
_IPS_PARENT_PID_RE = re.compile(r'"parentPid"\s*:\s*(\d+)')
_IPS_PID_RE = re.compile(r'"pid"\s*:\s*(\d+)')
_CRASH_PATH_RE = re.compile(r"^Path:\s+(.+?)\s*$", re.MULTILINE)
_CRASH_PROC_RE = re.compile(r"^Process:\s+(.+?)\s+\[(\d+)\]", re.MULTILINE)
_CRASH_PARENT_RE = re.compile(r"^Parent Process:\s+.*\[(\d+)\]", re.MULTILINE)
_REDACTED_TMP_RE = re.compile(r"^/(?:private/)?tmp/\*/")
_REDACTED_VAR_FOLDERS_RE = re.compile(r"^/(?:private/)?var/folders/\*/")


def _is_live_state_dir(raw: str | None) -> bool:
    if not raw or not raw.strip():
        return True
    try:
        return os.path.realpath(os.path.expanduser(raw.strip())) == os.path.realpath(
            str(Path.home() / ".ip-fleet")
        )
    except OSError:
        return False


_CREATED_ROOT: Path | None = None


def _is_state_worker_argv(args: str) -> bool:
    tokens = str(args or "").split()
    for i, tok in enumerate(tokens):
        if tok == "fleetd.state_worker" and i > 0 and tokens[i - 1] == "-m":
            return True
        if tok.endswith("/fleetd/state_worker.py") or tok == "fleetd/state_worker.py":
            return True
    return False


def _proc_argv_and_env(pid: int) -> tuple[list[str], dict[str, str]]:
    """Read exact kernel `(argv, env)` via macOS `sysctl(CTL_KERN, KERN_PROCARGS2, pid)`."""
    if pid <= 1:
        return [], {}
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        mib = (ctypes.c_int * 3)(1, 49, int(pid))  # CTL_KERN=1, KERN_PROCARGS2=49
        sz = ctypes.c_size_t(0)
        if lib.sysctl(mib, 3, None, ctypes.byref(sz), None, 0) != 0 or sz.value < 4:
            return [], {}
        buf = ctypes.create_string_buffer(sz.value)
        if lib.sysctl(mib, 3, buf, ctypes.byref(sz), None, 0) != 0:
            return [], {}
        raw = buf.raw[: sz.value]
        argc = int.from_bytes(raw[:4], "little")
        if argc < 0 or argc > 4096:
            return [], {}
        pos = raw.find(b"\x00", 4)
        if pos < 0:
            return [], {}
        while pos < len(raw) and raw[pos] == 0:
            pos += 1
        argv: list[str] = []
        for _ in range(argc):
            nxt = raw.find(b"\x00", pos)
            if nxt < 0:
                break
            argv.append(raw[pos:nxt].decode("utf-8", "replace"))
            pos = nxt + 1
        env: dict[str, str] = {}
        while pos < len(raw):
            while pos < len(raw) and raw[pos] == 0:
                pos += 1
            if pos >= len(raw):
                break
            nxt = raw.find(b"\x00", pos)
            if nxt < 0:
                nxt = len(raw)
            tok = raw[pos:nxt].decode("utf-8", "replace")
            pos = nxt + 1
            if "=" in tok:
                k, v = tok.split("=", 1)
                env[k] = v
        return argv, env
    except Exception:
        return [], {}


def _proc_cwd(pid: int) -> str:
    try:
        out = subprocess.check_output(
            ["lsof", "-a", "-p", str(int(pid)), "-d", "cwd", "-Fn"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        for ln in out.splitlines():
            if ln.startswith("n"):
                return ln[1:]
    except Exception:
        pass
    return ""


def find_state_workers(
    *,
    repo_root: Path | None = None,
    state_dir: Path | None = None,
    only_orphans: bool = False,
) -> list[dict[str, Any]]:
    """List live `fleetd.state_worker` processes matching optional `repo_root` / `state_dir` / `ppid==1` filters."""
    try:
        out = subprocess.check_output(["ps", "-axo", "pid=,ppid=,args="], text=True, timeout=3.0)
    except Exception:
        return []

    target_repo = os.path.realpath(str(repo_root)) if repo_root is not None else ""
    target_state = os.path.realpath(str(state_dir)) if state_dir is not None else ""
    my_pid = os.getpid()
    matches: list[dict[str, Any]] = []

    for ln in out.splitlines():
        if "state_worker" not in ln:
            continue
        parts = ln.strip().split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid, ppid, args = int(parts[0]), int(parts[1]), parts[2]
        if pid == my_pid or not _is_state_worker_argv(args):
            continue
        if only_orphans and ppid != 1:
            continue
        argv, env = _proc_argv_and_env(pid)
        cwd = _proc_cwd(pid)
        env_sd = str(env.get("FLEET_STATE_DIR") or "").strip()
        env_pp = str(env.get("PYTHONPATH") or "").strip()

        if target_state:
            if not env_sd:
                continue
            try:
                if os.path.realpath(os.path.expanduser(env_sd)) != target_state:
                    continue
            except OSError:
                continue

        if target_repo:
            cwd_hit = bool(cwd) and os.path.realpath(cwd) == target_repo
            pp_hit = any(
                p and os.path.realpath(os.path.expanduser(p)) == target_repo
                for p in env_pp.split(os.pathsep)
            )
            if not (cwd_hit or pp_hit):
                continue

        matches.append(
            {
                "pid": pid,
                "ppid": ppid,
                "cwd": cwd,
                "pythonpath": env_pp,
                "state_dir": env_sd,
                "args": args,
                "argv": argv,
            }
        )
    return matches


def stop_process_group(proc: subprocess.Popen[Any], *, timeout: float = 4.0) -> None:
    """Terminate and reap an entire `start_new_session=True` process group cleanly."""
    pgid = proc.pid
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = proc.pid

    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pgid, sig)
        except OSError:
            pass
        try:
            if proc.poll() is None:
                proc.wait(timeout=timeout if sig == signal.SIGTERM else 2.0)
        except subprocess.TimeoutExpired:
            continue
        if proc.poll() is not None:
            break
    # Safety sweep in case child outlived leader briefly after SIGTERM
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass
    for pipe in (proc.stdout, proc.stderr, proc.stdin):
        if pipe is not None:
            try:
                pipe.close()
            except OSError:
                pass


def assert_no_state_worker_for_state_dir(state_dir: Path | str, *, wait_sec: float = 2.0) -> None:
    """Assert that zero `fleetd.state_worker` processes for `state_dir` survive teardown."""
    sd = Path(state_dir)
    deadline = time.monotonic() + wait_sec
    surviving = find_state_workers(state_dir=sd)
    while surviving and time.monotonic() < deadline:
        time.sleep(0.05)
        surviving = find_state_workers(state_dir=sd)
    if surviving:
        details = "; ".join(
            f"pid={w['pid']} ppid={w['ppid']} cwd={w['cwd']!r} state_dir={w['state_dir']!r} args={w['args']!r}"
            for w in surviving
        )
        raise AssertionError(f"Leaked fleetd.state_worker for FLEET_STATE_DIR={sd}: {details}")


def _snapshot_diagnostic_reports(reports_dir: Path | None = None) -> frozenset[str]:
    """Snapshot existing crash-report filenames in `reports_dir` at test-suite start."""
    rdir = Path(reports_dir) if reports_dir is not None else DIAGNOSTIC_REPORTS_DIR
    names: set[str] = set()
    try:
        with os.scandir(rdir) as it:
            for entry in it:
                if entry.name.endswith((".ips", ".crash")) and entry.is_file(follow_symlinks=False):
                    names.add(entry.name)
    except OSError:
        return frozenset()
    return frozenset(names)


def _decode_json_str(raw_quoted: str) -> str:
    try:
        val = json.loads(raw_quoted)
        return val if isinstance(val, str) else ""
    except Exception:
        return ""


def _parse_diagnostic_report_head(
    path: Path,
    *,
    max_bytes: int = DIAGNOSTIC_REPORT_HEAD_BYTES,
) -> dict[str, Any]:
    """Bounded read of a `.ips` or `.crash` header extracting `procPath`, `procName`, `pid`, `parentPid`."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(max_bytes).decode("utf-8", "replace")
    except OSError:
        return {"proc_path": "", "proc_name": "", "pid": None, "parent_pid": None}

    proc_path = ""
    proc_name = ""
    pid: int | None = None
    parent_pid: int | None = None

    if path.name.endswith(".ips"):
        first_nl = head.find("\n")
        hdr_line = head[:first_nl] if first_nl >= 0 else head
        try:
            hdr = json.loads(hdr_line)
            if isinstance(hdr, dict) and isinstance(hdr.get("app_name"), str):
                proc_name = hdr["app_name"]
        except Exception:
            pass
        m = _IPS_PROC_PATH_RE.search(head)
        if m:
            proc_path = _decode_json_str(m.group(1))
        m = _IPS_PROC_NAME_RE.search(head)
        if m:
            decoded_name = _decode_json_str(m.group(1))
            if decoded_name:
                proc_name = decoded_name
        m = _IPS_PARENT_PID_RE.search(head)
        if m:
            parent_pid = int(m.group(1))
        m = _IPS_PID_RE.search(head)
        if m:
            pid = int(m.group(1))
    else:
        m = _CRASH_PATH_RE.search(head)
        if m:
            proc_path = m.group(1).strip()
        m = _CRASH_PROC_RE.search(head)
        if m:
            proc_name = m.group(1).strip()
            pid = int(m.group(2))
        m = _CRASH_PARENT_RE.search(head)
        if m:
            parent_pid = int(m.group(1))

    return {
        "proc_path": proc_path,
        "proc_name": proc_name,
        "pid": pid,
        "parent_pid": parent_pid,
    }


def _normalized_root_prefixes(roots: list[Path | str]) -> tuple[str, ...]:
    out: set[str] = set()
    for raw in roots:
        if not raw:
            continue
        s = str(raw).rstrip("/")
        if not s:
            continue
        candidates = {s}
        try:
            candidates.add(os.path.realpath(s).rstrip("/"))
        except OSError:
            pass
        expanded: set[str] = set()
        for c in candidates:
            expanded.add(c)
            if c.startswith("/private/tmp/"):
                expanded.add("/tmp/" + c[len("/private/tmp/") :])
            elif c.startswith("/tmp/"):
                expanded.add("/private/tmp/" + c[len("/tmp/") :])
            elif c.startswith("/private/var/"):
                expanded.add("/var/" + c[len("/private/var/") :])
            elif c.startswith("/var/"):
                expanded.add("/private/var/" + c[len("/var/") :])
        out.update(x for x in expanded if x)
    return tuple(sorted(out))


def _proc_path_under_prefixes(proc_path: str, prefixes: tuple[str, ...]) -> bool:
    if not proc_path:
        return False
    norm = proc_path.rstrip("/")
    for pfx in prefixes:
        if norm == pfx or norm.startswith(pfx + "/"):
            return True
    return False


def _is_redacted_temp_proc_path(proc_path: str, prefixes: tuple[str, ...]) -> bool:
    if not proc_path:
        return False
    if _REDACTED_TMP_RE.match(proc_path):
        return any(p.startswith(("/tmp/", "/private/tmp/")) for p in prefixes)
    if _REDACTED_VAR_FOLDERS_RE.match(proc_path):
        return any(p.startswith(("/var/folders/", "/private/var/folders/")) for p in prefixes)
    return False


def _pid_descends_from(pid: int, ancestor_pid: int, *, max_hops: int = 16) -> bool:
    if pid <= 1 or ancestor_pid <= 1:
        return False
    if pid == ancestor_pid:
        return True
    cur = int(pid)
    seen: set[int] = set()
    for _ in range(max_hops):
        if cur in seen or cur <= 1:
            return False
        seen.add(cur)
        try:
            out = subprocess.check_output(
                ["ps", "-o", "ppid=", "-p", str(cur)],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=1.0,
            ).strip()
            if not out or not out.isdigit():
                return False
            ppid = int(out)
        except Exception:
            return False
        if ppid == ancestor_pid:
            return True
        if ppid <= 1 or ppid == cur:
            return False
        cur = ppid
    return False


def _is_chrome_for_testing_report(filename: str, proc_name: str, proc_path: str) -> bool:
    """True when a DiagnosticReport belongs to Chrome for Testing or one of its helper processes."""
    for s in (filename, proc_name, proc_path):
        if "google chrome for testing" in str(s or "").lower():
            return True
    return False


def find_new_test_diagnostic_reports(
    *,
    reports_dir: Path | None = None,
    baseline: frozenset[str] | set[str] | None = None,
    test_root: Path | str | None = None,
    runner_pid: int | None = None,
    min_mtime: float | None = None,
) -> list[dict[str, Any]]:
    """Return new crash reports in `reports_dir` left by tests during the suite's time window.

    Matches:
      1. Unredacted `procPath` under `test_root` (including `/tmp` and `/private/tmp` forms),
      2. macOS CrashReporter's redacted `/private/tmp/*/<exe>` form when `parentPid` descends from
         the test runner process tree, and
      3. Any new Chrome for Testing / Chrome for Testing Helper crash report created during the
         suite's time window (even when reparented to `launchd` pid 1 outside `test_root`).
    Reads only the bounded report header (never the full file).
    """
    rdir = Path(reports_dir) if reports_dir is not None else DIAGNOSTIC_REPORTS_DIR
    seen_before = INITIAL_DIAGNOSTIC_REPORTS if baseline is None else frozenset(baseline)
    rpid = TEST_RUNNER_PID if runner_pid is None else int(runner_pid)
    cutoff = (SUITE_START_TS - 1.0) if min_mtime is None else float(min_mtime)

    roots: list[Path | str] = []
    if test_root is not None:
        roots.append(test_root)
    else:
        if _BOOTSTRAPPED:
            roots.append(TEST_ROOT)
        env_root = (os.environ.get("FLEET_TEST_ROOT") or "").strip()
        if env_root:
            roots.append(env_root)
        env_tmp = (os.environ.get("TMPDIR") or "").strip()
        if env_tmp:
            roots.append(env_tmp)
    prefixes = _normalized_root_prefixes(roots)
    if not prefixes:
        return []

    hits: list[dict[str, Any]] = []
    try:
        entries = list(os.scandir(rdir))
    except OSError:
        return []

    for entry in sorted(entries, key=lambda e: e.name):
        if not entry.name.endswith((".ips", ".crash")):
            continue
        if entry.name in seen_before:
            continue
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if st.st_mtime < cutoff:
            continue
        meta = _parse_diagnostic_report_head(Path(entry.path))
        proc_path = str(meta.get("proc_path") or "")
        proc_name = str(meta.get("proc_name") or "")
        parent_pid = meta.get("parent_pid")
        match_reason = ""
        if _proc_path_under_prefixes(proc_path, prefixes):
            match_reason = "proc_path_under_test_root"
        elif (
            _is_redacted_temp_proc_path(proc_path, prefixes)
            and isinstance(parent_pid, int)
            and _pid_descends_from(parent_pid, rpid)
        ):
            match_reason = "macos_redacted_test_temp_root"
        elif _is_chrome_for_testing_report(entry.name, proc_name, proc_path):
            match_reason = "chrome_for_testing_in_suite_window"
        if match_reason:
            hits.append(
                {
                    "file": entry.name,
                    "path": entry.path,
                    "proc_path": proc_path,
                    "proc_name": proc_name,
                    "pid": meta.get("pid"),
                    "parent_pid": parent_pid,
                    "match_reason": match_reason,
                }
            )
    return hits


def _atexit_diagnostic_reports_guard() -> None:
    """Suite-level guard: FAIL the run if any default-suite test left a temp-root or Chrome for Testing crash report."""
    if os.environ.get("FLEET_PIN_EXEC_REPRO") == "1":
        return
    hits = find_new_test_diagnostic_reports()
    if not hits:
        return
    lines = [
        "",
        "FAIL [tests._bootstrap diagnostic-reports guard]: test run left new macOS DiagnosticReports (test temp root or Chrome for Testing helper):",
    ]
    for h in hits:
        lines.append(
            f"  - {h['file']} procName={h['proc_name']!r} procPath={h['proc_path']!r} "
            f"pid={h['pid']} parentPid={h['parent_pid']} ({h['match_reason']})"
        )
    sys.stderr.write("\n".join(lines) + "\n")
    sys.stderr.flush()
    sys.stdout.flush()
    if _CREATED_ROOT is not None:
        shutil.rmtree(str(_CREATED_ROOT), ignore_errors=True)
    os._exit(1)


def _atexit_orphan_state_worker_guard() -> None:
    """Suite-level guard: FAIL the run by name if any ppid==1 fleetd.state_worker for this checkout survives."""
    deadline = time.monotonic() + 0.6
    orphans = find_state_workers(repo_root=REPO_ROOT, only_orphans=True)
    while orphans and time.monotonic() < deadline:
        time.sleep(0.05)
        orphans = find_state_workers(repo_root=REPO_ROOT, only_orphans=True)
    if not orphans:
        return
    lines = [
        "",
        "FAIL [tests._bootstrap orphan guard]: orphaned fleetd.state_worker process(es) survived this checkout's test run:",
    ]
    for w in orphans:
        lines.append(
            f"  - fleetd.state_worker pid={w['pid']} ppid={w['ppid']} "
            f"cwd={w['cwd']!r} PYTHONPATH={w['pythonpath']!r} FLEET_STATE_DIR={w['state_dir']!r} args={w['args']!r}"
        )
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.kill(int(w["pid"]), sig)
            except OSError:
                break
            time.sleep(0.1)
    sys.stderr.write("\n".join(lines) + "\n")
    sys.stderr.flush()
    sys.stdout.flush()
    if _CREATED_ROOT is not None:
        shutil.rmtree(str(_CREATED_ROOT), ignore_errors=True)
    os._exit(1)


def _init_once() -> tuple[Path, Path, Path]:
    global _BOOTSTRAPPED, _CREATED_ROOT, INITIAL_DIAGNOSTIC_REPORTS, SUITE_START_TS, TEST_RUNNER_PID
    TEST_RUNNER_PID = os.getpid()
    SUITE_START_TS = time.time()
    INITIAL_DIAGNOSTIC_REPORTS = _snapshot_diagnostic_reports(DIAGNOSTIC_REPORTS_DIR)
    created_root = False
    existing_root = (os.environ.get("FLEET_TEST_ROOT") or "").strip()
    if existing_root:
        root = Path(existing_root).expanduser().resolve()
        root.mkdir(parents=True, exist_ok=True)
    else:
        root = Path(tempfile.mkdtemp(prefix="ft-", dir="/tmp")).resolve()
        os.chmod(root, 0o700)
        created_root = True

    tmp_dir = root / "t"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(tmp_dir, 0o700)
    except OSError:
        pass

    profile_dir = Path(os.environ.get("FLEET_PROFILE_ROOT") or str(root / "profiles")).expanduser().resolve()
    for sub in (
        profile_dir,
        profile_dir / "claude-1",
        profile_dir / "claude-profiles",
        profile_dir / "codex",
        profile_dir / "codex-2",
        profile_dir / "agy" / ".gemini" / "antigravity-cli",
    ):
        sub.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(sub, 0o700)
        except OSError:
            pass

    default_state = root / "state"
    default_state.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(default_state, 0o700)
    except OSError:
        pass

    # Route all tempfile.TemporaryDirectory() calls inside TEST_ROOT with short AF_UNIX-safe paths
    os.environ["TMPDIR"] = str(tmp_dir)
    tempfile.tempdir = str(tmp_dir)

    os.environ["FLEET_TEST_ROOT"] = str(root)
    os.environ["FLEET_PROFILE_ROOT"] = str(profile_dir)
    os.environ["FLEET_CLAUDE_PRIMARY_DIR"] = str(profile_dir / "claude-1")
    os.environ["FLEET_CLAUDE_PROFILES_ROOT"] = str(profile_dir / "claude-profiles")
    os.environ["FLEET_CODEX_HOME"] = str(profile_dir / "codex")
    os.environ["FLEET_AGY_HOME"] = str(profile_dir / "agy" / ".gemini" / "antigravity-cli")
    os.environ.setdefault("FLEET_TEST_CALLER", "fleet-test-caller")
    os.environ.setdefault("FLEET_NO_DAEMON", "1")

    if _is_live_state_dir(os.environ.get("FLEET_STATE_DIR")):
        os.environ["FLEET_STATE_DIR"] = str(default_state)

    # Strip any inherited live agent session identity / sandbox markers from parent shell
    for k in (
        "FLEET_SESSION_NAME",
        "FLEET_ACCOUNT",
        "FLEET_MCP_TOKEN",
        "FLEET_AGENT_SESSION",
        "CLAUDECODE",
        "CLAUDE_CODE_ENTRYPOINT",
        "CODEX_SANDBOX",
        "CODEX_CI",
        "CODEX_THREAD_ID",
        "ANTIGRAVITY_AGENT",
        "ANTIGRAVITY_CLI_SESSION",
        "GEMINI_CLI_SESSION",
    ):
        os.environ.pop(k, None)

    if created_root:
        _CREATED_ROOT = root
        atexit.register(shutil.rmtree, str(root), True)
    atexit.register(_atexit_orphan_state_worker_guard)
    atexit.register(_atexit_diagnostic_reports_guard)

    _BOOTSTRAPPED = True
    return root, profile_dir, default_state


TEST_ROOT, PROFILE_ROOT, DEFAULT_STATE_DIR = _init_once()
