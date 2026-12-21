"""4-state session activity detection, background process/port inspection, and PM STATE.md metadata."""
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

from .config import GITHUB_ROOT, IM_PROMPTING_ROOT

INTERNAL_CMD_SUBSTRINGS = (
    "fleetd.pty_host",
    "fleetd.seatd",
    "fleetd.seat_command",
    "fleetd.mcp_server",
    "mcp_server.py",
    "blender-mcp",
    "playwright-mcp",
    "@modelcontextprotocol",
    "mcp-remote",
    "context7",
    "cua_node/bin/node_repl",
    "codex-darwin-arm64",
    "language_server",
    "/bin/agy",
    "/.local/bin/agy",
    "/.local/bin/claude",
    "/.local/bin/codex",
    "antigravity",
    "--dangerously-skip-permissions",
)

SHELL_WRAPPER_RE = re.compile(
    r"^/bin/(?:z?sh)\s+(?:-c\s+source\s+\S*shell-snapshots/|/private/tmp/claude-\d+/)"
)

_PROC_CACHE: tuple[float, dict[int, dict[str, Any]], dict[int, list[int]]] = (0.0, {}, {})
_PORT_CACHE: tuple[float, dict[int, list[int]]] = (0.0, {})
_TRANSCRIPT_ANALYSIS_CACHE: dict[tuple[str, int, int], dict[str, Any]] = {}
_PROJECT_META_CACHE: tuple[float, dict[str, dict[str, Any]]] = (0.0, {})


def snapshot_processes(ttl: float = 1.5) -> tuple[dict[int, dict[str, Any]], dict[int, list[int]]]:
    """Return (procs_by_pid, children_by_ppid) via a single ps call, cached briefly."""
    global _PROC_CACHE
    now = time.time()
    if ttl > 0 and now - _PROC_CACHE[0] < ttl and _PROC_CACHE[1]:
        return _PROC_CACHE[1], _PROC_CACHE[2]

    procs: dict[int, dict[str, Any]] = {}
    children: dict[int, list[int]] = {}
    try:
        out = subprocess.check_output(
            ["ps", "-eo", "pid=,ppid=,pcpu=,etime=,comm=,args="],
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return procs, children

    for line in out.splitlines():
        parts = line.strip().split(None, 5)
        if len(parts) < 5:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        args = parts[5] if len(parts) > 5 else parts[4]
        procs[pid] = {
            "pid": pid,
            "ppid": ppid,
            "pcpu": parts[2],
            "etime": parts[3],
            "comm": parts[4],
            "args": args,
        }
        children.setdefault(ppid, []).append(pid)

    _PROC_CACHE = (now, procs, children)
    return procs, children


def snapshot_listening_ports(ttl: float = 2.0) -> dict[int, list[int]]:
    """Return pid -> [listening TCP ports] via lsof, cached briefly."""
    global _PORT_CACHE
    now = time.time()
    if ttl > 0 and now - _PORT_CACHE[0] < ttl:
        return _PORT_CACHE[1]

    ports_by_pid: dict[int, list[int]] = {}
    try:
        out = subprocess.check_output(
            ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fn", "-Fp"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        _PORT_CACHE = (now, ports_by_pid)
        return ports_by_pid

    cur_pid: int | None = None
    for line in out.splitlines():
        if line.startswith("p"):
            try:
                cur_pid = int(line[1:])
            except ValueError:
                cur_pid = None
        elif line.startswith("n") and cur_pid is not None:
            m = re.search(r":(\d+)$", line[1:].strip())
            if m:
                port = int(m.group(1))
                plist = ports_by_pid.setdefault(cur_pid, [])
                if port not in plist:
                    plist.append(port)

    _PORT_CACHE = (now, ports_by_pid)
    return ports_by_pid


def _is_internal_cmd(args: str) -> bool:
    low = args.lower()
    if any(sub in low for sub in INTERNAL_CMD_SUBSTRINGS):
        return True
    if "uv " in low and "mcp" in low:
        return True
    return False


def collect_bg_procs(
    root_pid: int | None,
    procs: dict[int, dict[str, Any]],
    children: dict[int, list[int]],
    ports_by_pid: dict[int, list[int]],
) -> list[dict[str, Any]]:
    """Collect meaningful non-internal descendant processes under `root_pid`."""
    if not root_pid or root_pid not in procs:
        return []
    descendants: list[int] = []
    stack = list(children.get(root_pid, []))
    seen = {root_pid}
    while stack:
        pid = stack.pop(0)
        if pid in seen or pid not in procs:
            continue
        seen.add(pid)
        descendants.append(pid)
        stack.extend(children.get(pid, []))

    bg: list[dict[str, Any]] = []
    for pid in descendants:
        p = procs[pid]
        args = p["args"]
        if _is_internal_cmd(args):
            continue
        if SHELL_WRAPPER_RE.match(args) and children.get(pid):
            continue
        bg.append(
            {
                "pid": pid,
                "etime": p["etime"],
                "ports": list(ports_by_pid.get(pid, [])),
                "cmd": args[:140],
            }
        )
    return bg


def analyze_claude_transcript(tpath: Path | None) -> dict[str, Any]:
    """Read tail of a Claude JSONL transcript to infer true LLM turn state and cron suspicion."""
    default: dict[str, Any] = {
        "turn_active": None,
        "mtime_age_sec": None,
        "cron_suspect": False,
        "cron_reason": None,
        "open_tools": [],
    }
    if not tpath or not tpath.exists():
        return default
    try:
        st = tpath.stat()
        mtime_age = max(0.0, time.time() - st.st_mtime)
        cache_key = (str(tpath), int(st.st_mtime_ns), int(st.st_size))
        cached = _TRANSCRIPT_ANALYSIS_CACHE.get(cache_key)
        if cached is not None:
            # Re-evaluate freshness threshold using current wall clock
            out = dict(cached)
            out["mtime_age_sec"] = mtime_age
            last_role = out.pop("_last_role", None)
            last_has_open_tool = out.pop("_last_has_open_tool", False)
            if last_role == "user" and mtime_age < 180:
                out["turn_active"] = True
            elif last_has_open_tool and mtime_age < 300:
                out["turn_active"] = True
            else:
                out["turn_active"] = False
            return out

        size = st.st_size
        read_bytes = min(size, 196_608)
        with open(tpath, "rb") as fh:
            if size > read_bytes:
                fh.seek(size - read_bytes)
                fh.readline()
            raw = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return default

    last_role: str | None = None
    last_has_open_tool = False
    open_tool_names: set[str] = set()
    answered_ids: set[str] = set()
    cron_creates: set[str] = set()
    cron_deletes: set[str] = set()
    tick_triggers = 0

    for line in raw.splitlines():
        if '"user"' not in line and '"assistant"' not in line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        etype = d.get("type")
        if etype not in ("user", "assistant"):
            continue
        msg = d.get("message") or {}
        content = msg.get("content")
        if etype == "user":
            has_text = False
            if isinstance(content, str):
                has_text = bool(content.strip())
                if "DIRECTOR TICK" in content or content.strip().startswith("Scheduled "):
                    tick_triggers += 1
            elif isinstance(content, list):
                for b in content:
                    if not isinstance(b, dict):
                        continue
                    if b.get("type") == "tool_result" and b.get("tool_use_id"):
                        answered_ids.add(str(b["tool_use_id"]))
                    elif b.get("type") == "text" and isinstance(b.get("text"), str) and b["text"].strip():
                        has_text = True
                        if "DIRECTOR TICK" in b["text"]:
                            tick_triggers += 1
            if has_text:
                last_role = "user"
                last_has_open_tool = False
        elif etype == "assistant" and isinstance(content, list):
            cur_tools: list[tuple[str, str]] = []
            has_non_empty = False
            for b in content:
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "text" and str(b.get("text") or "").strip():
                    has_non_empty = True
                elif b.get("type") == "tool_use":
                    has_non_empty = True
                    tid = str(b.get("id") or "")
                    tname = str(b.get("name") or "")
                    if tid:
                        cur_tools.append((tid, tname))
                    if tname == "CronCreate":
                        inp = b.get("input") or {}
                        cron_creates.add(str(inp.get("cron") or tid or "cron"))
                    elif tname == "CronDelete":
                        inp = b.get("input") or {}
                        cron_deletes.add(str(inp.get("id") or ""))
            if has_non_empty:
                last_role = "assistant"
                open_here = {name for tid, name in cur_tools if tid and tid not in answered_ids}
                active_tools = {n for n in open_here if n not in ("AskUserQuestion", "ExitPlanMode")}
                last_has_open_tool = bool(active_tools)
                open_tool_names = active_tools

    cron_suspect = False
    cron_reason: str | None = None
    if cron_creates and len(cron_deletes) < len(cron_creates):
        cron_suspect = True
        cron_reason = f"CronCreate in tail ({len(cron_creates)} created, {len(cron_deletes)} deleted)"
    elif tick_triggers >= 2:
        cron_suspect = True
        cron_reason = f"{tick_triggers} DIRECTOR TICK prompts in tail"

    stored = {
        "turn_active": False,
        "mtime_age_sec": mtime_age,
        "cron_suspect": cron_suspect,
        "cron_reason": cron_reason,
        "open_tools": sorted(open_tool_names),
        "_last_role": last_role,
        "_last_has_open_tool": last_has_open_tool,
    }
    if len(_TRANSCRIPT_ANALYSIS_CACHE) > 256:
        _TRANSCRIPT_ANALYSIS_CACHE.clear()
    _TRANSCRIPT_ANALYSIS_CACHE[cache_key] = stored

    res = dict(stored)
    res.pop("_last_role", None)
    res.pop("_last_has_open_tool", None)
    if last_role == "user" and mtime_age < 180:
        res["turn_active"] = True
    elif last_has_open_tool and mtime_age < 300:
        res["turn_active"] = True
    else:
        res["turn_active"] = False
    return res


def classify_session_state(
    *,
    cli: str,
    pty_busy: bool,
    claude_status: str | None,
    turn_active: bool | None,
    bg_procs: list[dict[str, Any]],
) -> str:
    """Return canonical 4-state live status: `working` | `idle+bg` | `idle`."""
    if cli == "claude":
        if claude_status == "busy":
            return "working"
        if claude_status == "shell":
            return "working" if turn_active else "idle+bg"
        if bg_procs:
            return "working" if turn_active else "idle+bg"
        return "working" if turn_active else "idle"
    if pty_busy:
        return "working"
    if bg_procs:
        return "idle+bg"
    return "idle"


def stop_bg_procs_for_root(root_pid: int | None, target_pids: list[int] | None = None) -> dict[str, Any]:
    """Terminate verified non-internal descendant BG processes under `root_pid`."""
    procs, children = snapshot_processes(ttl=0.0)
    ports = snapshot_listening_ports(ttl=0.0)
    bg = collect_bg_procs(root_pid, procs, children, ports)
    allowed = {int(b["pid"]) for b in bg}
    wanted = allowed if not target_pids else (allowed & {int(p) for p in target_pids})

    stopped: list[int] = []
    errors: list[str] = []
    for pid in sorted(wanted):
        try:
            os.kill(pid, signal.SIGTERM)
            stopped.append(pid)
        except OSError as e:
            errors.append(f"{pid}: {e}")

    if stopped:
        deadline = time.time() + 1.5
        while time.time() < deadline:
            alive = []
            for p in stopped:
                try:
                    os.kill(p, 0)
                    alive.append(p)
                except OSError:
                    pass
            if not alive:
                break
            time.sleep(0.1)

    return {"ok": True, "stopped": stopped, "errors": errors}


def parse_state_md_frontmatter(path: Path) -> dict[str, Any] | None:
    """Parse lightweight YAML frontmatter from `<project>/docs/STATE.md` using stdlib only."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")[:4096]
    except OSError:
        return None
    if not raw.startswith("---"):
        return None
    end = raw.find("\n---", 3)
    if end == -1:
        return None
    block = raw[3:end].strip()
    meta: dict[str, Any] = {}
    for line in block.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        k, v = s.split(":", 1)
        k = k.strip()
        # Strip inline `# comment` outside quotes
        v = v.strip()
        if v and v[0] not in ('"', "'") and "#" in v:
            v = v.split("#", 1)[0].strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
            v = v[1:-1]
        if v.isdigit():
            meta[k] = int(v)
        elif v.lower() in ("true", "false"):
            meta[k] = v.lower() == "true"
        else:
            meta[k] = v
    if not meta:
        return None
    meta["_path"] = str(path)
    return meta


def load_project_metadata(ttl: float = 5.0, extra_roots: list[Path] | None = None) -> dict[str, dict[str, Any]]:
    """Scan `<project>/docs/STATE.md` frontmatter across workspace repos, returning `{slug: meta}`."""
    global _PROJECT_META_CACHE
    now = time.time()
    if extra_roots is None and ttl > 0 and now - _PROJECT_META_CACHE[0] < ttl:
        return _PROJECT_META_CACHE[1]

    roots = list(extra_roots) if extra_roots is not None else []
    if extra_roots is None:
        if IM_PROMPTING_ROOT.is_dir():
            roots.append(IM_PROMPTING_ROOT)
        if GITHUB_ROOT.is_dir():
            roots.append(GITHUB_ROOT)

    found: dict[str, dict[str, Any]] = {}
    candidates: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        direct = root / "docs" / "STATE.md"
        if direct.is_file():
            candidates.append(direct)
        try:
            for child in sorted(root.iterdir()):
                if not child.is_dir() or child.name.startswith("."):
                    continue
                st_md = child / "docs" / "STATE.md"
                if st_md.is_file():
                    candidates.append(st_md)
        except OSError:
            continue

    for path in candidates:
        meta = parse_state_md_frontmatter(path)
        if not meta:
            continue
        slug = str(meta.get("slug") or path.parent.parent.name).strip().lower()
        if not slug:
            continue
        found[slug] = {
            "slug": slug,
            "project": str(meta.get("project") or slug),
            "archetype": str(meta.get("archetype") or ""),
            "priority_tier": str(meta.get("priority_tier") or ""),
            "gear": meta.get("gear"),
            "session_cap": meta.get("session_cap"),
            "director_mode": str(meta.get("director_mode") or ""),
            "scope_lock": str(meta.get("scope_lock") or ""),
            "awake_mode": str(meta.get("awake_mode") or ""),
            "program_peer": str(meta.get("program_peer") or ""),
            "state_path": str(path),
        }

    if extra_roots is None:
        _PROJECT_META_CACHE = (now, found)
    return found
