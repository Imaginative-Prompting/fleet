"""Cross-CLI session discovery, messaging, turn interrupts, and chat transcript reader."""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import socket
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from .audit import (
    analyze_claude_transcript,
    classify_session_state,
    collect_bg_procs,
    snapshot_listening_ports,
    snapshot_processes,
)
from .config import (
    CODEX_BIN,
    IM_PROMPTING_ROOT,
    agy_dir_for_account,
    codex_homes,
    codex_subprocess_env,
    get_account,
    get_browser_account,
    get_browser_account_changed_at,
    get_state_dir,
    has_chrome_ext_tag,
    list_claude_config_dirs,
    read_json,
    real_home,
    state_lock,
    write_json_atomic,
)
from .owner import DEFAULT_OWNER_NAME, is_owner_sender, role_name
from .test_fence import (
    assert_socket_allowed,
    is_live_daemon_port_blocked,
    is_path_allowed_in_test,
    is_test_mode,
    profile_root,
)

_TRANSCRIPT_PATH_CACHE: dict[tuple[str, str, str], Path | None] = {}
_ACTIVITY_CACHE: dict[tuple[str, int, int, bool], tuple[str, float | None, dict[str, Any] | None]] = {}
_LAST_GOOD_ACTIVITY: dict[str, str] = {}
_OPEN_CLI_SESS_CACHE: dict[str, Any] = {"key": None, "at": 0.0, "data": {}}
_UUID_RE = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", re.IGNORECASE)


def _codex_home_roots(home: Path | None = None) -> list[str]:
    """Every configured Codex home (as given and as resolved), e.g. ~/.codex and ~/.codex-2."""
    if home is not None:
        bases = [home / ".codex"]
    else:
        try:
            bases = codex_homes()
        except Exception:
            bases = [Path.home() / ".codex"]
    roots: list[str] = []
    for b in bases:
        if not is_path_allowed_in_test(b):
            continue
        for r in (str(b), os.path.realpath(str(b))):
            r = r.rstrip("/")
            if r and r not in roots and is_path_allowed_in_test(r):
                roots.append(r)
    return roots


def _codex_open_path_kind(pstr: str, roots: list[str]) -> str | None:
    """Classify an open-file path of a Codex process as its rollout (`sessions`) or writer `lock`."""
    if not is_path_allowed_in_test(pstr):
        return None
    for r in roots:
        if pstr.startswith(r + "/sessions/"):
            return "sessions"
        if pstr.startswith(r + "/thread-writer-locks/"):
            return "lock"
    if "/.codex/sessions/" in pstr:
        return "sessions"
    if "/.codex/thread-writer-locks/" in pstr:
        return "lock"
    return None


def _find_codex_rollouts(sid: str, home: Path | None = None) -> list[str]:
    """Return rollout files for thread `sid` across all Codex homes (shared `sessions` dirs counted once)."""
    found: set[str] = set()
    seen_dirs: set[str] = set()
    for root in _codex_home_roots(home):
        sess_dir = os.path.join(root, "sessions")
        key = os.path.realpath(sess_dir)
        if key in seen_dirs or not os.path.isdir(sess_dir):
            continue
        seen_dirs.add(key)
        found.update(glob.glob(os.path.join(sess_dir, "*", "*", "*", f"*{sid}*.jsonl")))
    return sorted(found, key=lambda x: os.path.basename(x))


def _resolve_agy_log_file(base_dir: Path, sid: str) -> Path | None:
    logs_dir = base_dir / "brain" / sid / ".system_generated" / "logs"
    for fname in ("transcript_full.jsonl", "transcript.jsonl"):
        cand = logs_dir / fname
        try:
            if cand.exists() and cand.stat().st_size > 0:
                return cand
        except OSError:
            pass
    for fname in ("transcript_full.jsonl", "transcript.jsonl"):
        cand = logs_dir / fname
        if cand.exists():
            return cand
    return None


def _discover_open_cli_sessions(
    pid_specs: list[tuple[str, str, list[int]]],
    *,
    home: Path | None = None,
) -> dict[str, dict[str, str | None]]:
    """Map live AGY and Codex sessions to active conversation IDs & transcript paths via batched lsof."""
    if not pid_specs:
        return {}
    all_pids: list[int] = []
    pid_to_entries: dict[int, list[tuple[str, str]]] = {}
    for entry_key, cli, cand_pids in pid_specs:
        for p in cand_pids:
            try:
                ip = int(p)
            except (TypeError, ValueError):
                continue
            if ip > 0:
                if ip not in pid_to_entries:
                    all_pids.append(ip)
                    pid_to_entries[ip] = []
                pid_to_entries[ip].append((entry_key, cli))
    if not all_pids:
        return {}

    now = time.monotonic()
    cache_key = (str(home or ""), tuple((ek, cli, tuple(pids)) for ek, cli, pids in pid_specs))
    if home is None and _OPEN_CLI_SESS_CACHE["key"] == cache_key and (now - _OPEN_CLI_SESS_CACHE["at"]) < 4.0:
        return dict(_OPEN_CLI_SESS_CACHE["data"])

    try:
        r = subprocess.run(
            ["lsof", "-Fpn", "-p", ",".join(str(p) for p in all_pids)],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    if not r.stdout:
        return {}

    files_by_pid: dict[int, list[str]] = {}
    cur_pid: int | None = None
    for raw_ln in r.stdout.splitlines():
        if not raw_ln:
            continue
        tag, val = raw_ln[0], raw_ln[1:]
        if tag == "p":
            try:
                cur_pid = int(val)
                files_by_pid.setdefault(cur_pid, [])
            except ValueError:
                cur_pid = None
        elif tag == "n" and cur_pid is not None and val:
            files_by_pid[cur_pid].append(val)

    home_dir = home or (profile_root() if is_test_mode() else None) or Path.home()
    out: dict[str, dict[str, str | None]] = {}
    for entry_key, cli, cand_pids in pid_specs:
        paths: list[str] = []
        for p in cand_pids:
            try:
                paths.extend(files_by_pid.get(int(p), []))
            except (TypeError, ValueError):
                pass
        if is_test_mode():
            paths = [pstr for pstr in paths if is_path_allowed_in_test(pstr)]
        if not paths:
            continue

        if cli == "agy":
            sid: str | None = None
            tpath: Path | None = None
            brain_cands: list[tuple[Path, str]] = []
            for pstr in paths:
                if ("/antigravity-cli/presence/" in pstr or "/antigravity/presence/" in pstr) and pstr.endswith(".lock"):
                    pobj = Path(pstr)
                    sid = pobj.stem
                    base = pobj.parent.parent
                    tpath = _resolve_agy_log_file(base, sid)
                    break
                m_br = re.search(r"(/.gemini/antigravity(?:-cli)?)/brain/([0-9a-f-]{32,36})(?:/|$)", pstr, re.IGNORECASE)
                if m_br:
                    rel = m_br.group(1).lstrip("/")
                    brain_cands.append((home_dir / rel if home is not None else Path(pstr[: m_br.end(1)]), m_br.group(2)))
            if sid is None and brain_cands:
                best: tuple[float, int, str, Path] | None = None
                seen_br: set[tuple[Path, str]] = set()
                for base, csid in brain_cands:
                    if (base, csid) in seen_br:
                        continue
                    seen_br.add((base, csid))
                    cand = _resolve_agy_log_file(base, csid)
                    if cand:
                        try:
                            st = cand.stat()
                            score = (float(st.st_mtime), int(st.st_size), csid, cand)
                            if best is None or score[:2] > best[:2]:
                                best = score
                        except OSError:
                            pass
                    elif not sid:
                        sid = csid
                if best is not None:
                    sid, tpath = best[2], best[3]
            if sid or tpath:
                out[entry_key] = {
                    "session_id": sid,
                    "transcript_path": str(tpath) if tpath else None,
                }
        elif cli == "codex":
            sid = None
            tpath_str: str | None = None
            codex_roots = _codex_home_roots(home)
            for pstr in paths:
                kind = _codex_open_path_kind(pstr, codex_roots)
                if kind == "sessions" and pstr.endswith(".jsonl") and os.path.exists(pstr):
                    tpath_str = pstr
                    um = _UUID_RE.findall(Path(pstr).name)
                    if um:
                        sid = um[-1]
                elif kind == "lock" and pstr.endswith(".lock"):
                    stem = Path(pstr).stem
                    if _UUID_RE.fullmatch(stem):
                        sid = stem
            if sid and not tpath_str:
                files = _find_codex_rollouts(sid, home)
                if files:
                    tpath_str = files[-1]
            if sid or tpath_str:
                out[entry_key] = {
                    "session_id": sid,
                    "transcript_path": tpath_str,
                }

    if home is None:
        if len(_OPEN_CLI_SESS_CACHE) > 3:
            _OPEN_CLI_SESS_CACHE.clear()
        _OPEN_CLI_SESS_CACHE["key"] = cache_key
        _OPEN_CLI_SESS_CACHE["at"] = now
        _OPEN_CLI_SESS_CACHE["data"] = dict(out)
    return out


def _clean_agy_user_content(raw: str) -> str:
    txt = str(raw or "")
    m = re.search(r"<USER_REQUEST>\s*([\s\S]*?)\s*</USER_REQUEST>", txt)
    if m:
        return m.group(1).strip()
    for tag in ("ADDITIONAL_METADATA", "USER_SETTINGS_CHANGE", "CONTEXT_SUMMARY", "SYSTEM_MESSAGE", "ENVIRONMENT"):
        txt = re.sub(rf"<{tag}>[\s\S]*?</{tag}>", "", txt)
    return txt.strip()


def _is_codex_boilerplate_user(text: str) -> bool:
    s = (text or "").lstrip()
    return s.startswith(
        (
            "# AGENTS.md instructions",
            "<INSTRUCTIONS>",
            "<environment_context>",
            "<permissions instructions>",
            "<collaboration_mode>",
            "<user_instructions>",
            "<external_codex_apps_open_page>",
            "<turn_aborted>",
        )
    )


def _pid_alive(pid: Any) -> bool:
    try:
        p = int(pid)
        if p <= 0:
            return False
        os.kill(p, 0)
        return True
    except (OSError, ValueError, TypeError):
        return False


def _sock_call(sock_path: str | Path, payload: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    assert_socket_allowed(sock_path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(sock_path))
        s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        chunks = []
        while True:
            data = s.recv(65536)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        raw = b"".join(chunks).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        return json.loads(raw) if raw else {"ok": False, "error": "empty reply"}
    finally:
        s.close()


def _claude_peer_token(session_dir: Path, pid: int, sock_path: str) -> str | None:
    digest = hashlib.sha256(sock_path.lower().encode("utf-8")).hexdigest()
    key_file = session_dir / f"{pid}.{digest}.key"
    data = read_json(key_file, {})
    if isinstance(data, dict) and data.get("peerToken"):
        return str(data["peerToken"])
    # Fallback scan for <pid>.*.key
    for p in session_dir.glob(f"{pid}.*.key"):
        d = read_json(p, {})
        if isinstance(d, dict) and d.get("peerToken"):
            return str(d["peerToken"])
    return None


def _find_claude_uds_for_pid(pid: int) -> tuple[str, str, str] | None:
    """Locate (messagingSocketPath, session_dir, session_id) for a live Claude Code PID."""
    for _, cfg_dir in list_claude_config_dirs():
        sdir = cfg_dir / "sessions"
        f = sdir / f"{pid}.json"
        if not f.is_file():
            continue
        d = read_json(f)
        if isinstance(d, dict) and d.get("messagingSocketPath"):
            sock = str(d["messagingSocketPath"])
            if not is_path_allowed_in_test(sock):
                continue
            return sock, str(sdir), str(d.get("sessionId") or "")
    return None


def _resolve_claude_uds(sess: dict[str, Any]) -> tuple[str, str, str] | None:
    """Return (uds_sock_path, peer_token, session_id) for a Claude Code session, or None if unavailable."""
    if sess.get("cli") != "claude":
        return None
    cpid = sess.get("child_pid")
    uds_sock = sess.get("messaging_socket_path")
    sdir = sess.get("session_dir")
    sid = str(sess.get("session_id") or "")
    if (not uds_sock or not sdir) and cpid:
        found = _find_claude_uds_for_pid(int(cpid))
        if found:
            uds_sock, sdir, found_sid = found
            if not sid:
                sid = found_sid
    if not uds_sock or not sdir or not cpid or not os.path.exists(str(uds_sock)):
        return None
    token = _claude_peer_token(Path(str(sdir)), int(cpid), str(uds_sock))
    if not token:
        return None
    return str(uds_sock), token, sid


def _is_remote_or_human_protected(sess: dict[str, Any]) -> bool:
    """True for chief-of-staff and any Claude session with an active Remote Control client."""
    name = str(sess.get("name") or "").strip().lower()
    if name == role_name("supervisor").lower():
        return True
    if sess.get("bridge_session_id"):
        return True
    if sess.get("cli") == "claude" and bool(sess.get("remote_control")):
        return True
    return False


def _send_claude_uds(
    sock_path: str,
    peer_token: str,
    session_id: str,
    content: str,
    sender: str,
    priority: str = "now",
) -> dict[str, Any]:
    assert_socket_allowed(sock_path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(4.0)
    try:
        s.connect(sock_path)
        auth_frame = json.dumps({"type": "auth", "token": peer_token}) + "\n"
        msg_frame = json.dumps(
            {
                "msgV": 1,
                "type": "user",
                "msg_id": str(uuid.uuid4()),
                "from": f"fleet:{sender}",
                "session_id": session_id,
                "priority": priority,
                "message": {"role": "user", "content": content},
                "file_attachments": [],
            }
        ) + "\n"
        s.sendall((auth_frame + msg_frame).encode("utf-8"))
        try:
            s.settimeout(0.8)
            reply = s.recv(4096).decode("utf-8", errors="replace").strip()
        except socket.timeout:
            reply = ""
        return {"ok": True, "delivered_via": "claude-uds", "reply": reply}
    finally:
        s.close()


def _discover_claude_sessions() -> list[dict[str, Any]]:
    if os.environ.get("FLEET_ISOLATED") == "1" or os.environ.get("FLEET_DISABLE_LIVE_DISCOVERY") == "1":
        return []
    out: list[dict[str, Any]] = []
    for account_id, cfg_dir in list_claude_config_dirs():
        if not is_path_allowed_in_test(cfg_dir):
            continue
        sdir = cfg_dir / "sessions"
        if not sdir.is_dir():
            continue
        for f in sorted(sdir.glob("*.json")):
            d = read_json(f)
            if not isinstance(d, dict):
                continue
            pid = d.get("pid")
            if not _pid_alive(pid):
                continue
            uds_sock = d.get("messagingSocketPath")
            if uds_sock and not is_path_allowed_in_test(uds_sock):
                uds_sock = None
            out.append(
                {
                    "pid": int(pid),
                    "session_id": d.get("sessionId"),
                    "name": d.get("name") or f"claude-{pid}",
                    "cwd": d.get("cwd") or "",
                    "cli": "claude",
                    "account": account_id,
                    "config_dir": str(cfg_dir),
                    "session_dir": str(sdir),
                    "status": d.get("status") or "idle",
                    "messaging_socket_path": uds_sock,
                    "bridge_session_id": d.get("bridgeSessionId"),
                    "started_at": (d.get("startedAt") or 0) / 1000.0 if d.get("startedAt") else None,
                    "updated_at": (d.get("updatedAt") or 0) / 1000.0 if d.get("updatedAt") else None,
                }
            )
    return out


def _child_pids_map() -> dict[int, list[int]]:
    """Map ppid -> [child pids] once via ps for matching Fleet PTY hosts with child CLIs."""
    mapping: dict[int, list[int]] = {}
    try:
        r = subprocess.run(["ps", "-eo", "pid=,ppid="], capture_output=True, text=True, timeout=2)
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2:
                try:
                    pid, ppid = int(parts[0]), int(parts[1])
                    mapping.setdefault(ppid, []).append(pid)
                except ValueError:
                    continue
    except Exception:
        pass
    return mapping


def _project_label(cwd: str) -> str:
    """Return a compact, human-scannable workspace/project name from a full path."""
    c = (cwd or "").strip()
    if not c:
        return "~"
    p = Path(c)
    root = IM_PROMPTING_ROOT
    try:
        rel = p.relative_to(root)
        parts = rel.parts
        if parts:
            # Show e.g. 'my-app' or 'my-app/lanes/client' when inside a lane
            if len(parts) >= 3 and parts[1] == "lanes":
                return f"{parts[0]}/{parts[2]}"
            return parts[0]
        return root.name
    except ValueError:
        pass
    home = Path.home()
    if p == home:
        return "~"
    return p.name or c


_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_PTY_NOISE_RE = re.compile(
    r"(?:"
    r"[✳✶✻✽✢⏺·]{3,}"
    r"|running\s*(?:Pre|Post)ToolUse\s*h?o?o?k"
    r"|PreToolUse\s*h?o?o?k|PostToolUse\s*h?o?o?k"
    r"|↓\s*[\d.,]+k?\s*tokens?"
    r"|thought\s+for\s+\d+s"
    r"|Press\s+Esc\s+to\s+interrupt"
    r"|\b\d+/\d+\s*·\s*\d+m\s*\d+s"
    r")",
    re.IGNORECASE,
)
_BOILERPLATE_LINE_RE = re.compile(
    r"^(?:"
    r"Tools:\s*"
    r"|You\s+are\s+[\w.-]+,\s+(?:opened|launched|started)\s+by\b"
    r"|Read\s+/(?:Users|tmp|var|private)/"
    r"|\[(?:Fleet\b|Message\s+from\b|Brief\s+brief-)"
    r"|Another\s+(?:Claude|Codex|AGY)\s+session\s+sent\s+a\s+message"
    r"|Standing\s+Fleet\s+rules"
    r"|A\s+cancelled\s+tool\s+call\s+followed\s+by\s+a\s+Fleet\s+message"
    r"|If\s+you(?:'|’)re\s+blocked\s*\("
    r"|#+\s*AGENTS\.md\s+instructions"
    r"|<(?:USER_REQUEST|SYSTEM_MESSAGE|INSTRUCTIONS|environment_context|permissions|collaboration_mode|user_instructions|turn_aborted|pasted_content)\b"
    r")",
    re.IGNORECASE,
)
_PRIVATE_URL_RE = re.compile(r"https?://(?:[^\s/)]*\.ts\.net|100\.\d+\.\d+\.\d+)(?::\d+)?[^\s)]*", re.IGNORECASE)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_TAIL_SCAN_WINDOWS = (131_072, 1_048_576, 4_194_304, 16_777_216)


def _truncate_snippet(text: str, limit: int = 120) -> str:
    s = str(text or "")
    s = re.sub(r"</?pasted_content\b[^>]*>", " ", s)
    s = re.sub(r"\[([^\]]+)\]\((?:file://|/)[^)]+\)", r"\1", s)
    clean = re.sub(r"\s+", " ", s.strip())
    if len(clean) <= limit:
        return clean
    return clean[: limit - 1].rstrip() + "…"


def _clean_activity_line(text: Any, limit: int = 120) -> str:
    """Turn a raw transcript turn or status line into one clean, private-safe plain-English line.

    Returns empty string for raw tool calls, pasted brief boilerplate, incoming peer messages,
    and garbled PTY spinner / hook-timer output. Preserves genuine CLI error/auth/limit lines.
    """
    raw = _ANSI_RE.sub("", str(text or ""))
    raw = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", raw)
    raw = re.sub(r"</?pasted_content\b[^>]*>", " ", raw)
    raw = raw.strip()
    if not raw:
        return ""
    if _PTY_NOISE_RE.search(raw):
        return ""
    if _BOILERPLATE_LINE_RE.match(raw):
        return ""

    # Pick the first meaningful paragraph/line before tables, code fences, or secondary headings.
    # If the opening line ends with ':' or is a short title/link (<30 chars), pull the next line too.
    chosen_parts: list[str] = []
    crossed_blank = False
    for raw_ln in raw.splitlines():
        ln = raw_ln.strip()
        if not ln:
            if chosen_parts:
                so_far = _MD_LINK_RE.sub(r"\1", " ".join(chosen_parts))
                if not crossed_blank and (so_far.endswith(":") or len(so_far) < 30):
                    crossed_blank = True
                    continue
                break
            continue
        if ln.startswith("```") or ln.startswith("|") or re.fullmatch(r"[-*_]{3,}", ln):
            if chosen_parts:
                break
            continue
        if re.match(r"^#{2,6}\s+", ln) and chosen_parts:
            break
        if _PTY_NOISE_RE.search(ln) or _BOILERPLATE_LINE_RE.match(ln):
            if chosen_parts:
                break
            return ""
        # Strip leading markdown heading / bullet prefixes
        ln = re.sub(r"^#+\s+", "", ln)
        ln = re.sub(r"^[-*•]\s+", "", ln)
        chosen_parts.append(ln)
        if crossed_blank or sum(len(p) for p in chosen_parts) >= limit + 40:
            break

    if not chosen_parts:
        return ""
    s = " ".join(chosen_parts)

    # Cut inline markdown tables or inline secondary headings (e.g. "Done. | Col | ..." or "Done. ### Receipts")
    s = re.split(r"\s+\|\s+[^|]+\s+\|", s, maxsplit=1)[0]
    s = re.split(r"\s+#{2,6}\s+", s, maxsplit=1)[0]

    # Unwrap markdown links [label](url) -> label (also drops embedded tailnet/file URLs)
    s = _MD_LINK_RE.sub(r"\1", s)
    # Remove any bare private tailnet or 100.x URLs
    s = _PRIVATE_URL_RE.sub("", s)
    # Strip markdown emphasis & inline code ticks
    s = re.sub(r"\*\*([^*]+)\*\*", r"\1", s)
    s = re.sub(r"__([^_]+)__", r"\1", s)
    s = s.replace("`", "")
    # Collapse whitespace
    s = re.sub(r"\s+", " ", s).strip()
    if s.endswith(":") and len(s) < limit:
        s = s.rstrip(":").strip()
    if not s or _BOILERPLATE_LINE_RE.match(s) or _PTY_NOISE_RE.search(s):
        return ""
    if len(s) <= limit:
        return s
    # Truncate cleanly at a word boundary when possible
    cut = s[: limit - 1]
    if " " in cut and len(cut.rsplit(" ", 1)[0]) >= limit // 2:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:-") + "…"


def activity_summary(text: Any, limit: int = 120) -> str:
    """Public helper returning a clean plain-English 1-line activity summary (never tool dumps/boilerplate)."""
    return _clean_activity_line(text, limit=limit)


def _fallback_activity_line(sess: dict[str, Any], fallback_line: str = "") -> str:
    """Honest plain-English fallback when no transcript text is available yet."""
    cleaned_fb = _clean_activity_line(fallback_line)
    if cleaned_fb:
        # Only trust PTY fallback lines if they look like real readable text/errors (not short/fragmented UI chrome)
        if len(cleaned_fb) >= 8 and not cleaned_fb.startswith(("❯", ">", "$", "%", "─", "━", "╭", "╰")):
            return cleaned_fb
    st = str(sess.get("state") or "").lower()
    if st == "starting":
        return "Starting up"
    if st in ("working", "busy"):
        return "Working on initial task"
    return "Ready"


def _read_tail_bytes(path: Path, size: int, window: int) -> bytes:
    with open(path, "rb") as f:
        if size > window:
            f.seek(size - window)
            f.readline()
        return f.read(window)


def _extract_agy_active_step(tool_calls: Any) -> str:
    """Return the active `in_progress` step title from an AGY `update_steps` tool call, if any."""
    if not isinstance(tool_calls, list):
        return ""
    for tc in reversed(tool_calls):
        if not isinstance(tc, dict) or tc.get("name") != "update_steps":
            continue
        args = tc.get("args") if tc.get("args") is not None else tc.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = None
        if not isinstance(args, dict):
            continue
        steps = args.get("steps")
        if not isinstance(steps, list):
            continue
        in_prog = [
            str(s.get("title") or "").strip()
            for s in steps
            if isinstance(s, dict) and s.get("status") == "in_progress" and str(s.get("title") or "").strip()
        ]
        if in_prog:
            return _clean_activity_line("; ".join(in_prog))
    return ""


def _extract_claude_active_todo(content: Any) -> str:
    """Return the active `in_progress` task from Claude TodoWrite / TaskUpdate tool calls, if any."""
    if not isinstance(content, list):
        return ""
    for block in reversed(content):
        if not isinstance(block, dict) or block.get("type") != "tool_use":
            continue
        bname = block.get("name")
        inp = block.get("input")
        if not isinstance(inp, dict):
            continue
        if bname == "TodoWrite":
            todos = inp.get("todos")
            if isinstance(todos, list):
                for td in todos:
                    if isinstance(td, dict) and td.get("status") == "in_progress":
                        cand = _clean_activity_line(td.get("activeForm") or td.get("content") or "")
                        if cand:
                            return cand
        elif bname == "TaskUpdate" and inp.get("status") == "in_progress":
            cand = _clean_activity_line(inp.get("activeForm") or inp.get("subject") or "")
            if cand:
                return cand
    return ""


def _remember_activity(tpath: Path, line: str) -> None:
    if line:
        if len(_LAST_GOOD_ACTIVITY) > 512:
            _LAST_GOOD_ACTIVITY.clear()
        _LAST_GOOD_ACTIVITY[str(tpath)] = line


def _extract_pending_question(content: Any, answered_ids: set[str]) -> dict[str, Any] | None:
    if not isinstance(content, list):
        return None
    for block in content:
        if not isinstance(block, dict) or block.get("type") != "tool_use":
            continue
        bid = str(block.get("id") or "")
        if bid and bid in answered_ids:
            continue
        bname = block.get("name")
        if bname == "AskUserQuestion":
            inp = block.get("input") or {}
            qs = []
            for q in (inp.get("questions") or [])[:4]:
                if not isinstance(q, dict):
                    continue
                opts = [
                    {
                        "label": str(o.get("label") or ""),
                        "description": str(o.get("description") or ""),
                    }
                    for o in (q.get("options") or [])[:6]
                    if isinstance(o, dict) and o.get("label")
                ]
                qs.append(
                    {
                        "question": str(q.get("question") or ""),
                        "header": str(q.get("header") or ""),
                        "multiSelect": bool(q.get("multiSelect", False)),
                        "options": opts,
                    }
                )
            if qs:
                return {"tool": "AskUserQuestion", "id": bid, "questions": qs}
        elif bname == "ExitPlanMode":
            return {
                "tool": "ExitPlanMode",
                "id": bid,
                "questions": [
                    {
                        "question": "Plan ready for review & execution",
                        "header": "Plan",
                        "multiSelect": False,
                        "options": [{"label": "Approve plan", "description": "Proceed with the proposed plan"}],
                    }
                ],
            }
    return None


def _collect_tool_results_and_text(content: Any, answered_ids: set[str]) -> bool:
    """Record answered tool_use_ids and return True if the user message has real text."""
    if isinstance(content, str):
        return bool(content.strip())
    if not isinstance(content, list):
        return False
    has_text = False
    for block in content:
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype == "tool_result" and block.get("tool_use_id"):
            answered_ids.add(str(block["tool_use_id"]))
        elif btype == "text" and isinstance(block.get("text"), str) and block["text"].strip():
            has_text = True
    return has_text


def _session_activity_summary(
    sess: dict[str, Any], fallback_line: str = ""
) -> tuple[str, float | None, dict[str, Any] | None]:
    """Return (plain_english_activity_line, transcript_mtime, pending_question) with mtime+size caching.

    Always produces one honest plain-English line describing what the session last said it is doing
    or its active checklist step — never raw tool calls (`Tools: ...`), pasted brief boilerplate,
    incoming peer messages, or garbled PTY spinner output.
    """
    cli = sess.get("cli")
    is_working = str(sess.get("state") or "").lower() in ("working", "busy")

    if cli == "claude":
        tpath = _claude_transcript_path(sess)
        if tpath and tpath.exists():
            try:
                st = tpath.stat()
                key = (str(tpath), int(st.st_mtime_ns), int(st.st_size), is_working)
                cached = _ACTIVITY_CACHE.get(key)
                if cached is not None:
                    return cached
                size = st.st_size
                snippet = ""
                thinking_fallback = ""
                todo_line = ""
                pending_q: dict[str, Any] | None = None

                # Window 0 extracts pending_question accurately; larger windows recover spoken text past big tool outputs.
                for w_idx, win in enumerate(_TAIL_SCAN_WINDOWS):
                    if w_idx > 0 and size <= _TAIL_SCAN_WINDOWS[w_idx - 1]:
                        break
                    raw_bytes = _read_tail_bytes(tpath, size, win)
                    answered_ids: set[str] = set()
                    saw_newer_turn = False
                    for raw_ln in reversed(raw_bytes.splitlines()):
                        if b'"assistant"' not in raw_ln and (w_idx > 0 or b'"user"' not in raw_ln):
                            continue
                        try:
                            d = json.loads(raw_ln)
                        except ValueError:
                            continue
                        t = d.get("type")
                        if t == "user":
                            if w_idx == 0:
                                msg = d.get("message") or {}
                                has_user_text = _collect_tool_results_and_text(msg.get("content"), answered_ids)
                                if has_user_text:
                                    saw_newer_turn = True
                            continue
                        if t != "assistant":
                            continue
                        msg = d.get("message") or {}
                        content = msg.get("content")
                        if w_idx == 0 and pending_q is None and not saw_newer_turn:
                            pq = _extract_pending_question(content, answered_ids)
                            if pq is not None:
                                pending_q = pq
                        text, tools, _, thinking = _extract_claude_turn(content)
                        if is_working and not todo_line and not snippet:
                            td_c = _extract_claude_active_todo(content)
                            if td_c:
                                todo_line = td_c
                        if not snippet and text:
                            cand = _clean_activity_line(text)
                            if cand:
                                snippet = cand
                        if not thinking_fallback and thinking:
                            cand_th = _clean_activity_line(thinking)
                            if cand_th:
                                thinking_fallback = cand_th
                        if w_idx == 0 and (text or (tools and "AskUserQuestion" not in tools and "ExitPlanMode" not in tools)):
                            saw_newer_turn = True
                        if snippet and (w_idx > 0 or saw_newer_turn):
                            break
                    if snippet or (is_working and todo_line):
                        break

                chosen = (todo_line if (is_working and todo_line and not snippet) else snippet) or todo_line or thinking_fallback
                if chosen:
                    _remember_activity(tpath, chosen)
                elif pending_q:
                    q0 = (pending_q.get("questions") or [{}])[0].get("question") or "Waiting on your answer"
                    chosen = _clean_activity_line(f"Question: {q0}") or "Waiting on your answer"
                else:
                    chosen = _LAST_GOOD_ACTIVITY.get(str(tpath)) or _fallback_activity_line(sess, fallback_line)

                val = (chosen, float(st.st_mtime), pending_q)
                if len(_ACTIVITY_CACHE) > 256:
                    _ACTIVITY_CACHE.clear()
                _ACTIVITY_CACHE[key] = val
                return val
            except OSError:
                pass
    elif cli == "agy":
        tpath = _agy_transcript_path(sess)
        if tpath and tpath.exists():
            try:
                st = tpath.stat()
                key = (str(tpath), int(st.st_mtime_ns), int(st.st_size), is_working)
                cached = _ACTIVITY_CACHE.get(key)
                if cached is not None:
                    return cached
                size = st.st_size
                snippet = ""
                step_line = ""
                thinking_fallback = ""
                pending_q = None

                for w_idx, win in enumerate(_TAIL_SCAN_WINDOWS):
                    if w_idx > 0 and size <= _TAIL_SCAN_WINDOWS[w_idx - 1]:
                        break
                    raw_bytes = _read_tail_bytes(tpath, size, win)
                    saw_newer_turn = False
                    for raw_ln in reversed(raw_bytes.splitlines()):
                        if b'"PLANNER_RESPONSE"' not in raw_ln and (w_idx > 0 or b'"USER_INPUT"' not in raw_ln):
                            continue
                        try:
                            d = json.loads(raw_ln)
                        except ValueError:
                            continue
                        tp = d.get("type")
                        if tp == "USER_INPUT":
                            if w_idx == 0:
                                utxt = _clean_agy_user_content(d.get("content") or "")
                                if utxt:
                                    saw_newer_turn = True
                            continue
                        if tp != "PLANNER_RESPONSE":
                            continue
                        content = str(d.get("content") or "").strip()
                        thinking = str(d.get("thinking") or "").strip()
                        tcs = d.get("tool_calls") or []
                        non_q_tool = False
                        for tc in tcs:
                            if not isinstance(tc, dict) or not tc.get("name"):
                                continue
                            tname = str(tc["name"])
                            targs = tc.get("args") if tc.get("args") is not None else tc.get("arguments")
                            if tname not in ("ask_question", "AskUserQuestion"):
                                non_q_tool = True
                            elif w_idx == 0 and pending_q is None and not saw_newer_turn and isinstance(targs, dict):
                                qs = targs.get("questions") or []
                                if isinstance(qs, list) and qs:
                                    norm_qs = [
                                        {
                                            "question": q.get("question") or "",
                                            "header": q.get("header") or "",
                                            "options": [
                                                {"label": str(o)} if isinstance(o, str) else o
                                                for o in (q.get("options") or [])
                                            ],
                                        }
                                        for q in qs
                                        if isinstance(q, dict)
                                    ]
                                    if norm_qs:
                                        pending_q = {
                                            "tool": tname,
                                            "id": str(d.get("step_index") or ""),
                                            "questions": norm_qs,
                                        }
                        # Prefer whichever is NEWER when working: an `in_progress` update_steps title or spoken content.
                        if not snippet and not step_line:
                            if content:
                                cand = _clean_activity_line(content)
                                if cand:
                                    snippet = cand
                            if not snippet and is_working:
                                st_title = _extract_agy_active_step(tcs)
                                if st_title:
                                    step_line = st_title
                        elif not snippet and content:
                            cand = _clean_activity_line(content)
                            if cand:
                                snippet = cand
                        if not thinking_fallback and thinking:
                            cand_th = _clean_activity_line(thinking)
                            if cand_th:
                                thinking_fallback = cand_th
                        if w_idx == 0 and (content or non_q_tool):
                            saw_newer_turn = True
                        if (snippet or step_line) and (w_idx > 0 or saw_newer_turn):
                            break
                    if snippet or step_line:
                        break

                chosen = (step_line if (is_working and step_line) else "") or snippet or step_line or thinking_fallback
                if chosen:
                    _remember_activity(tpath, chosen)
                elif pending_q:
                    q0 = (pending_q.get("questions") or [{}])[0].get("question") or "Waiting on your answer"
                    chosen = _clean_activity_line(f"Question: {q0}") or "Waiting on your answer"
                else:
                    chosen = _LAST_GOOD_ACTIVITY.get(str(tpath)) or _fallback_activity_line(sess, fallback_line)

                val = (chosen, float(st.st_mtime), pending_q)
                if len(_ACTIVITY_CACHE) > 256:
                    _ACTIVITY_CACHE.clear()
                _ACTIVITY_CACHE[key] = val
                return val
            except OSError:
                pass
    elif cli == "codex":
        tpath = _codex_transcript_path(sess)
        if tpath and tpath.exists():
            try:
                st = tpath.stat()
                key = (str(tpath), int(st.st_mtime_ns), int(st.st_size), is_working)
                cached = _ACTIVITY_CACHE.get(key)
                if cached is not None:
                    return cached
                size = st.st_size
                snippet = ""
                reasoning_fallback = ""

                for w_idx, win in enumerate(_TAIL_SCAN_WINDOWS):
                    if w_idx > 0 and size <= _TAIL_SCAN_WINDOWS[w_idx - 1]:
                        break
                    raw_bytes = _read_tail_bytes(tpath, size, win)
                    for raw_ln in reversed(raw_bytes.splitlines()):
                        if (
                            b'"assistant"' not in raw_ln
                            and b'"agent_message"' not in raw_ln
                            and b'"reasoning"' not in raw_ln
                            and b'"agent_reasoning"' not in raw_ln
                        ):
                            continue
                        try:
                            d = json.loads(raw_ln)
                        except ValueError:
                            continue
                        dt = d.get("type")
                        pl = d.get("payload") or {}
                        if dt == "response_item":
                            pt = pl.get("type")
                            if pt == "message" and pl.get("role") == "assistant":
                                parts = [
                                    c.get("text", "")
                                    for c in (pl.get("content") or [])
                                    if isinstance(c, dict) and isinstance(c.get("text"), str)
                                ]
                                txt = "\n".join(x.strip() for x in parts if x.strip())
                                cand = _clean_activity_line(txt)
                                if cand:
                                    snippet = cand
                                    break
                            elif pt == "reasoning" and not reasoning_fallback:
                                sum_parts = [
                                    str(item.get("text") or "").strip()
                                    for item in (pl.get("summary") or [])
                                    if isinstance(item, dict) and str(item.get("text") or "").strip()
                                ]
                                cand_r = _clean_activity_line("\n".join(sum_parts))
                                if cand_r:
                                    reasoning_fallback = cand_r
                        elif dt == "event_msg":
                            pt = pl.get("type")
                            if pt == "agent_message":
                                cand = _clean_activity_line(pl.get("message") or pl.get("text") or "")
                                if cand:
                                    snippet = cand
                                    break
                            elif pt == "agent_reasoning" and not reasoning_fallback:
                                cand_r = _clean_activity_line(pl.get("text") or pl.get("message") or "")
                                if cand_r:
                                    reasoning_fallback = cand_r
                    if snippet:
                        break

                chosen = snippet or reasoning_fallback
                if chosen:
                    _remember_activity(tpath, chosen)
                else:
                    chosen = _LAST_GOOD_ACTIVITY.get(str(tpath)) or _fallback_activity_line(sess, fallback_line)

                val = (chosen, float(st.st_mtime), None)
                if len(_ACTIVITY_CACHE) > 256:
                    _ACTIVITY_CACHE.clear()
                _ACTIVITY_CACHE[key] = val
                return val
            except OSError:
                pass
    return _fallback_activity_line(sess, fallback_line), None, None


def _is_director_name(name: str, role: str | None = None) -> bool:
    if role == "director":
        return True
    low = (name or "").lower()
    return "director" in low or low == "lead" or low.endswith("-lead")


def _backfill_manifest_sessions(live_sessions: list[dict[str, Any]]) -> None:
    """Atomically backfill live native session_ids and active metadata into `~/.ip-fleet/manifest.json`."""
    sd = get_state_dir()
    manifest_file = sd / "manifest.json"
    by_name = {
        str(s["name"]): s
        for s in live_sessions
        if s.get("managed") and s.get("name")
    }
    if not by_name:
        return
    try:
        cur_m = read_json(manifest_file, {"sessions": []}) or {"sessions": []}
        entries = cur_m.get("sessions") if isinstance(cur_m, dict) else None
        if not isinstance(entries, list):
            return
        needs_write = False
        for e in entries:
            if not isinstance(e, dict):
                continue
            live = by_name.get(str(e.get("name") or ""))
            if not live:
                continue
            sid = live.get("session_id")
            if sid and e.get("session_id") != sid:
                needs_write = True
                break
            if e.get("status") != "active":
                needs_write = True
                break
            if live.get("project") and e.get("project") != live.get("project"):
                needs_write = True
                break
        if not needs_write:
            return
        with state_lock("manifest"):
            m = read_json(manifest_file, {"sessions": []}) or {"sessions": []}
            sessions_list = m.get("sessions") or []
            changed = False
            now = time.time()
            for e in sessions_list:
                if not isinstance(e, dict):
                    continue
                live = by_name.get(str(e.get("name") or ""))
                if not live:
                    continue
                sid = live.get("session_id")
                if sid and e.get("session_id") != sid:
                    e["session_id"] = sid
                    changed = True
                if e.get("status") != "active":
                    e["status"] = "active"
                    e["parked_at"] = None
                    changed = True
                if live.get("project") and e.get("project") != live.get("project"):
                    e["project"] = live["project"]
                    changed = True
                if changed:
                    e["last_seen_at"] = now
            if changed:
                m["sessions"] = sessions_list
                m["saved"] = time.strftime("%Y-%m-%d %H:%M")
                write_json_atomic(manifest_file, m, mode=0o600)
    except OSError:
        pass


def list_sessions() -> list[dict[str, Any]]:
    """List all live Fleet-managed tabs AND existing unwrapped Claude peer sessions."""
    from .pins import seat_no_auto_relaunch as _seat_no_auto_relaunch

    sd = get_state_dir()
    fleet_dir = sd / "sessions"
    manifest = read_json(sd / "manifest.json", {}) or {}
    manifest_by_name = {
        str(e.get("name")): e
        for e in (manifest.get("sessions") or [])
        if isinstance(e, dict) and e.get("name")
    }

    claude_peers = _discover_claude_sessions()
    claude_by_pid = {c["pid"]: c for c in claude_peers}
    claude_by_name = {str(c["name"]).lower(): c for c in claude_peers}
    browser_acc = get_browser_account()
    browser_changed_at = get_browser_account_changed_at()

    def _chrome_ext_fields(cli_v: str, acc_v: str | None, tags_v: list[str], started_v: Any) -> dict[str, bool]:
        needs_chrome = has_chrome_ext_tag(tags_v)
        on_browser = bool(cli_v == "claude" and browser_acc and acc_v == browser_acc)
        try:
            st_ts = float(started_v) if started_v is not None else 0.0
        except (TypeError, ValueError):
            st_ts = 0.0
        needs_restart = bool(on_browser and browser_changed_at is not None and st_ts < browser_changed_at)
        return {
            "needs_chrome_ext": needs_chrome,
            "can_drive_chrome": bool(on_browser and not needs_restart),
            "chrome_needs_restart": needs_restart,
        }

    managed: list[dict[str, Any]] = []
    matched_claude_pids: set[int] = set()

    live_entries: list[tuple[Path, dict[str, Any]]] = []
    if fleet_dir.is_dir():
        for f in sorted(fleet_dir.glob("*.json")):
            d = read_json(f)
            if not isinstance(d, dict):
                continue
            host_pid = d.get("host_pid")
            sock_path = d.get("sock_path")
            if not _pid_alive(host_pid) or not sock_path or not os.path.exists(sock_path):
                continue
            if not is_path_allowed_in_test(sock_path):
                continue
            live_entries.append((f, d))

    if live_entries or claude_peers:
        procs, p_children = snapshot_processes()
        ports_by_pid = snapshot_listening_ports()
    else:
        procs, p_children = {}, {}
        ports_by_pid = {}

    open_cli_specs: list[tuple[str, str, list[int]]] = []
    for f, d in live_entries:
        cli_val = str(d.get("cli") or "claude")
        if cli_val in ("agy", "codex") and d.get("child_pid"):
            try:
                cpid = int(d["child_pid"])
                open_cli_specs.append((f.stem, cli_val, [cpid] + p_children.get(cpid, [])))
            except (TypeError, ValueError):
                pass

    open_cli_map = _discover_open_cli_sessions(open_cli_specs)

    for f, d in live_entries:
            host_pid = d.get("host_pid")
            sock_path = d.get("sock_path")
            live_status = None
            sock_error: str | None = None
            try:
                res = _sock_call(sock_path, {"op": "status"}, timeout=0.8)
                if res.get("ok"):
                    live_status = res
                else:
                    sock_error = str(res.get("error") or "status_not_ok")
            except Exception as exc:
                live_status = None
                sock_error = str(exc)
            sock_ok = live_status is not None

            name = d.get("name") or f.stem
            child_pid = d.get("child_pid")
            cli = str(d.get("cli") or "claude")
            matched_claude = None
            if cli == "claude":
                # Check direct child PID or grandchildren (when wrapped via shell)
                cand_pids = [child_pid] + p_children.get(int(child_pid or 0), [])
                for cpid in cand_pids:
                    if cpid in claude_by_pid:
                        matched_claude = claude_by_pid[cpid]
                        matched_claude_pids.add(int(cpid))
                        break
                if matched_claude is None and name.lower() in claude_by_name:
                    matched_claude = claude_by_name[name.lower()]
                    matched_claude_pids.add(int(matched_claude["pid"]))

            man = manifest_by_name.get(name) or {}
            matched_cli = open_cli_map.get(f.stem) or {}
            pty_state = (live_status or {}).get("state") or d.get("state") or "idle"
            blocked_dialog = (live_status or {}).get("blocked_dialog") or d.get("blocked_dialog")
            pty_busy = pty_state in ("busy", "working")
            root_pid = (matched_claude or {}).get("pid") or child_pid
            bg_procs = collect_bg_procs(root_pid, procs, p_children, ports_by_pid)

            cwd = d.get("cwd") or man.get("cwd") or ""
            session_id = (matched_claude or {}).get("session_id") or matched_cli.get("session_id") or man.get("session_id")
            config_dir = (matched_claude or {}).get("config_dir")
            tinfo: dict[str, Any] = {"turn_active": None, "cron_suspect": False, "cron_reason": None}
            if cli == "claude":
                tpath = _claude_transcript_path({"cli": "claude", "config_dir": config_dir, "cwd": cwd, "session_id": session_id})
                tinfo = analyze_claude_transcript(tpath)

            c_st = (matched_claude or {}).get("status")
            if pty_state == "blocked:dialog" or blocked_dialog:
                state = "blocked:dialog"
            else:
                state = classify_session_state(
                    cli=cli,
                    pty_busy=pty_busy,
                    claude_status=c_st,
                    turn_active=tinfo.get("turn_active"),
                    bg_procs=bg_procs,
                )
            sleep_loops = sum(1 for b in bg_procs if str(b.get("cmd") or "").startswith("sleep "))
            cron_suspect = bool(tinfo.get("cron_suspect") or sleep_loops >= 2)
            cron_reason = tinfo.get("cron_reason") or (f"{sleep_loops} background sleep timers" if sleep_loops >= 2 else None)

            last_out = (live_status or {}).get("last_output_at") or d.get("last_output_at")
            item = {
                "name": name,
                "cli": cli,
                "account": d.get("account"),
                "role": "director" if _is_director_name(name, d.get("role") or man.get("role")) else "worker",
                "cwd": cwd,
                "project": _project_label(cwd),
                "model": man.get("model"),
                "effort": man.get("effort"),
                "state": state,
                "blocked_dialog": blocked_dialog,
                "bg_procs": bg_procs,
                "cron_suspect": cron_suspect,
                "cron_reason": cron_reason,
                "capability_tier": man.get("capability_tier") or "",
                "needs_tags": list(man.get("needs_tags") or []),
                "paused": bool(man.get("paused")),
                "no_auto_relaunch": _seat_no_auto_relaunch(d, manifest_entry=man, name=name)[0],
                **_chrome_ext_fields(cli, d.get("account"), list(man.get("needs_tags") or []), d.get("started_at")),
                "handoff_path": man.get("handoff_path") or "",
                "handoff_from": man.get("handoff_from") if isinstance(man.get("handoff_from"), dict) else None,
                "handoff_to": man.get("handoff_to") if isinstance(man.get("handoff_to"), dict) else None,
                "queue_len": (live_status or {}).get("queue_len", d.get("queue_len", 0)),
                "managed": True,
                "can_interrupt": bool(sock_ok),
                "sock_path": sock_path,
                "sock_ok": sock_ok,
                "sock_error": sock_error,
                "host_pid": host_pid,
                "child_pid": child_pid,
                "tty": (live_status or {}).get("tty") or d.get("tty"),
                "started_at": d.get("started_at"),
                "last_output_at": last_out,
                "session_id": session_id,
                "transcript_path": matched_cli.get("transcript_path"),
                "config_dir": config_dir,
                "session_dir": (matched_claude or {}).get("session_dir"),
                "messaging_socket_path": (matched_claude or {}).get("messaging_socket_path"),
                "bridge_session_id": (matched_claude or {}).get("bridge_session_id"),
                "remote_control": bool((matched_claude or {}).get("bridge_session_id") or man.get("remote_control", True)),
            }
            snippet, tmtime, pending_q = _session_activity_summary(
                item, fallback_line=str((live_status or {}).get("last_line") or "")
            )
            if state == "blocked:dialog" and blocked_dialog:
                snippet = _truncate_snippet(f"Blocked on dialog: {blocked_dialog}")
            item["last_snippet"] = snippet
            item["activity_summary"] = snippet
            item["pending_question"] = pending_q
            cands = [t for t in (tmtime, last_out, d.get("started_at"), (matched_claude or {}).get("updated_at")) if t]
            item["last_active_at"] = max(cands) if cands else None
            managed.append(item)

    # Include unwrapped pre-existing live Claude sessions (like active directors)
    unwrapped: list[dict[str, Any]] = []
    for c in claude_peers:
        if c["pid"] in matched_claude_pids:
            continue
        name = c["name"]
        man = manifest_by_name.get(name) or {}
        bg_procs = collect_bg_procs(c["pid"], procs, p_children, ports_by_pid)
        tpath = _claude_transcript_path({"cli": "claude", "config_dir": c["config_dir"], "cwd": c["cwd"], "session_id": c["session_id"]})
        tinfo = analyze_claude_transcript(tpath)
        st = classify_session_state(
            cli="claude",
            pty_busy=False,
            claude_status=c.get("status") or "idle",
            turn_active=tinfo.get("turn_active"),
            bg_procs=bg_procs,
        )
        sleep_loops = sum(1 for b in bg_procs if str(b.get("cmd") or "").startswith("sleep "))
        cron_suspect = bool(tinfo.get("cron_suspect") or sleep_loops >= 2)
        cron_reason = tinfo.get("cron_reason") or (f"{sleep_loops} background sleep timers" if sleep_loops >= 2 else None)
        item = {
            "name": name,
            "cli": "claude",
            "account": c["account"],
            "role": "director" if _is_director_name(name, man.get("role")) else "worker",
            "cwd": c["cwd"],
            "project": _project_label(c["cwd"]),
            "model": man.get("model"),
            "effort": man.get("effort"),
            "state": st,
            "bg_procs": bg_procs,
            "cron_suspect": cron_suspect,
            "cron_reason": cron_reason,
            "capability_tier": man.get("capability_tier") or "",
            "needs_tags": list(man.get("needs_tags") or []),
            "paused": bool(man.get("paused")),
            "no_auto_relaunch": _seat_no_auto_relaunch(None, manifest_entry=man, name=name)[0],
            **_chrome_ext_fields("claude", c["account"], list(man.get("needs_tags") or []), c.get("started_at")),
            "handoff_path": man.get("handoff_path") or "",
            "handoff_from": man.get("handoff_from") if isinstance(man.get("handoff_from"), dict) else None,
            "handoff_to": man.get("handoff_to") if isinstance(man.get("handoff_to"), dict) else None,
            "queue_len": 0,
            "managed": False,
            "can_interrupt": False,
            "sock_path": None,
            "sock_ok": None,
            "sock_error": None,
            "host_pid": None,
            "child_pid": c["pid"],
            "started_at": c.get("started_at"),
            "last_output_at": c.get("updated_at"),
            "session_id": c.get("session_id"),
            "config_dir": c.get("config_dir"),
            "session_dir": c.get("session_dir"),
            "messaging_socket_path": c.get("messaging_socket_path"),
            "remote_control": bool(c.get("bridge_session_id")),
        }
        snippet, tmtime, pending_q = _session_activity_summary(item)
        item["last_snippet"] = snippet
        item["activity_summary"] = snippet
        item["pending_question"] = pending_q
        cands = [t for t in (tmtime, c.get("updated_at"), c.get("started_at")) if t]
        item["last_active_at"] = max(cands) if cands else None
        unwrapped.append(item)

    all_sessions = managed + unwrapped

    # Merge active "starting" session markers written by `spawn_session` so slow launches under load
    # remain visible as `state: "starting"` from millisecond 0 instead of disappearing from `fleet_list`.
    starting_dir = sd / "starting"
    if starting_dir.is_dir():
        live_names = {str(s.get("name") or "").lower() for s in all_sessions}
        now_s = time.time()
        for sf in sorted(starting_dir.glob("*.json")):
            sd_obj = read_json(sf)
            if not isinstance(sd_obj, dict):
                try:
                    sf.unlink()
                except OSError:
                    pass
                continue
            started_ts = float(sd_obj.get("started_at") or 0.0)
            spawner_pid = sd_obj.get("pid")
            spawner_dead = isinstance(spawner_pid, int) and spawner_pid > 0 and not _pid_alive(spawner_pid)
            sname = str(sd_obj.get("name") or "").strip()
            already_live = bool(sname and sname.lower() in live_names)
            if started_ts <= 0.0 or (now_s - started_ts) > 90.0 or spawner_dead or already_live:
                try:
                    sf.unlink()
                except OSError:
                    pass
                continue
            if not sname:
                continue
            s_cwd = str(sd_obj.get("cwd") or "")
            s_cli = str(sd_obj.get("cli") or "claude")
            s_acc = str(sd_obj.get("account") or "")
            s_tags = list(sd_obj.get("needs_tags") or [])
            all_sessions.append(
                {
                    "name": sname,
                    "cli": s_cli,
                    "account": s_acc,
                    "role": "director" if _is_director_name(sname, sd_obj.get("role")) else "worker",
                    "cwd": s_cwd,
                    "project": _project_label(s_cwd),
                    "model": sd_obj.get("model"),
                    "effort": sd_obj.get("effort"),
                    "state": "starting",
                    "blocked_dialog": None,
                    "bg_procs": [],
                    "cron_suspect": False,
                    "cron_reason": None,
                    "capability_tier": str(sd_obj.get("capability_tier") or ""),
                    "needs_tags": s_tags,
                    "no_auto_relaunch": _seat_no_auto_relaunch(
                        sd_obj, manifest_entry=manifest_by_name.get(sname), name=sname
                    )[0],
                    **_chrome_ext_fields(s_cli, s_acc, s_tags, started_ts),
                    "handoff_path": str(sd_obj.get("handoff_path") or ""),
                    "queue_len": 0,
                    "managed": False,
                    "can_interrupt": False,
                    "sock_path": None,
                    "host_pid": None,
                    "child_pid": None,
                    "tty": None,
                    "started_at": started_ts,
                    "last_output_at": started_ts,
                    "session_id": sd_obj.get("resume_id"),
                    "transcript_path": None,
                    "config_dir": None,
                    "session_dir": None,
                    "messaging_socket_path": None,
                    "bridge_session_id": None,
                    "remote_control": bool(sd_obj.get("remote_control", True)),
                    "last_snippet": "Starting up",
                    "activity_summary": "Starting up",
                    "pending_question": None,
                    "last_active_at": started_ts,
                }
            )
            live_names.add(sname.lower())

    _backfill_manifest_sessions(all_sessions)
    all_sessions.sort(key=lambda s: (0 if s["role"] == "director" else 1, 0 if s["managed"] else 1, s["name"].lower()))
    return all_sessions


def find_exact_session(target: str) -> dict[str, Any] | None:
    """Resolve a live session ONLY by exact name (case-insensitive) or exact session ID (no prefix match)."""
    q = (target or "").strip()
    if not q:
        return None
    sessions = list_sessions()
    for s in sessions:
        if s["name"] == q or s.get("session_id") == q:
            return s
    q_low = q.lower()
    for s in sessions:
        if s["name"].lower() == q_low:
            return s
    return None


def find_session(target: str) -> dict[str, Any] | None:
    """Resolve a live session by exact name, case-insensitive name, or session ID."""
    q = (target or "").strip()
    if not q:
        return None
    sessions = list_sessions()
    for s in sessions:
        if s["name"] == q or s.get("session_id") == q:
            return s
    q_low = q.lower()
    for s in sessions:
        if s["name"].lower() == q_low:
            return s
    matches = [s for s in sessions if s["name"].lower().startswith(q_low)]
    if len(matches) == 1:
        return matches[0]
    return None


def interrupt_session(target: str) -> dict[str, Any]:
    """Immediately stop the active turn of `target` without killing the session."""
    sess = find_session(target)
    if not sess:
        raise ValueError(f"Live session not found: {target}")
    if sess.get("sock_path"):
        return _sock_call(sess["sock_path"], {"op": "interrupt"}, timeout=4.0)
    raise RuntimeError(
        f"Session '{sess['name']}' is not wrapped by Fleet PTY host (opened before Fleet); "
        "cannot interrupt mid-turn cleanly without risking raw TTY collision."
    )


def _last_human_input_age() -> float:
    """Return seconds since the owner's last recorded terminal keystroke (large value if never recorded)."""
    marker = get_state_dir() / "last_human_input"
    try:
        ts = float(marker.read_text(encoding="utf-8").strip())
        return max(0.0, time.time() - ts)
    except Exception:
        return 9999.0


def flush_stale_legacy_queues(min_human_quiet_sec: float = 5.0) -> list[str]:
    """Drain queued messages stuck behind a pre-cbc1669 `human_typing` latch once a session is genuinely idle.

    Legacy PTY hosts started before commit `cbc1669` could latch `human_typing=True` indefinitely
    after a stray terminal escape/keystroke, leaving `inbox` messages queued even when idle.
    This ONLY flushes sessions that are confirmed `idle` by both transcript/process classification
    AND the PTY host itself, and ONLY when no human keystroke has occurred for >= `min_human_quiet_sec`.
    """
    if _last_human_input_age() < min_human_quiet_sec:
        return []
    flushed: list[str] = []
    for sess in list_sessions():
        sock_path = sess.get("sock_path")
        if not sock_path:
            continue
        if int(sess.get("queue_len") or 0) <= 0:
            continue
        if sess.get("state") not in ("idle", "idle+bg"):
            continue
        try:
            st = _sock_call(sock_path, {"op": "status"}, timeout=1.5)
        except Exception:
            continue
        if _is_remote_or_human_protected(sess):
            continue
        if (
            st.get("state") == "idle"
            and st.get("human_typing") is True
            and st.get("input_empty", True) is True
            and int(st.get("queue_len") or 0) > 0
            and _last_human_input_age() >= min_human_quiet_sec
        ):
            try:
                res = _sock_call(sock_path, {"op": "inject", "text": "", "interrupt": True}, timeout=5.0)
                if res.get("delivered"):
                    flushed.append(str(sess["name"]))
            except Exception:
                continue
    return flushed


def _is_owner_sender(sender: str | None) -> bool:
    return is_owner_sender(sender)


def format_fleet_message(
    message: str,
    *,
    sender: str = DEFAULT_OWNER_NAME,
    interrupt: bool = False,
    pty_escape: bool = False,
) -> str:
    """Wrap inter-session Fleet messages so interrupts clearly identify their sender (never mistaken for the owner)."""
    if _is_owner_sender(sender):
        return message
    clean_sender = (sender or "fleet").strip() or "fleet"
    if interrupt:
        if pty_escape:
            hdr = (
                f"[Fleet interrupt from {clean_sender}, not the owner: "
                "the tool call you were running was cancelled by this message; re-run it if still needed]"
            )
        else:
            hdr = (
                f"[Fleet interrupt from {clean_sender}, not the owner: "
                "delivered with priority=now between tool calls (if any tool call was cancelled, "
                "it was this message, not the owner; re-run it if still needed)]"
            )
        return f"{hdr}\n{message}"
    return f"[Message from {clean_sender}]:\n{message}"


def resolve_one_shot_reroute(
    to: str,
    sender: str,
    message: str,
    *,
    sender_cwd: str | None = None,
    supervisor: str | None = None,
) -> tuple[str, str, bool]:
    """Optional config-driven message reroute hook (reads settings.json['message_reroutes']; pass-through by default)."""
    from .config import load_settings

    target_norm = (to or "").strip().lower()
    snd = (sender or "").strip()
    if not target_norm or not snd or _is_owner_sender(snd):
        return to, message, False

    rules = load_settings().get("message_reroutes")
    if not isinstance(rules, list) or not rules:
        return to, message, False

    eff_sup = (supervisor or "").strip() or role_name("usage")
    snd_low = snd.lower()
    cwd_parts: list[str] = []
    if sender_cwd:
        try:
            cwd_parts = [str(p) for p in Path(sender_cwd).expanduser().parts]
        except Exception:
            cwd_parts = []
    cwd_parts_low = {p.lower() for p in cwd_parts}

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if str(rule.get("target") or "").strip().lower() != target_norm:
            continue
        dest = str(rule.get("to") or eff_sup).strip()
        if not dest:
            continue
        matched = False
        prefixes = [str(p).strip().lower() for p in (rule.get("sender_prefixes") or []) if str(p).strip()]
        cparts = {str(p).strip().lower() for p in (rule.get("cwd_parts") or []) if str(p).strip()}
        if any(snd_low.startswith(p) for p in prefixes):
            matched = True
        if not matched and cwd_parts_low and (cwd_parts_low & cparts):
            matched = True
        s_re = str(rule.get("sender_regex") or "").strip()
        if not matched and s_re:
            try:
                if re.match(s_re, snd, re.I):
                    matched = True
            except re.error:
                pass
        c_re = str(rule.get("cwd_part_regex") or "").strip()
        if not matched and c_re and cwd_parts:
            try:
                if any(re.match(c_re, part, re.I) for part in cwd_parts):
                    matched = True
            except re.error:
                pass
        pid_re = str(rule.get("agent_pid_regex") or "").strip()
        if not matched and pid_re and not sender_cwd:
            try:
                if re.match(pid_re, snd, re.I):
                    txt = message or ""
                    ex_re = str(rule.get("fallback_exclude_regex") or "").strip()
                    excluded = bool(ex_re and re.match(ex_re, txt, re.I))
                    if not excluded:
                        for m_re in (rule.get("fallback_msg_regexes") or []):
                            if isinstance(m_re, str) and m_re.strip() and re.search(m_re, txt, re.I):
                                matched = True
                                break
            except re.error:
                pass
        if matched:
            tag_prefix = str(rule.get("tag_prefix") or f"[rerouted from {to}]").strip()
            tagged_msg = f"{tag_prefix} {message}"
            return dest, tagged_msg, True

    return to, message, False


def _maybe_flush_stale_human_latch(sess: dict[str, Any], res: dict[str, Any]) -> dict[str, Any]:
    """Self-heal legacy pre-cbc1669 PTY hosts stuck behind a stale `human_typing` latch when idle (never on protected sessions)."""
    if (
        res.get("queued")
        and sess.get("sock_path")
        and not _is_remote_or_human_protected(sess)
        and sess.get("state") in ("idle", "idle+bg")
        and _last_human_input_age() >= 3.0
    ):
        try:
            st = _sock_call(sess["sock_path"], {"op": "status"}, timeout=1.5)
            if (
                st.get("state") == "idle"
                and st.get("human_typing") is True
                and st.get("input_empty", True) is True
                and int(st.get("queue_len") or 0) > 0
            ):
                flushed = _sock_call(
                    sess["sock_path"],
                    {"op": "inject", "text": "", "interrupt": True},
                    timeout=6.0,
                )
                if flushed.get("delivered"):
                    return {
                        **flushed,
                        "interrupted": False,
                        "queued": False,
                        "flushed_stale_latch": True,
                    }
        except Exception:
            pass
    return res


def record_peer_injection(
    target_session: str,
    sender: str,
    raw_text: str,
    *,
    uds_payload: str = "",
    pty_payload: str = "",
    ts: float | None = None,
    state_dir: Path | None = None,
) -> None:
    """Append a hash-only 0600 audit entry whenever Fleet injects a non-owner message into a session.

    Used by `as_owner` verbatim verification so a peer-injected turn in chief's transcript can never
    be replayed as owner words even if stripped of its `[Message from ...]` wrapper.
    """
    if is_owner_sender(sender):
        return
    try:
        sd = Path(state_dir) if state_dir is not None else get_state_dir()
        log_path = sd / "logs" / "peer-injections.jsonl"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        raw_s = str(raw_text or "")
        uds_s = str(uds_payload or "")
        pty_s = str(pty_payload or "")
        rec = {
            "ts": round(time.time() if ts is None else float(ts), 3),
            "to": str(target_session or "").strip().lower(),
            "sender": str(sender or "").strip(),
            "raw_sha256": hashlib.sha256(raw_s.encode("utf-8")).hexdigest(),
            "stripped_sha256": hashlib.sha256(raw_s.strip().encode("utf-8")).hexdigest(),
            "uds_sha256": hashlib.sha256(uds_s.encode("utf-8")).hexdigest() if uds_s else "",
            "pty_sha256": hashlib.sha256(pty_s.encode("utf-8")).hexdigest() if pty_s else "",
        }
        line = (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError:
        pass


def send_message(
    to: str,
    message: str,
    sender: str = DEFAULT_OWNER_NAME,
    interrupt: bool = False,
    *,
    prefer_pty: bool = False,
    exact: bool = False,
    sender_cwd: str | None = None,
) -> dict[str, Any]:
    """Deliver a message to any live session (Claude via native UDS, Codex/AGY via PTY)."""
    orig_to = to
    eff_to, eff_msg, rerouted = resolve_one_shot_reroute(to, sender, message, sender_cwd=sender_cwd)
    if rerouted:
        sup_sess = find_session(eff_to)
        if sup_sess:
            to = sup_sess["name"]
            message = eff_msg
            interrupt = False
        else:
            rerouted = False

    sess = find_exact_session(to) if exact else find_session(to)
    if not sess:
        raise ValueError(f"Live session not found: {to}")

    uds_payload = format_fleet_message(message, sender=sender, interrupt=interrupt, pty_escape=False)
    pty_payload = format_fleet_message(message, sender=sender, interrupt=interrupt, pty_escape=True)
    if not is_owner_sender(sender):
        record_peer_injection(
            str(sess.get("name") or to),
            sender,
            message,
            uds_payload=uds_payload,
            pty_payload=pty_payload,
        )
    cli = sess.get("cli")

    # 1. Claude Code sessions: ALWAYS prefer Claude Code's native inter-session UDS socket
    # (`/tmp/cc-socks/<pid>.sock`) so fleet_send arrives as its own turn and NEVER types into
    # the PTY or splices into the owner's Remote Control draft.
    # For `interrupt=True`, deliver directly as `priority="now"` between tool calls WITHOUT
    # sending raw Escape to the PTY (sending Escape mid-tool causes Claude Code to report
    # "Request interrupted by user for tool use" and makes sessions think the owner stopped them).
    if cli == "claude" and not prefer_pty:
        uds_info = _resolve_claude_uds(sess)
        if uds_info is not None:
            uds_sock, token, sid = uds_info
            try:
                res = _send_claude_uds(
                    uds_sock,
                    token,
                    sid,
                    uds_payload,
                    sender=sender or "fleet",
                    priority="now" if interrupt else "next",
                )
                return {
                    "ok": True,
                    "delivered": True,
                    "interrupted": bool(interrupt),
                    "queued": False,
                    "to": sess["name"],
                    "cli": "claude",
                    "delivered_via": "claude-uds",
                    "reply": res.get("reply", ""),
                }
            except OSError:
                pass

        # Fallback ONLY if native UDS isn't available for this Claude session:
        # For chief-of-staff and any Remote Control session, queue until input is empty AND >= 10s quiet!
        if sess.get("sock_path"):
            if _is_remote_or_human_protected(sess) and not interrupt:
                res = _sock_call(
                    sess["sock_path"],
                    {
                        "op": "inject",
                        "text": pty_payload,
                        "interrupt": False,
                        "sender": sender or "fleet",
                        "safe_queue": True,
                        "min_quiet_sec": 10.0,
                    },
                    timeout=7.5,
                )
                res["to"] = sess["name"]
                res["cli"] = "claude"
                res.setdefault("delivered_via", "pty-safe-queue" if res.get("queued") else "pty-inject")
                return res
            res = _sock_call(
                sess["sock_path"],
                {
                    "op": "inject",
                    "text": pty_payload,
                    "interrupt": bool(interrupt),
                    "sender": sender or "fleet",
                },
                timeout=7.5,
            )
            if not interrupt:
                res = _maybe_flush_stale_human_latch(sess, res)
            res["to"] = sess["name"]
            res["cli"] = "claude"
            res.setdefault(
                "delivered_via",
                "pty-interrupt-inject" if interrupt else ("pty-queue" if res.get("queued") else "pty-inject"),
            )
            return res
        raise RuntimeError(f"No delivery transport available for Claude session '{sess['name']}'")

    # 2. Explicit interrupt on non-Claude (or startup prefer_pty) sessions via pty_host
    if interrupt:
        if sess.get("sock_path"):
            try:
                res = _sock_call(
                    sess["sock_path"],
                    {"op": "inject", "text": pty_payload, "interrupt": True, "sender": sender or "fleet", "force_pty": prefer_pty},
                    timeout=6.0,
                )
                res["to"] = sess["name"]
                res["cli"] = cli
                res["delivered_via"] = "pty-interrupt-inject"
                return res
            except OSError:
                if cli == "claude":
                    uds_info = _resolve_claude_uds(sess)
                    if uds_info is not None:
                        uds_sock, token, sid = uds_info
                        res = _send_claude_uds(uds_sock, token, sid, uds_payload, sender=sender or "fleet", priority="now")
                        return {
                            "ok": True,
                            "delivered": True,
                            "interrupted": True,
                            "queued": False,
                            "to": sess["name"],
                            "cli": "claude",
                            "delivered_via": "claude-uds-fallback",
                            "reply": res.get("reply", ""),
                        }
                raise
        if cli == "claude":
            uds_info = _resolve_claude_uds(sess)
            if uds_info is not None:
                uds_sock, token, sid = uds_info
                res = _send_claude_uds(uds_sock, token, sid, uds_payload, sender=sender or "fleet", priority="now")
                return {
                    "ok": True,
                    "delivered": True,
                    "interrupted": True,
                    "queued": False,
                    "to": sess["name"],
                    "cli": "claude",
                    "delivered_via": "claude-uds-fallback",
                    "reply": res.get("reply", ""),
                }
        raise RuntimeError(f"Session '{sess['name']}' cannot be interrupted (not managed by Fleet PTY host)")

    # 3. AGY / Codex (or brand-new startup prefer_pty): PTY injection (with Claude UDS fallback if Fleet sock refuses)
    if sess.get("sock_path"):
        try:
            res = _sock_call(
                sess["sock_path"],
                {
                    "op": "inject",
                    "text": pty_payload,
                    "interrupt": False,
                    "sender": sender or "fleet",
                    "force_pty": prefer_pty,
                },
                timeout=7.5,
            )
        except OSError:
            if cli == "claude":
                uds_info = _resolve_claude_uds(sess)
                if uds_info is not None:
                    uds_sock, token, sid = uds_info
                    res = _send_claude_uds(uds_sock, token, sid, uds_payload, sender=sender or "fleet", priority="next")
                    return {
                        "ok": True,
                        "delivered": True,
                        "interrupted": False,
                        "queued": False,
                        "to": sess["name"],
                        "cli": "claude",
                        "delivered_via": "claude-uds-fallback",
                        "reply": res.get("reply", ""),
                    }
            raise
        res = _maybe_flush_stale_human_latch(sess, res)
        res["to"] = sess["name"]
        res["cli"] = cli
        res.setdefault("delivered_via", "pty-queue" if res.get("queued") else "pty-inject")
        return res

    if cli == "codex" and sess.get("session_id") and os.path.exists(CODEX_BIN):
        # Queue into the thread under the session's own Codex login (CODEX_HOME for codex-2 etc.).
        acc_rec = get_account(str(sess.get("account") or "")) if sess.get("account") else None
        r = subprocess.run(
            [CODEX_BIN, "queue", "--thread", str(sess["session_id"]), "--message", pty_payload, "--resume"],
            capture_output=True,
            text=True,
            timeout=10,
            env=codex_subprocess_env(acc_rec),
        )
        if r.returncode == 0:
            return {
                "ok": True,
                "delivered": True,
                "queued": True,
                "to": sess["name"],
                "cli": "codex",
                "delivered_via": "codex-queue",
            }
        raise RuntimeError(r.stderr.strip() or r.stdout.strip() or "codex queue failed")

    raise RuntimeError(f"No delivery transport available for session '{sess['name']}'")


def send_message_via_daemon_or_local(
    to: str,
    message: str,
    sender: str = DEFAULT_OWNER_NAME,
    interrupt: bool = False,
    *,
    sender_cwd: str | None = None,
    agent_origin: bool = False,
    as_owner: bool = False,
    owner_ref: str | None = None,
    files: list[str] | None = None,
) -> dict[str, Any]:
    """Route `fleet_send` through live `fleetd` HTTP API so daemon updates apply immediately across all MCP clients."""
    if not as_owner and agent_origin and is_owner_sender(sender):
        raise PermissionError("Refused: agent-originated send cannot use an owner sender alias")
    if os.environ.get("FLEET_NO_DAEMON"):
        if as_owner:
            from .owner_send import send_as_owner_verbatim_local

            return send_as_owner_verbatim_local(
                to=to,
                message=message,
                owner_ref=str(owner_ref or ""),
                files=files,
            )
        return send_message(to=to, message=message, sender=sender, interrupt=interrupt, sender_cwd=sender_cwd)
    import urllib.error
    import urllib.parse
    import urllib.request
    from .config import DEFAULT_PORT, get_or_create_auth_token

    port = int(os.environ.get("FLEET_PORT", str(DEFAULT_PORT)))
    if is_live_daemon_port_blocked(port):
        if as_owner:
            from .owner_send import send_as_owner_verbatim_local

            return send_as_owner_verbatim_local(
                to=to,
                message=message,
                owner_ref=str(owner_ref or ""),
                files=files,
            )
        return send_message(to=to, message=message, sender=sender, interrupt=interrupt, sender_cwd=sender_cwd)
    tok = get_or_create_auth_token()
    url = f"http://127.0.0.1:{port}/api/sessions/{urllib.parse.quote(to, safe='')}/send"
    payload: dict[str, Any] = {"message": message, "sender": sender, "interrupt": bool(interrupt)}
    if sender_cwd:
        payload["sender_cwd"] = sender_cwd
    if agent_origin:
        payload["caller_kind"] = "agent"
    if as_owner:
        payload["as_owner"] = True
        payload["owner_ref"] = str(owner_ref or "")
        if files is not None:
            payload["files"] = list(files)
    body = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"}
    if agent_origin:
        req_headers["X-Fleet-Caller-Kind"] = "agent"
    req = urllib.request.Request(
        url,
        data=body,
        headers=req_headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30.0 if as_owner else 12.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError):
        if as_owner:
            from .owner_send import send_as_owner_verbatim_local

            return send_as_owner_verbatim_local(
                to=to,
                message=message,
                owner_ref=str(owner_ref or ""),
                files=files,
            )
        return send_message(to=to, message=message, sender=sender, interrupt=interrupt)


def list_sessions_via_daemon_or_local() -> list[dict[str, Any]]:
    """Return live sessions from running local `fleetd` (including federated peer nodes), falling back to local discovery."""
    if os.environ.get("FLEET_NO_DAEMON"):
        return list_sessions()
    import urllib.error
    import urllib.request
    from .config import DEFAULT_PORT, get_or_create_auth_token

    port = int(os.environ.get("FLEET_PORT", str(DEFAULT_PORT)))
    if is_live_daemon_port_blocked(port):
        return list_sessions()
    tok = get_or_create_auth_token()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/state?scope=internal",
        headers={"Authorization": f"Bearer {tok}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("sessions"), list):
                return list(data["sessions"])
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError):
        pass
    return list_sessions()


def interrupt_session_via_daemon_or_local(target: str) -> dict[str, Any]:
    """Route `fleet_interrupt` through local `fleetd` (supporting federated peer nodes), else run locally."""
    if os.environ.get("FLEET_NO_DAEMON"):
        return interrupt_session(target)
    import urllib.error
    import urllib.parse
    import urllib.request
    from .config import DEFAULT_PORT, get_or_create_auth_token

    port = int(os.environ.get("FLEET_PORT", str(DEFAULT_PORT)))
    if is_live_daemon_port_blocked(port):
        return interrupt_session(target)
    tok = get_or_create_auth_token()
    url = f"http://127.0.0.1:{port}/api/sessions/{urllib.parse.quote(target, safe='')}/interrupt"
    req = urllib.request.Request(
        url,
        data=b"{}",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError):
        return interrupt_session(target)


def peek_session_via_daemon_or_local(target: str, lines: int = 80) -> dict[str, Any]:
    """Route `fleet_peek` through local `fleetd` (supporting federated peer nodes), else run locally."""
    if os.environ.get("FLEET_NO_DAEMON"):
        return peek_session(target, lines=lines)
    import urllib.error
    import urllib.parse
    import urllib.request
    from .config import DEFAULT_PORT, get_or_create_auth_token

    port = int(os.environ.get("FLEET_PORT", str(DEFAULT_PORT)))
    if is_live_daemon_port_blocked(port):
        return peek_session(target, lines=lines)
    tok = get_or_create_auth_token()
    url = f"http://127.0.0.1:{port}/api/sessions/{urllib.parse.quote(target, safe='')}/peek?lines={int(lines)}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {tok}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=12.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(raw).get("error") or raw
        except ValueError:
            err_msg = raw
        raise RuntimeError(err_msg)
    except (urllib.error.URLError, OSError):
        return peek_session(target, lines=lines)


def peek_session(target: str, lines: int = 80) -> dict[str, Any]:
    """Read clean terminal output or transcript tail for `target`."""
    sess = find_session(target)
    if not sess:
        raise ValueError(f"Live session not found: {target}")
    if sess.get("sock_path"):
        res = _sock_call(sess["sock_path"], {"op": "peek", "lines": lines}, timeout=3.0)
        return {
            "ok": True,
            "name": sess["name"],
            "cli": sess["cli"],
            "state": res.get("state") or sess["state"],
            "lines": res.get("lines") or [],
            "source": "pty",
        }
    msgs = read_chat_messages(sess, limit=min(lines, 40))
    rendered = [f"[{m['role']}] {m['text']}" for m in msgs]
    return {
        "ok": True,
        "name": sess["name"],
        "cli": sess["cli"],
        "state": sess["state"],
        "lines": rendered,
        "source": "transcript",
    }


def _claude_transcript_path(sess: dict[str, Any]) -> Path | None:
    sid = str(sess.get("session_id") or "")
    cfg = str(sess.get("config_dir") or "")
    cwd = str(sess.get("cwd") or "")
    if not sid or not cfg or not is_path_allowed_in_test(cfg):
        return None
    cache_key = (cfg, sid, cwd)
    cached = _TRANSCRIPT_PATH_CACHE.get(cache_key)
    if cached is not None and cached.exists():
        return cached
    slug = cwd.replace("/", "-")
    p = Path(cfg) / "projects" / slug / f"{sid}.jsonl"
    if p.exists():
        _TRANSCRIPT_PATH_CACHE[cache_key] = p
        return p
    # Fallback search if cwd changed or macOS resolved /tmp -> /private/tmp
    matches = glob.glob(str(Path(cfg) / "projects" / "*" / f"{sid}.jsonl"))
    res = Path(matches[0]) if matches else None
    if res is not None:
        _TRANSCRIPT_PATH_CACHE[cache_key] = res
    return res


def _agy_transcript_path(sess: dict[str, Any], *, home: Path | None = None) -> Path | None:
    explicit = sess.get("transcript_path")
    if explicit:
        p = Path(str(explicit))
        if p.exists() and is_path_allowed_in_test(p):
            return p
    sid = str(sess.get("session_id") or "").strip()
    home_dir = home or (profile_root() if is_test_mode() else None) or real_home()
    if sid:
        bases: list[Path] = []
        if home is None:
            # An extra agy account (agy-N) keeps its conversations under its own home.
            acc = get_account(str(sess.get("account") or "")) if sess.get("account") else None
            if acc and acc.get("cli") == "agy":
                try:
                    ad = agy_dir_for_account(acc)
                    if is_path_allowed_in_test(ad):
                        bases.append(ad)
                except ValueError:
                    pass
        for base in (home_dir / ".gemini" / "antigravity-cli", home_dir / ".gemini" / "antigravity"):
            if base not in bases and is_path_allowed_in_test(base):
                bases.append(base)
        for base in bases:
            cand = _resolve_agy_log_file(base, sid)
            if cand is not None:
                return cand
    if home is None and sess.get("child_pid"):
        try:
            cpid = int(sess["child_pid"])
        except (TypeError, ValueError):
            cpid = 0
        if cpid > 0:
            found = _discover_open_cli_sessions([(str(sess.get("name") or "agy"), "agy", [cpid])])
            tp = (found.get(str(sess.get("name") or "agy")) or {}).get("transcript_path")
            if tp and Path(tp).exists():
                return Path(tp)
    return None


def _codex_transcript_path(sess: dict[str, Any], *, home: Path | None = None) -> Path | None:
    explicit = sess.get("transcript_path")
    if explicit:
        p = Path(str(explicit))
        if p.exists() and is_path_allowed_in_test(p):
            return p
    sid = str(sess.get("session_id") or "").strip()
    if sid:
        files = _find_codex_rollouts(sid, home)
        if files:
            return Path(files[-1])
    if home is None and sess.get("child_pid"):
        try:
            cpid = int(sess["child_pid"])
        except (TypeError, ValueError):
            cpid = 0
        if cpid > 0:
            found = _discover_open_cli_sessions([(str(sess.get("name") or "codex"), "codex", [cpid])])
            tp = (found.get(str(sess.get("name") or "codex")) or {}).get("transcript_path")
            if tp and Path(tp).exists():
                return Path(tp)
    return None


def _compact_one_line(val: Any, limit: int = 110) -> str:
    txt = re.sub(r"\s+", " ", str(val or "").strip())
    if len(txt) <= limit:
        return txt
    return txt[: limit - 1].rstrip() + "…"


def _short_path(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    parts = Path(s).parts
    if len(parts) <= 3:
        return s
    return "…/" + "/".join(parts[-3:])


def _first_nonempty_line(val: Any) -> str:
    for ln in str(val or "").splitlines():
        s = ln.strip()
        if s:
            return s
    return ""


def _read_js_quoted_at(code: str, start_idx: int, quote: str) -> str:
    """Decode a JS single/double/backtick string literal starting immediately after `quote`."""
    i = start_idx
    n = len(code)
    buf: list[str] = []
    while i < n:
        ch = code[i]
        if ch == "\\" and i + 1 < n:
            nxt = code[i + 1]
            if nxt == "n":
                buf.append("\n")
            elif nxt == "r":
                buf.append("\r")
            elif nxt == "t":
                buf.append("\t")
            else:
                buf.append(nxt)
            i += 2
            continue
        if ch == quote:
            break
        buf.append(ch)
        i += 1
    return "".join(buf)


def _extract_js_string_field(code: str, field_names: tuple[str, ...] = ("cmd", "command")) -> str:
    """Extract the first JS string/template-literal value for one of `field_names` (e.g. `cmd: "..."`)."""
    names_alt = "|".join(re.escape(n) for n in field_names)
    pat = re.compile(rf'(?:["\']?(?:{names_alt})["\']?)\s*:\s*([`"\'])')
    m = pat.search(code)
    if not m:
        return ""
    return _read_js_quoted_at(code, m.end(), m.group(1))


def _extract_js_var_string_for_field(code: str, field_names: tuple[str, ...] = ("cmd", "command")) -> str:
    """Resolve `const cmd = "..."; tools.exec_command({cmd})` or `{cmd: myVar}` to its string literal."""
    names_alt = "|".join(re.escape(n) for n in field_names)
    m_call = re.search(
        rf"(?:exec_command|shell)\s*\(\s*\{{[^}}]*\b(?:{names_alt})\b\s*(?::\s*([A-Za-z_$][A-Za-z0-9_$]*)|(?=[,\s}}]))",
        code,
    )
    if not m_call:
        return ""
    var_name = m_call.group(1)
    if not var_name:
        # Shorthand `{cmd}` -> recover which field name matched
        m_fn = re.search(rf"\b({names_alt})\b", m_call.group(0))
        var_name = m_fn.group(1) if m_fn else ""
    if not var_name:
        return ""
    m_decl = re.search(rf"\b(?:const|let|var)\s+{re.escape(var_name)}\s*=\s*([`\"'])", code)
    if not m_decl:
        return ""
    return _read_js_quoted_at(code, m_decl.end(), m_decl.group(1))


def _summarize_codex_exec_code(code: str, default_label: str) -> tuple[str, str]:
    """Extract `(label, detail)` from Codex code-mode `exec` JavaScript source."""
    label = default_label
    detail = ""
    m_mcp = re.search(r"tools\.mcp__([a-z0-9_-]+)__([a-z0-9_]+)\s*\(", code)
    if m_mcp:
        label = m_mcp.group(2)
        m_arg = re.search(r'(?:to|target|title|path)\s*:\s*["\']([^"\']+)["\']', code)
        if m_arg:
            detail = _compact_one_line(m_arg.group(1), 80)
        return label, detail

    if "tools.apply_patch" in code or "*** Update File:" in code or "*** Add File:" in code or "*** Delete File:" in code:
        label = "apply_patch"
        m_pf = re.search(r"\*\*\* (?:Update|Add|Delete) File:\s*([^\n`\"'\\]+)", code)
        if m_pf:
            detail = _short_path(m_pf.group(1).strip())
        return label, detail

    if "tools.write_stdin" in code:
        label = "write_stdin"
        chars = _extract_js_string_field(code, ("chars",))
        if chars:
            detail = _compact_one_line(_first_nonempty_line(chars) or "Enter", 60)
        return label, detail

    if "tools.view_image" in code:
        label = "view_image"
        img_p = _extract_js_string_field(code, ("path", "file_path"))
        if img_p:
            detail = _short_path(img_p)
        return label, detail

    if "exec_command" in code or "tools.shell" in code or re.search(r'["\']?(?:cmd|command)["\']?\s*:', code):
        extracted_cmd = _extract_js_string_field(code, ("cmd", "command")) or _extract_js_var_string_for_field(
            code, ("cmd", "command")
        )
        first_ln = _first_nonempty_line(extracted_cmd)
        if first_ln:
            detail = _compact_one_line(first_ln, 110)
            return label, detail
        if default_label.lower() == "exec":
            return label, ""

    if default_label.lower() == "exec":
        return label, ""
    first_ln = _first_nonempty_line(code)
    detail = _compact_one_line(first_ln or code, 90)
    return label, detail


def _summarize_tool_call(name: Any, inp: Any) -> dict[str, str]:
    """Build a compact UI-friendly `{name, label, detail}` descriptor for a tool invocation."""
    raw_name = str(name or "tool")
    label = re.sub(r"^mcp__[^_]+(?:-[^_]+)*__", "", raw_name)
    raw_str_inp = inp if isinstance(inp, str) else ""
    if not isinstance(inp, dict):
        if isinstance(inp, str):
            s = inp.strip()
            if s.startswith("{"):
                try:
                    parsed = json.loads(s)
                    if isinstance(parsed, dict):
                        inp = parsed
                except ValueError:
                    pass
    if raw_name == "call_mcp_tool" and isinstance(inp, dict) and inp.get("ToolName"):
        label = str(inp["ToolName"])
        inp = inp.get("Arguments") if isinstance(inp.get("Arguments"), dict) else {}

    detail = ""
    if isinstance(inp, dict):
        low = label.lower()
        if low in ("bash", "run_command", "exec_command", "shell"):
            raw_cmd = inp.get("command") or inp.get("CommandLine") or inp.get("cmd") or ""
            detail = _compact_one_line(_first_nonempty_line(raw_cmd) or raw_cmd, 110)
        elif low == "apply_patch":
            raw_patch = str(inp.get("input") or inp.get("patch") or "")
            m_pf = re.search(r"\*\*\* (?:Update|Add|Delete) File:\s*([^\n`\"'\\]+)", raw_patch)
            detail = _short_path(m_pf.group(1).strip()) if m_pf else _compact_one_line(_first_nonempty_line(raw_patch), 90)
        elif low == "write_stdin":
            raw_chars = str(inp.get("chars") or "")
            detail = _compact_one_line(_first_nonempty_line(raw_chars) or "Enter", 60) if raw_chars else ""
        elif low == "view_image":
            detail = _short_path(inp.get("path") or inp.get("file_path") or "")
        elif low == "exec":
            code_val = inp.get("code") or inp.get("input") or inp.get("script") or ""
            if isinstance(code_val, str) and code_val.strip():
                label, detail = _summarize_codex_exec_code(code_val, label)
            else:
                raw_cmd = inp.get("cmd") or inp.get("command") or ""
                detail = _compact_one_line(_first_nonempty_line(raw_cmd) or raw_cmd, 110)
        elif low in (
            "read",
            "read_file",
            "view_file",
            "edit",
            "edit_file",
            "replace_file_content",
            "multi_replace_file_content",
            "write",
            "write_file",
            "write_to_file",
            "multiedit",
            "notebookedit",
            "list_dir",
        ):
            detail = _short_path(
                inp.get("file_path")
                or inp.get("path")
                or inp.get("Path")
                or inp.get("TargetFile")
                or inp.get("AbsolutePath")
                or inp.get("DirectoryPath")
                or ""
            )
        elif low in ("grep", "glob", "find_by_name", "grep_search"):
            pat = inp.get("pattern") or inp.get("Pattern") or inp.get("Query") or ""
            loc = _short_path(inp.get("path") or inp.get("SearchPath") or inp.get("SearchDirectory") or "")
            detail = _compact_one_line(f"{pat} {loc}".strip(), 100)
        elif low in ("websearch", "search_web", "webfetch", "read_url_content"):
            detail = _compact_one_line(inp.get("query") or inp.get("url") or inp.get("Url") or "", 100)
        elif low in ("fleet_send", "fleet_interrupt", "fleet_peek"):
            detail = _compact_one_line(inp.get("to") or inp.get("target") or "", 80)
        elif low == "fleet_post_brief":
            detail = _compact_one_line(inp.get("title") or "", 90)
        elif low in ("agent", "task", "invoke_subagent"):
            detail = _compact_one_line(inp.get("description") or inp.get("Role") or inp.get("subagent_type") or "", 90)
        elif low in ("askuserquestion", "ask_question"):
            qs = inp.get("questions") or []
            if isinstance(qs, list) and qs and isinstance(qs[0], dict):
                detail = _compact_one_line(qs[0].get("question") or "", 95)
        else:
            for v in inp.values():
                if isinstance(v, str) and v.strip():
                    detail = _compact_one_line(v, 90)
                    break
    elif raw_str_inp:
        label, detail = _summarize_codex_exec_code(raw_str_inp, label)
    return {"name": raw_name, "label": label, "detail": detail}


def _extract_claude_turn(content: Any) -> tuple[str, list[str], list[dict[str, str]], str]:
    """Extract (text, tool_names, structured_tool_calls, thinking_snippet) from Claude message content."""
    if isinstance(content, str):
        return content.strip(), [], [], ""
    if not isinstance(content, list):
        return "", [], [], ""
    texts: list[str] = []
    tools: list[str] = []
    tool_calls: list[dict[str, str]] = []
    thoughts: list[str] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype == "text" and isinstance(block.get("text"), str):
            t = block["text"].strip()
            if t:
                texts.append(t)
        elif btype == "thinking" and isinstance(block.get("thinking"), str):
            th = block["thinking"].strip()
            if th:
                thoughts.append(th)
        elif btype == "tool_use" and block.get("name"):
            tname = str(block["name"])
            tools.append(tname)
            tool_calls.append(_summarize_tool_call(tname, block.get("input")))
    thinking_text = "\n".join(thoughts).strip()
    if len(thinking_text) > 420:
        thinking_text = thinking_text[:419].rstrip() + "…"
    return "\n\n".join(texts), tools, tool_calls, thinking_text


def _extract_claude_content(content: Any) -> tuple[str, list[str]]:
    text, tools, _, _ = _extract_claude_turn(content)
    return text, tools


def read_chat_messages(sess: dict[str, Any], limit: int = 40) -> list[dict[str, Any]]:
    """Parse structured recent conversation turns for Fleet Deck's Chat view."""
    cli = sess.get("cli")
    messages: list[dict[str, Any]] = []

    if cli == "claude":
        tpath = _claude_transcript_path(sess)
        if tpath and tpath.exists():
            try:
                size = tpath.stat().st_size
                with open(tpath, "rb") as f:
                    if size > 512_000:
                        f.seek(size - 512_000)
                        f.readline()
                    raw = f.read(512_000).decode("utf-8", errors="replace")
                for line in raw.splitlines():
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    t = d.get("type")
                    if t not in ("user", "assistant"):
                        continue
                    msg = d.get("message") or {}
                    text, tools, tool_calls, thinking = _extract_claude_turn(msg.get("content"))
                    if not text and not tools and not thinking:
                        continue
                    # Skip tool-result-only user envelopes
                    if t == "user" and not text:
                        continue
                    messages.append(
                        {
                            "role": t,
                            "text": text[:6000],
                            "tools": tools[:12],
                            "tool_calls": tool_calls[:12],
                            "thinking": thinking,
                            "ts": d.get("timestamp"),
                        }
                    )
            except OSError:
                pass
    elif cli == "agy":
        tpath = _agy_transcript_path(sess)
        if tpath and tpath.exists():
            try:
                size = tpath.stat().st_size
                with open(tpath, "rb") as f:
                    if size > 512_000:
                        f.seek(size - 512_000)
                        f.readline()
                    raw = f.read(512_000).decode("utf-8", errors="replace")
                for line in raw.splitlines():
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    tp = d.get("type")
                    if tp == "USER_INPUT":
                        text = _clean_agy_user_content(d.get("content") or "")
                        if text:
                            messages.append(
                                {
                                    "role": "user",
                                    "text": text[:6000],
                                    "tools": [],
                                    "tool_calls": [],
                                    "thinking": "",
                                    "ts": d.get("created_at"),
                                }
                            )
                        continue
                    if tp == "PLANNER_RESPONSE":
                        text = str(d.get("content") or "").strip()
                        thinking = str(d.get("thinking") or "").strip()
                        if len(thinking) > 420:
                            thinking = thinking[:419].rstrip() + "…"
                        tools: list[str] = []
                        tool_calls: list[dict[str, str]] = []
                        for tc in d.get("tool_calls") or []:
                            if not isinstance(tc, dict) or not tc.get("name"):
                                continue
                            tname = str(tc["name"])
                            targs = tc.get("args") if tc.get("args") is not None else tc.get("arguments")
                            tools.append(tname)
                            tool_calls.append(_summarize_tool_call(tname, targs))
                        if not text and not tools and not thinking:
                            continue
                        messages.append(
                            {
                                "role": "assistant",
                                "text": text[:6000],
                                "tools": tools[:12],
                                "tool_calls": tool_calls[:12],
                                "thinking": thinking,
                                "ts": d.get("created_at"),
                            }
                        )
            except OSError:
                pass
    elif cli == "codex":
        rpath = _codex_transcript_path(sess)
        if rpath and rpath.exists():
            try:
                size = rpath.stat().st_size
                with open(rpath, "rb") as f:
                    if size > 512_000:
                        f.seek(size - 512_000)
                        f.readline()
                    raw = f.read(512_000).decode("utf-8", errors="replace")
                for line in raw.splitlines():
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    if d.get("type") != "response_item":
                        continue
                    p = d.get("payload") or {}
                    ptype = p.get("type")
                    if ptype in ("function_call", "custom_tool_call"):
                        tname = str(p.get("name") or "tool")
                        raw_args = p.get("arguments") or p.get("input")
                        summ = _summarize_tool_call(tname, raw_args)
                        messages.append(
                            {
                                "role": "assistant",
                                "text": "",
                                "tools": [summ["label"]],
                                "tool_calls": [summ],
                                "thinking": "",
                                "ts": d.get("timestamp"),
                            }
                        )
                        continue
                    if ptype == "reasoning":
                        sum_parts = [
                            str(item.get("text") or "").strip()
                            for item in (p.get("summary") or [])
                            if isinstance(item, dict) and str(item.get("text") or "").strip()
                        ]
                        th = "\n".join(sum_parts).strip()
                        if len(th) > 420:
                            th = th[:419].rstrip() + "…"
                        if th:
                            messages.append(
                                {
                                    "role": "assistant",
                                    "text": "",
                                    "tools": [],
                                    "tool_calls": [],
                                    "thinking": th,
                                    "ts": d.get("timestamp"),
                                }
                            )
                        continue
                    if ptype != "message":
                        continue
                    role = p.get("role")
                    if role not in ("user", "assistant"):
                        continue
                    parts = [
                        c.get("text", "")
                        for c in (p.get("content") or [])
                        if isinstance(c, dict) and isinstance(c.get("text"), str)
                    ]
                    text = "\n".join(x.strip() for x in parts if x.strip())
                    if role == "user" and _is_codex_boilerplate_user(text):
                        continue
                    if text:
                        messages.append(
                            {
                                "role": role,
                                "text": text[:6000],
                                "tools": [],
                                "tool_calls": [],
                                "thinking": "",
                                "ts": d.get("timestamp"),
                            }
                        )
            except OSError:
                pass

    if not messages and sess.get("sock_path"):
        try:
            res = _sock_call(sess["sock_path"], {"op": "peek", "lines": 60}, timeout=2.5)
            lines = [ln for ln in (res.get("lines") or []) if ln.strip()]
            if lines:
                messages.append(
                    {
                        "role": "terminal",
                        "text": "\n".join(lines[-40:]),
                        "tools": [],
                        "tool_calls": [],
                        "thinking": "",
                        "ts": None,
                    }
                )
        except Exception:
            pass

    return messages[-limit:]
