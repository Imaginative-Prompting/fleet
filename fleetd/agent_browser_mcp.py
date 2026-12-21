#!/usr/bin/env python3
"""Audited stdio MCP proxy wrapping pinned `chrome-devtools-mcp@1.13.0` for Fleet's Agent Browser.

Every `tools/call` across Claude 1-4, Codex, and Antigravity is logged to
`~/.ip-fleet/logs/agent-browser-audit.jsonl` (who, when, tool, site/URL) so the owner
can inspect all agent-browser activity live in Fleet Deck.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
from typing import Any

from .agent_browser import (
    AGENT_BROWSER_PORT,
    CHROME_DEVTOOLS_MCP_VERSION,
    append_agent_browser_audit,
    enforce_hidden_if_needed,
    get_active_cdp_tabs,
    is_agent_browser_hidden,
    pinned_mcp_bin_path,
    start_agent_browser,
)
from .browser_tap import remember_pages
from .messaging import list_sessions


_EXPLICIT_SESSION_NAME: str = ""


def _parse_session_arg(argv: list[str] | None = None) -> str:
    args = list(sys.argv[1:] if argv is None else argv)
    for i, tok in enumerate(args):
        if tok == "--session" and i + 1 < len(args):
            return str(args[i + 1]).strip()
        if tok.startswith("--session="):
            return tok.split("=", 1)[1].strip()
    return ""


def _resolve_caller() -> tuple[str, str, str]:
    """Return (session_name, cli, account) for the MCP client session (never an owner alias)."""
    from .owner import is_owner_sender

    raw_env_name = (_EXPLICIT_SESSION_NAME or os.environ.get("FLEET_SESSION_NAME") or "").strip()
    env_name = "" if is_owner_sender(raw_env_name) else raw_env_name
    env_acc = (os.environ.get("FLEET_ACCOUNT") or "").strip()
    ppid = os.getppid()
    try:
        sessions = list_sessions()
    except Exception:
        sessions = []

    if env_name:
        for s in sessions:
            if str(s.get("name") or "").lower() == env_name.lower():
                sname = str(s["name"])
                if not is_owner_sender(sname):
                    return sname, str(s.get("cli") or ""), str(s.get("account") or env_acc)
        return env_name, "", env_acc

    from .test_fence import test_caller_name

    tc = (test_caller_name() or "").strip()
    if tc and not is_owner_sender(tc):
        return tc, "", env_acc

    # Walk ancestor PIDs up to 5 levels to match wrapped Fleet sessions
    pids: set[int] = {ppid}
    cur = ppid
    for _ in range(5):
        if cur <= 1:
            break
        try:
            r = subprocess.run(["ps", "-p", str(cur), "-o", "ppid="], capture_output=True, text=True, timeout=1.0)
            nxt = int(r.stdout.strip())
            pids.add(nxt)
            cur = nxt
        except Exception:
            break
    for s in sessions:
        if s.get("child_pid") in pids or s.get("host_pid") in pids:
            return str(s["name"]), str(s.get("cli") or ""), str(s.get("account") or env_acc)
    # Fallback for Codex `--remote unix://` shared app-server-daemon: match unique live Codex cwd
    try:
        cur_cwd = os.path.realpath(os.getcwd())
        cwd_hits = [
            s for s in sessions
            if str(s.get("cli") or "").lower() == "codex"
            and str(s.get("cwd") or "").strip()
            and os.path.realpath(str(s["cwd"])) == cur_cwd
        ]
        if len(cwd_hits) == 1:
            hit = cwd_hits[0]
            return str(hit["name"]), str(hit.get("cli") or "codex"), str(hit.get("account") or env_acc)
    except OSError:
        pass
    return f"agent-pid-{ppid}", "", env_acc


def _build_pinned_mcp_argv(port: int) -> list[str]:
    local_bin = pinned_mcp_bin_path()
    cdp_url = f"http://127.0.0.1:{port}"
    if local_bin.is_file() and os.access(str(local_bin), os.X_OK):
        return [str(local_bin), "--browserUrl", cdp_url]
    npx = shutil.which("npx") or "/opt/homebrew/bin/npx"
    return [npx, "-y", f"chrome-devtools-mcp@{CHROME_DEVTOOLS_MCP_VERSION}", "--browserUrl", cdp_url]


def _extract_target_url(tool_name: str, args: dict[str, Any], port: int) -> tuple[str, str]:
    """Infer target URL & compact detail from tool arguments or currently active CDP tab."""
    url = ""
    for key in ("url", "href", "targetUrl"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            url = val.strip()
            break
    detail = ""
    if tool_name == "navigate_page" and url:
        detail = f"navigate -> {url[:120]}"
    elif tool_name in ("click", "fill", "type_text", "press_key", "evaluate_script"):
        bits = []
        for k in ("uid", "selector", "text", "key"):
            if args.get(k):
                bits.append(f"{k}={str(args[k])[:40]}")
        detail = ", ".join(bits)
    if not url:
        tabs = get_active_cdp_tabs(port)
        if tabs:
            url = tabs[0].get("url") or ""
    return url, detail


def sanitize_mcp_tool_request(
    msg: dict[str, Any],
    *,
    port: int = AGENT_BROWSER_PORT,
) -> tuple[dict[str, Any], bool]:
    """Unconditionally prevent focus-stealing MCP tool calls (whether hidden OR visible/headed).

    In `chrome-devtools-mcp@1.13.0`:
    - `select_page` calls `page.bringToFront()` (`Target.activateTarget`) only when `bringToFront` is truthy.
    - `new_page` opens a foreground tab/window unless `background: true`.
    Even when the owner has the Agent Browser visible for a manual step (e.g. Stripe), agents must NEVER
    raise the window, open foreground windows, or steal focus from the owner.
    """
    _ = port
    if not isinstance(msg, dict) or msg.get("method") != "tools/call":
        return msg, False
    params = msg.get("params")
    if not isinstance(params, dict):
        return msg, False
    tname = str(params.get("name") or "")
    targs = params.get("arguments")
    if not isinstance(targs, dict):
        return msg, False
    modified = False
    if tname == "select_page" and targs.get("bringToFront"):
        targs["bringToFront"] = False
        modified = True
    elif tname == "new_page" and not targs.get("background"):
        targs["background"] = True
        modified = True
    return msg, modified


def main(argv: list[str] | None = None) -> int:
    global _EXPLICIT_SESSION_NAME
    parsed = _parse_session_arg(argv)
    if parsed:
        _EXPLICIT_SESSION_NAME = parsed
    port = AGENT_BROWSER_PORT
    try:
        start_agent_browser(port=port)
    except Exception as e:
        sys.stderr.write(f"[agent-browser-mcp] warning starting Chrome for Testing: {e}\n")
        sys.stderr.flush()

    session_name, cli, account = _resolve_caller()
    argv = _build_pinned_mcp_argv(port)
    child = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
    )
    assert child.stdin is not None and child.stdout is not None

    _HIDE_CHECK_TOOLS = frozenset({"new_page", "navigate_page", "select_page", "click", "press_key", "handle_dialog"})
    pending_hide_ids: set[Any] = set()
    pending_lock = threading.Lock()

    def _schedule_rehide() -> None:
        try:
            enforce_hidden_if_needed(port=port)
        except Exception:
            pass

    def _pump_stdout() -> None:
        assert child.stdout is not None
        try:
            while True:
                chunk = child.stdout.readline()
                if not chunk:
                    break
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                try:
                    resp_obj = json.loads(chunk.decode("utf-8"))
                    rid = resp_obj.get("id") if isinstance(resp_obj, dict) else None
                    if rid is not None:
                        should_check = False
                        with pending_lock:
                            if rid in pending_hide_ids:
                                pending_hide_ids.discard(rid)
                                should_check = True
                        if should_check and is_agent_browser_hidden(port):
                            threading.Thread(target=_schedule_rehide, daemon=True).start()
                        structured = (resp_obj.get("result") or {}).get("structuredContent") or {}
                        if isinstance(structured.get("pages"), list):
                            remember_pages(session_name, structured["pages"], port)
                except Exception:
                    pass
        except Exception:
            pass

    t_out = threading.Thread(target=_pump_stdout, daemon=True)
    t_out.start()

    try:
        for raw_line in sys.stdin.buffer:
            out_line = raw_line
            try:
                msg = json.loads(raw_line.decode("utf-8"))
                if isinstance(msg, dict) and msg.get("method") == "tools/call":
                    msg, modified = sanitize_mcp_tool_request(msg, port=port)
                    if modified:
                        out_line = (json.dumps(msg) + "\n").encode("utf-8")
                    params = msg.get("params") or {}
                    tname = str(params.get("name") or "")
                    targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                    if tname in _HIDE_CHECK_TOOLS and msg.get("id") is not None:
                        with pending_lock:
                            pending_hide_ids.add(msg.get("id"))
                    url, detail = _extract_target_url(tname, targs, port)
                    append_agent_browser_audit(
                        session=session_name,
                        cli=cli,
                        account=account,
                        tool=tname,
                        url=url,
                        detail=detail,
                    )
            except Exception:
                pass
            child.stdin.write(out_line)
            child.stdin.flush()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    finally:
        try:
            child.stdin.close()
        except Exception:
            pass
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.terminate()
    return child.returncode or 0


if __name__ == "__main__":
    raise SystemExit(main())
