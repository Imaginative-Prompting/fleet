#!/usr/bin/env python3
"""Universal stdio MCP server (`ip-fleet`) for Claude, Codex, and Antigravity.

Exposes cross-session messaging, live usage monitoring, session spawning/migration,
and the "Awaiting Me" Briefs feed in Fleet Deck.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any

from .briefs import list_briefs, post_brief_via_daemon_or_local, resolve_brief_via_daemon_or_local
from .config import account_cli, get_browser_account
from .messaging import (
    find_session,
    interrupt_session_via_daemon_or_local,
    list_sessions,
    list_sessions_via_daemon_or_local,
    peek_session_via_daemon_or_local,
    send_message,
)
from .spawner import list_parked_sessions, list_proposals, propose_spawn, spawn_via_daemon_or_local
from .usage import collect_all_usage_via_daemon_or_local

SERVER_INFO = {"name": "ip-fleet", "version": "1.0.0"}
PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "fleet_list",
        "description": "List all live AI CLI sessions (Claude, Codex, and Antigravity) across all accounts.",
        "annotations": {
            "title": "List Fleet Sessions",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "fleet_send",
        "description": (
            "Send a message to any live Claude, Codex, or Antigravity session. "
            "Set interrupt=true to immediately abort an in-progress turn and deliver the new message right away."
        ),
        "annotations": {
            "title": "Send Message To Session",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "Target session name or session ID."},
                "message": {"type": "string", "description": "Consolidated message text to deliver."},
                "interrupt": {
                    "type": "boolean",
                    "description": "If true, stop the session's active turn first and send immediately.",
                    "default": False,
                },
                "as_owner": {
                    "type": "boolean",
                    "description": "Chief-of-staff only: deliver the owner's verbatim words as bare owner input (requires owner_ref).",
                    "default": False,
                },
                "owner_ref": {
                    "type": "string",
                    "description": "Chief-of-staff transcript entry uuid proving the message is the owner's exact verbatim turn.",
                },
                "files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional workspace file/folder paths when as_owner=true; only files covered by a path written literally in the owner's words are attached.",
                },
            },
            "required": ["to", "message"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fleet_interrupt",
        "description": "Immediately abort the target session's active turn without killing the session.",
        "annotations": {
            "title": "Interrupt Session Turn",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "Target session name."},
            },
            "required": ["to"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fleet_peek",
        "description": "Read recent clean terminal output or transcript messages from another live session without disturbing it.",
        "annotations": {
            "title": "Peek Session Output",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Target session name."},
                "lines": {"type": "integer", "description": "Number of recent lines (default 60).", "default": 60},
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fleet_spawn",
        "description": (
            "Spawn a new worker/director session (or migrate an existing session via `migrate_from`). "
            "Follow AGENTS.md: only spawn when the owner asked or the project plan calls for it. "
            "Cross-account Claude moves of 2.1.337+ sessions hit Claude's human consent modal and are refused by "
            "`migrate_from`/headless `--resume`: open a fresh seat on the target account with a handoff instead "
            "(same-account resume stays headless; or open a visible non-headless tab for the owner's click)."
        ),
        "annotations": {
            "title": "Spawn Or Migrate Session",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Short lowercase tab/session name (e.g. api-tests)."},
                "cli": {"type": "string", "enum": ["claude", "codex", "agy"], "default": "claude"},
                "account": {
                    "type": "string",
                    "description": (
                        "Target account ID as listed by `fleet accounts status` (e.g. claude-1..4, codex, codex-2, agy). "
                        "Implies its CLI when `cli` is omitted. Omitted: a same-CLI migrate stays on the migrated "
                        "session's account; otherwise the CLI's default account."
                    ),
                },
                "role": {"type": "string", "enum": ["worker", "director"], "default": "worker"},
                "cwd": {"type": "string", "description": "Working directory path (defaults to current session cwd)."},
                "model": {"type": "string", "description": "Optional preferred model (e.g. claude-opus-5-5)."},
                "effort": {"type": "string", "description": "Optional reasoning effort."},
                "prompt": {"type": "string", "description": "Brief or starting instructions for the session."},
                "migrate_from": {
                    "type": "string",
                    "description": "Optional live session name/PID to gracefully stop (once idle) and resume in the new session.",
                },
                "confirm_remote_restart": {
                    "type": "boolean",
                    "default": False,
                    "description": "ONLY set true if the owner directly said 'go' in this exact moment to restart chief-of-staff or an active Remote Control session. A relayed agent OK is NEVER enough.",
                },
                "resume_id": {
                    "type": "string",
                    "description": "Optional Claude/Codex session ID to resume (staged across Claude profiles automatically).",
                },
                "env": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional extra KEY=VALUE environment variables.",
                },
                "capability_tier": {
                    "type": "string",
                    "enum": ["director", "deep-specialist", "standard-worker"],
                    "description": "Optional capability tier for provider/model routing.",
                },
                "needs_tags": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Optional hard capability requirements (e.g. needs:chrome-ext, needs:custom-mcp, needs:gpu-serial). "
                        "Sessions with `needs:chrome-ext` are pinned to Claude Code on the configured browser account."
                    ),
                },
                "handoff_path": {
                    "type": "string",
                    "description": "Optional path to docs/handoffs/<module>.md.",
                },
                "headless": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, launch in background PTY without opening an iTerm2 tab.",
                },
                "raw_prompt": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, send `prompt` verbatim with NO standing Fleet rules appended (use only for filmed/stranger test sessions).",
                },
                "node": {
                    "type": "string",
                    "description": "Optional target machine node ID (e.g. 'studio' or 'macbook'). Defaults to local node.",
                },
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fleet_post_brief",
        "description": (
            "Post or update a brief in Fleet Deck's 'Briefs' tab describing what is currently awaiting the owner."
        ),
        "annotations": {
            "title": "Post Brief For Owner",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Short scannable headline of what awaits the owner."},
                "summary": {"type": "string", "description": "Clear, concise summary/decisions needed (markdown supported)."},
                "project": {"type": "string", "description": "Optional project slug/name override."},
                "options": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional quick-reply option labels for the owner to tap (up to 8; synced with `choices`).",
                },
                "choices": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "label": {"type": "string", "description": "Choice button label."},
                            "image_url": {
                                "type": "string",
                                "description": "Optional image URL or root-relative path (e.g. `/api/media/...` or `https://...`).",
                            },
                        },
                        "required": ["label"],
                    },
                    "description": "Optional structured choices with optional picture URLs (up to 8; keeps `options` in sync).",
                },
                "refs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional opaque reference strings (up to 16).",
                },
                "kind": {
                    "type": "string",
                    "enum": ["question", "blocker", "info"],
                    "default": "question",
                    "description": "Brief kind: 'question' (decision for the owner; default), 'blocker' (session stuck on login/error/lock), or 'info' (heads-up).",
                },
                "session": {"type": "string", "description": "Optional sender session name (defaults to caller session)."},
                "passkey_required": {
                    "type": "boolean",
                    "default": False,
                    "description": "Require passkey (Face ID / Touch ID) step-up confirmation to resolve remotely.",
                },
                "replace_previous": {
                    "type": "boolean",
                    "default": True,
                    "description": "Supersede this session's previous open brief card (default true).",
                },
            },
            "required": ["title", "summary"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fleet_list_briefs",
        "description": "List posted session briefs in Fleet Deck (open by default).",
        "annotations": {
            "title": "List Session Briefs",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "all": {"type": "boolean", "default": False, "description": "Include resolved/superseded briefs."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "fleet_resolve_brief",
        "description": "Mark one of Fleet Deck's awaiting-owner briefs as resolved once handled.",
        "annotations": {
            "title": "Resolve Session Brief",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "brief_id": {"type": "string", "description": "Brief ID returned by fleet_post_brief or fleet_list_briefs."},
                "resolution_note": {"type": "string", "description": "Optional short note about how it was resolved."},
            },
            "required": ["brief_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fleet_propose_spawn",
        "description": (
            "Queue a spawn proposal in Fleet Deck for the owner's explicit approval."
        ),
        "annotations": {
            "title": "Propose New Sessions",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "reason": {"type": "string", "description": "Why these sessions are needed."},
                "proposals": {
                    "type": "array",
                    "description": "List of proposed sessions.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string", "description": "Short lowercase tab name (e.g. api-tests)."},
                            "cli": {"type": "string", "enum": ["claude", "codex", "agy"], "default": "claude"},
                            "role": {"type": "string", "enum": ["worker", "director"], "default": "worker"},
                            "cwd": {"type": "string", "description": "Working directory path."},
                            "model": {"type": "string", "description": "Optional preferred model."},
                            "effort": {"type": "string", "description": "Optional reasoning effort."},
                            "prompt": {"type": "string", "description": "Full brief / starting instructions."},
                            "migrate_from": {
                                "type": "string",
                                "description": "Optional live session name/PID to gracefully stop (once idle) and resume in the new Fleet tab when approved.",
                            },
                            "resume_id": {
                                "type": "string",
                                "description": "Optional Claude/Codex session ID to resume (staged across Claude profiles automatically).",
                            },
                            "env": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Optional extra KEY=VALUE environment variables for the session.",
                            },
                            "capability_tier": {
                                "type": "string",
                                "enum": ["director", "deep-specialist", "standard-worker"],
                                "description": "Optional capability tier for provider/model routing.",
                            },
                            "needs_tags": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Optional hard capability tags (e.g. needs:custom-mcp).",
                            },
                            "handoff_path": {
                                "type": "string",
                                "description": "Optional relative path to docs/handoffs/<module>.md.",
                            },
                        },
                        "required": ["name"],
                    },
                },
            },
            "required": ["reason", "proposals"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fleet_usage",
        "description": "Check live 5h/7d usage and reset countdowns across Claude 1-4, Codex, Antigravity, GPU queue, and disk space.",
        "annotations": {
            "title": "Check Usage & Health",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


_EXPLICIT_SESSION_NAME: str = ""


def _parse_session_arg(argv: list[str] | None = None) -> str:
    args = list(sys.argv[1:] if argv is None else argv)
    for i, tok in enumerate(args):
        if tok == "--session" and i + 1 < len(args):
            return str(args[i + 1]).strip()
        if tok.startswith("--session="):
            return tok.split("=", 1)[1].strip()
    return ""


def _unique_codex_session_for_cwd(sessions: list[dict[str, Any]], cwd: str | None = None) -> str | None:
    """When launched under Codex's shared `--remote unix://` app-server-daemon, match a unique live Codex cwd."""
    try:
        cur = os.path.realpath(cwd or os.getcwd())
    except OSError:
        return None
    if not cur:
        return None
    matches: list[str] = []
    for s in sessions:
        if str(s.get("cli") or "").lower() != "codex":
            continue
        scwd = str(s.get("cwd") or "").strip()
        if not scwd:
            continue
        try:
            if os.path.realpath(scwd) == cur:
                matches.append(str(s["name"]))
        except OSError:
            continue
    return matches[0] if len(matches) == 1 else None


def _safe_agent_caller(cand: str | None) -> str | None:
    """Reject empty or owner-alias caller names so no agent MCP caller can ever impersonate the owner."""
    from .owner import is_owner_sender

    clean = (cand or "").strip()
    if not clean or is_owner_sender(clean):
        return None
    return clean


def _caller_identity() -> str:
    explicit = _safe_agent_caller(_EXPLICIT_SESSION_NAME)
    if explicit:
        return explicit
    env_name = _safe_agent_caller(os.environ.get("FLEET_SESSION_NAME"))
    if env_name:
        return env_name
    from .test_fence import test_caller_name

    tc = _safe_agent_caller(test_caller_name())
    if tc:
        return tc
    # Try matching ppid against known Fleet sessions, then unique live Codex cwd (shared app-server-daemon)
    ppid = os.getppid()
    sessions = list_sessions()
    for s in sessions:
        if s.get("child_pid") == ppid or s.get("host_pid") == ppid:
            cand = _safe_agent_caller(str(s.get("name") or ""))
            if cand:
                return cand
    by_cwd = _safe_agent_caller(_unique_codex_session_for_cwd(sessions))
    if by_cwd:
        return by_cwd
    return f"agent-pid-{ppid}"


def handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "fleet_list":
        sessions = list_sessions_via_daemon_or_local()
        slim = [
            {
                "name": s["name"],
                "cli": s["cli"],
                "account": s["account"],
                "role": s["role"],
                "state": s["state"],
                "limit": s.get("limit"),
                "node": s.get("node"),
                "node_label": s.get("node_label"),
                "blocked_dialog": s.get("blocked_dialog"),
                "cwd": s.get("cwd") or "",
                "session_id": s.get("session_id"),
                "bg_procs": s.get("bg_procs") or [],
                "cron_suspect": bool(s.get("cron_suspect")),
                "capability_tier": s.get("capability_tier") or "",
                "needs_tags": s.get("needs_tags") or [],
                "needs_chrome_ext": bool(s.get("needs_chrome_ext")),
                "can_drive_chrome": bool(s.get("can_drive_chrome")),
                "chrome_needs_restart": bool(s.get("chrome_needs_restart")),
                "managed": s["managed"],
                "sock_ok": s.get("sock_ok"),
                "sock_error": s.get("sock_error"),
                "can_interrupt": s["can_interrupt"],
                "queue_len": s.get("queue_len", 0),
            }
            for s in sessions
        ]
        pending = [
            {"id": p["id"], "requested_by": p["requested_by"], "count": len(p["items"]), "reason": p["reason"]}
            for p in list_proposals(status="pending")
        ]
        parked = list_parked_sessions(live_sessions=sessions)
        return {
            "browser_account": get_browser_account(),
            "sessions": slim,
            "parked": parked,
            "pending_proposals": pending,
        }

    if name == "fleet_send":
        to = str(args.get("to") or "")
        msg = str(args.get("message") or "")
        interrupt = bool(args.get("interrupt", False))
        as_owner = bool(args.get("as_owner", False))
        owner_ref = str(args.get("owner_ref") or "").strip() or None
        raw_files = args.get("files")
        files_list = (
            [str(f) for f in raw_files if isinstance(f, str) and str(f).strip()]
            if isinstance(raw_files, list)
            else None
        )
        sender = _caller_identity()
        from .messaging import send_message_via_daemon_or_local

        return send_message_via_daemon_or_local(
            to=to,
            message=msg,
            sender=sender,
            interrupt=interrupt,
            sender_cwd=os.getcwd(),
            agent_origin=True,
            as_owner=as_owner,
            owner_ref=owner_ref,
            files=files_list,
        )

    if name == "fleet_interrupt":
        return interrupt_session_via_daemon_or_local(str(args.get("to") or ""))

    if name == "fleet_peek":
        return peek_session_via_daemon_or_local(str(args.get("name") or ""), lines=int(args.get("lines") or 60))

    if name == "fleet_spawn":
        cwd_raw = str(args.get("cwd") or "").strip()
        if not cwd_raw and not args.get("migrate_from"):
            sender = _caller_identity()
            caller = find_session(sender)
            cwd_raw = str((caller or {}).get("cwd") or os.getcwd())
        res = spawn_via_daemon_or_local(
            name=str(args.get("name") or ""),
            cli=str(args.get("cli") or account_cli(args.get("account")) or "claude"),
            account=args.get("account") or None,
            cwd=cwd_raw,
            role=str(args.get("role") or "worker"),
            prompt=str(args.get("prompt") or ""),
            model=args.get("model") or None,
            effort=args.get("effort") or None,
            resume_id=args.get("resume_id") or None,
            migrate_from=args.get("migrate_from") or None,
            confirm_remote_restart=bool(args.get("confirm_remote_restart", False)),
            extra_env=list(args.get("env") or []) or None,
            capability_tier=args.get("capability_tier") or None,
            needs_tags=list(args.get("needs_tags") or []) or None,
            handoff_path=args.get("handoff_path") or None,
            headless=bool(args.get("headless", False)),
            raw_prompt=bool(args.get("raw_prompt", False)),
            node=args.get("node") or None,
        )
        # Never return the full fleet state dump in MCP tool output (overflows caller context)
        if isinstance(res, dict) and isinstance(res.get("state"), dict):
            res = {k: v for k, v in res.items() if k != "state"}
        return res

    if name == "fleet_post_brief":
        sender = str(args.get("session") or "").strip() or _caller_identity()
        brief = post_brief_via_daemon_or_local(
            session=sender,
            title=str(args.get("title") or ""),
            summary=str(args.get("summary") or ""),
            project=args.get("project"),
            options=list(args.get("options") or []),
            choices=args.get("choices") if isinstance(args.get("choices"), list) else None,
            refs=args.get("refs") if isinstance(args.get("refs"), list) else None,
            kind=args.get("kind"),
            passkey_required=bool(args.get("passkey_required", False)),
            replace_previous=bool(args.get("replace_previous", True)),
        )
        return {"ok": True, "brief": brief}

    if name == "fleet_list_briefs":
        status = None if args.get("all") else "open"
        return {"briefs": list_briefs(status=status)}

    if name == "fleet_resolve_brief":
        return {
            "ok": True,
            "brief": resolve_brief_via_daemon_or_local(
                str(args.get("brief_id") or ""),
                resolution_note=str(args.get("resolution_note") or ""),
                resolved_by=_caller_identity(),
                deliver=False,
                agent_origin=True,
            ),
        }

    if name == "fleet_propose_spawn":
        sender = _caller_identity()
        prop = propose_spawn(
            requested_by=sender,
            reason=str(args.get("reason") or ""),
            items=list(args.get("proposals") or []),
        )
        return {
            "ok": True,
            "proposal_id": prop["id"],
            "status": "pending_owner_approval",
            "message": (
                f"Queued proposal {prop['id']} with {len(prop['items'])} session(s) for the owner. "
                "Wait for approval (you will receive a message automatically once approved and spawned)."
            ),
        }

    if name == "fleet_usage":
        return collect_all_usage_via_daemon_or_local(force_refresh=False)

    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request and return response dict (or None for notifications)."""
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if req_id is None:
        return None

    try:
        if method == "initialize":
            client_proto = params.get("protocolVersion") or PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": client_proto if client_proto in ("2024-11-05", "2025-03-26", "2025-06-18") else PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": SERVER_INFO,
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            tname = params.get("name")
            targs = params.get("arguments") or {}
            try:
                res = handle_tool_call(str(tname), targs)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as e:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {e}"}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    except Exception as e:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32603, "message": str(e)},
        }


def main(argv: list[str] | None = None) -> int:
    global _EXPLICIT_SESSION_NAME
    parsed = _parse_session_arg(argv)
    if parsed:
        _EXPLICIT_SESSION_NAME = parsed
    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        try:
            req = json.loads(text)
        except ValueError:
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
