"""Clean Chat transcript parser, byte-offset backward pagination, and incremental SSE snapshot builder.

Produces one unified item schema across Claude, Codex, and Antigravity transcripts:
  - text: {id, kind: "text", at, role: "owner"|"agent"|"session", from?, text, client_msg_id?}
  - tool: {id, kind: "tool", at, name, label, state: "running"|"done"|"failed", input, output, cut}

Never falls back to raw PTY streams, omits thinking/reasoning blocks, strips internal
machinery, scrubs secrets from tool I/O, and pages backward across arbitrarily large
(multi-GB) transcripts using byte-offset cursors (`off:<byte>[:<sub>]`), keeping at most
one <=4 MiB window in memory at any time.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from .config import get_account, get_state_dir
from .messaging import (
    _agy_transcript_path,
    _claude_transcript_path,
    _clean_agy_user_content,
    _codex_transcript_path,
    _is_codex_boilerplate_user,
    _summarize_tool_call,
)
from .owner import is_owner_sender, list_owner_sends
from .owner_send import is_peer_injected_text

MAX_TOOL_IO_CHARS = 4000
WINDOW_READ_MAX_BYTES = 4 * 1024 * 1024  # <=4 MiB per backward seek window
TOOL_LOOKAHEAD_MAX_BYTES = 1024 * 1024  # <=1 MiB lookahead for tool_result spanning a window cut
TAIL_READ_MAX_BYTES = WINDOW_READ_MAX_BYTES
DEFAULT_PAGE_LIMIT = 40
MAX_PAGE_LIMIT = 200

_PEER_REMINDER_UNWRAP_RE = re.compile(
    r"<system-reminder(?:\s+[^>]*)?>\s*(Another Claude session\b[\s\S]*?)</system-reminder(?:\s+[^>]*)?>",
    re.IGNORECASE,
)

_XML_STRIP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<system-reminder(?:\s+[^>]*)?>.*?</system-reminder(?:\s+[^>]*)?>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<task-notification(?:\s+[^>]*)?>.*?</task-notification(?:\s+[^>]*)?>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<local-command-caveat>.*?</local-command-caveat>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<local-command-stdout>.*?</local-command-stdout>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<command-(?:name|message|args)>.*?</command-(?:name|message|args)>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<memory_citation>.*?</memory_citation>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<environment_context>.*?</environment_context>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<INSTRUCTIONS>.*?</INSTRUCTIONS>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<skills_instructions>.*?</skills_instructions>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<permissions instructions>.*?</permissions instructions>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<collaboration_mode>.*?</collaboration_mode>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<ADDITIONAL_METADATA>.*?</ADDITIONAL_METADATA>", re.DOTALL | re.IGNORECASE),
    re.compile(r"<SYSTEM_MESSAGE>.*?</SYSTEM_MESSAGE>", re.DOTALL | re.IGNORECASE),
    re.compile(r"</?USER_REQUEST>", re.IGNORECASE),
    re.compile(r"<image\s+name=\[Image\s+#\d+\][^>]*>", re.IGNORECASE),
    re.compile(r"</image>", re.IGNORECASE),
)

_TOOL_LOADED_LINE_RE = re.compile(r"^\s*Tool loaded\.?\s*$", re.IGNORECASE)
_MEMORY_CIT_LINE_RE = re.compile(r"^\s*(?:\[memory citation:[^\]]*\]|memory citation:.*)\s*$", re.IGNORECASE)
_IMAGE_PLACEHOLDER_PREFIX_RE = re.compile(r"^(?:\[Image\s+#\d+\]\s*)+", re.IGNORECASE)
_IMAGE_PLACEHOLDER_ONLY_RE = re.compile(r"^(?:\[Image\s+#\d+\]\s*)+$", re.IGNORECASE)
_IMAGE_TOKEN_RE = re.compile(r"\[Image\s+#(\d+)\]", re.IGNORECASE)
_OFFSET_CURSOR_RE = re.compile(r"^off:(\d+)(?::(\d+))?$")

_MSG_FROM_RE = re.compile(r"^\s*\[Message from ([^\]]+?)\]:\s*\n?", re.IGNORECASE)
_FLEET_INT_RE = re.compile(r"^\s*\[Fleet interrupt from ([^,\]]+?)(?:,[^\]]*)?\]:?\s*\n?", re.IGNORECASE)
_ANOTHER_CLAUDE_RE = re.compile(
    r"^\s*Another Claude session\s*\((?:fleet:)?([^)]+)\)\s*(?:sent[^:\n]*:\s*\n?|\n)",
    re.IGNORECASE,
)
_ANOTHER_CLAUDE_BARE_RE = re.compile(
    r"^\s*Another Claude session\s+sent a message(?:\s+while you were working)?:\s*\n?",
    re.IGNORECASE,
)
_ANOTHER_CLAUDE_FOOTER_RE = re.compile(
    r"\n*\s*This came from another Claude session\s*[—–-][^\n]*\s*$",
    re.IGNORECASE,
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"\b(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}\b", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk-ant-|sk-proj-|sk-[A-Za-z0-9])[A-Za-z0-9_\-]{12,}\b"), "[REDACTED]"),
    (re.compile(r"\b(?:ghp_|gho_|ghu_|ghs_|github_pat_|xoxb-|xoxp-|xapp-)[A-Za-z0-9_\-]{12,}\b"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    (
        re.compile(
            r'((?:"?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret|password|passwd|private[_-]?key|owner[_-]?token)"?\s*[:=]\s*["\']?))([^"\'\s,}\]]{6,})',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)


def scrub_tool_text(raw: Any, *, max_chars: int = MAX_TOOL_IO_CHARS) -> tuple[str, bool]:
    """Convert tool input/output to plain text, scrub secrets, and cap at `max_chars`."""
    if raw is None:
        return "", False
    if isinstance(raw, str):
        text = raw
    elif isinstance(raw, (dict, list)):
        try:
            text = json.dumps(raw, ensure_ascii=False, indent=2)
        except Exception:
            text = str(raw)
    else:
        text = str(raw)

    for pat, repl in _SECRET_PATTERNS:
        text = pat.sub(repl, text)

    text = text.strip("\r\n")
    if len(text) > max_chars:
        return text[:max_chars].rstrip(), True
    return text, False


def _strip_chat_machinery(raw: str) -> tuple[str, str | None, bool]:
    """Strip internal XML/envelope machinery from raw text.

    Returns `(clean_text, envelope_sender_or_none, had_peer_envelope)`.
    """
    txt = str(raw or "")
    env_sender: str | None = None
    had_peer_env = False

    # First unwrap "at work" peer socket messages wrapped in `<system-reminder id="...">Another Claude session ...`
    # so stripping remaining `<system-reminder>` tags never deletes peer message bodies.
    unwrapped, n_unwrapped = _PEER_REMINDER_UNWRAP_RE.subn(r"\1", txt)
    if n_unwrapped:
        txt = unwrapped
        had_peer_env = True

    for pat in _XML_STRIP_PATTERNS:
        txt = pat.sub("", txt)

    m_ac = _ANOTHER_CLAUDE_RE.match(txt)
    if m_ac:
        env_sender = m_ac.group(1).strip()
        had_peer_env = True
        txt = txt[m_ac.end() :]
    else:
        m_acb = _ANOTHER_CLAUDE_BARE_RE.match(txt)
        if m_acb:
            had_peer_env = True
            txt = txt[m_acb.end() :]

    if had_peer_env or "This came from another Claude session" in txt:
        txt, n_foot = _ANOTHER_CLAUDE_FOOTER_RE.subn("", txt)
        if n_foot:
            had_peer_env = True

    m_mf = _MSG_FROM_RE.match(txt)
    if m_mf:
        env_sender = m_mf.group(1).strip()
        had_peer_env = True
        txt = txt[m_mf.end() :]
    else:
        m_fi = _FLEET_INT_RE.match(txt)
        if m_fi:
            env_sender = m_fi.group(1).strip()
            had_peer_env = True
            txt = txt[m_fi.end() :]

    out_lines: list[str] = []
    for ln in txt.splitlines():
        if _TOOL_LOADED_LINE_RE.match(ln):
            continue
        if _MEMORY_CIT_LINE_RE.match(ln):
            continue
        out_lines.append(ln)
    clean = "\n".join(out_lines).strip()
    return clean, env_sender, had_peer_env


def _normalize_image_only_text(text: str) -> str | None:
    s = str(text or "").strip()
    if not s or not _IMAGE_PLACEHOLDER_ONLY_RE.match(s):
        return None
    nums = _IMAGE_TOKEN_RE.findall(s)
    if not nums:
        return None
    return " ".join(f"[Image #{n}]" for n in nums)


def _load_recorded_owner_index(session_name: str, *, state_dir: Path | None = None) -> tuple[dict[str, dict[str, Any]], set[str]]:
    """Return `(text_norm -> owner_send_entry, audit_text_sha256_set)` for strict `role: 'owner'` matching."""
    by_text: dict[str, dict[str, Any]] = {}
    for row in list_owner_sends(session_name, limit=50):
        t = str(row.get("text") or "").strip()
        if t:
            by_text[t] = row
            img_norm = _normalize_image_only_text(t)
            if img_norm and img_norm not in by_text:
                by_text[img_norm] = row

    audit_shas: set[str] = set()
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    audit_path = sd / "logs" / "owner-send-audit.jsonl"
    sname_low = str(session_name or "").strip().lower()
    if audit_path.is_file():
        try:
            with audit_path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    ln = line.strip()
                    if not ln.startswith("{"):
                        continue
                    try:
                        rec = json.loads(ln)
                    except ValueError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    if str(rec.get("seat") or "").strip().lower() != sname_low:
                        continue
                    res = rec.get("result")
                    if isinstance(res, dict) and res.get("ok"):
                        sha = str(rec.get("text_sha256") or "").strip()
                        if sha:
                            audit_shas.add(sha)
        except OSError:
            pass
    return by_text, audit_shas


def _classify_user_turn_role(
    clean_text: str,
    *,
    session_name: str,
    env_sender: str | None,
    had_peer_env: bool,
    claude_origin: Any = None,
    claude_is_meta: bool = False,
    owner_by_text: dict[str, dict[str, Any]],
    audit_shas: set[str],
    state_dir: Path | None = None,
) -> tuple[str, str | None, str | None, list[dict[str, Any]] | None, str | None]:
    """Return `(role, from_name, client_msg_id, files, display_text)` avoiding false 'owner' labels."""
    norm = clean_text.strip()
    norm_no_imgs = _IMAGE_PLACEHOLDER_PREFIX_RE.sub("", norm).strip()
    norm_img_only = _normalize_image_only_text(norm)
    matched_owner = (
        owner_by_text.get(norm)
        or (owner_by_text.get(norm_no_imgs) if norm_no_imgs else None)
        or (owner_by_text.get(norm_img_only) if norm_img_only else None)
    )
    matched_cid = str(matched_owner.get("client_msg_id") or "").strip() if isinstance(matched_owner, dict) else None
    if matched_cid == "":
        matched_cid = None
    raw_files = matched_owner.get("files") if isinstance(matched_owner, dict) else None
    matched_files = raw_files if (isinstance(raw_files, list) and raw_files) else None
    matched_display = (
        str(matched_owner["display_text"])
        if (isinstance(matched_owner, dict) and "display_text" in matched_owner and matched_owner["display_text"] is not None)
        else None
    )
    norm_shas = {hashlib.sha256(norm.encode("utf-8")).hexdigest()}
    if norm_no_imgs:
        norm_shas.add(hashlib.sha256(norm_no_imgs.encode("utf-8")).hexdigest())
    if norm_img_only:
        norm_shas.add(hashlib.sha256(norm_img_only.encode("utf-8")).hexdigest())

    origin_kind = ""
    origin_from = ""
    if isinstance(claude_origin, dict):
        origin_kind = str(claude_origin.get("kind") or "").strip().lower()
        origin_from = str(claude_origin.get("from") or "").strip()
        if origin_from.lower().startswith("fleet:"):
            origin_from = origin_from[6:].strip()

    if had_peer_env or origin_kind == "peer":
        eff_from = (env_sender or origin_from or "").strip()
        if eff_from and is_owner_sender(eff_from):
            if matched_owner is not None or bool(norm_shas & audit_shas):
                return "owner", None, matched_cid, matched_files, matched_display
            return "session", None, None, None, None
        return "session", (eff_from or None), None, None, None

    if matched_owner is not None or bool(norm_shas & audit_shas):
        return "owner", None, matched_cid, matched_files, matched_display

    if origin_kind == "human" and not claude_is_meta:
        if not is_peer_injected_text(norm, target_session=session_name, state_dir=state_dir):
            return "owner", None, None, None, None

    return "session", None, None, None, None


def resolve_session_transcript_path(sess: dict[str, Any]) -> Path | None:
    """Resolve the transcript file path for Claude, Codex, or AGY (filling config_dir from accounts if missing)."""
    cli = str(sess.get("cli") or "").strip().lower()
    if cli == "claude":
        eff = dict(sess)
        if not eff.get("config_dir") and eff.get("account"):
            acc = get_account(str(eff["account"]))
            if isinstance(acc, dict) and acc.get("config_dir"):
                eff["config_dir"] = str(acc["config_dir"])
        return _claude_transcript_path(eff)
    if cli == "codex":
        return _codex_transcript_path(sess)
    if cli == "agy":
        return _agy_transcript_path(sess)
    return None


def _stable_hash_id(prefix: str, *parts: Any) -> str:
    raw = "|".join(str(p or "") for p in parts)
    return f"{prefix}:{hashlib.sha1(raw.encode('utf-8')).hexdigest()[:16]}"


def _extract_tool_description(raw_input: Any) -> str | None:
    """Return the tool's own one-line plain description (scrubbed), or None if absent."""
    inp = raw_input
    if isinstance(inp, str):
        s = inp.strip()
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    inp = parsed
            except ValueError:
                inp = None
    if not isinstance(inp, dict):
        return None
    raw_desc = inp.get("description") or inp.get("toolSummary")
    if not isinstance(raw_desc, str) or not raw_desc.strip():
        return None
    one_line = re.sub(r"\s+", " ", raw_desc).strip()
    scrubbed, _ = scrub_tool_text(one_line, max_chars=240)
    return scrubbed or None


def _summarize_tool_fields(tname: str, raw_input: Any) -> tuple[str, str | None, str, str]:
    """Return `(label, description, detail, summary)` for a Clean Chat tool item (all secret-scrubbed, <=120 chars)."""
    summ = _summarize_tool_call(tname, raw_input)
    lbl = str(summ.get("label") or tname).strip()
    raw_det = str(summ.get("detail") or "").strip()
    det = ""
    if raw_det:
        det_one = re.sub(r"\s+", " ", raw_det).strip()
        det, _ = scrub_tool_text(det_one, max_chars=120)
    if det and det not in lbl:
        full = f"{lbl} {det}"
    else:
        full = lbl or tname
    full_scrub, _ = scrub_tool_text(full, max_chars=120)
    desc = _extract_tool_description(raw_input)

    # Plain human summary (<=120 chars, secrets scrubbed):
    # tool description when present, else "Run: <cmd>" / "Patch <file>" / "Look at <img" / "Wait/Type" / "Run a script" / short label.
    if desc:
        summary = desc[:120]
    else:
        low_lbl = lbl.lower()
        low_name = str(tname or "").strip().lower()
        if low_lbl == "write_stdin":
            summary = "Type into a command" if det else "Wait for a command"
        elif low_lbl == "view_image":
            summary = f"Look at {det}"[:120] if det else "Look at an image"
        elif low_lbl == "apply_patch" and det:
            summary = f"Patch {det}"[:120]
        elif (low_lbl in ("bash", "run_command", "exec_command", "shell", "exec") or low_name == "exec") and det:
            summary = f"Run: {det}"[:120]
        elif low_lbl == "exec" or low_name == "exec":
            summary = "Run a script"
        else:
            summary = full_scrub[:120]
    summary_scrub, _ = scrub_tool_text(summary, max_chars=120)
    return full_scrub[:120], desc, det, summary_scrub[:120]


def _format_tool_label(tname: str, raw_input: Any) -> str:
    label, _, _, _ = _summarize_tool_fields(tname, raw_input)
    return label


def _extract_tool_result_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out: list[str] = []
        for blk in content:
            if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                out.append(blk["text"])
            elif isinstance(blk, str):
                out.append(blk)
        return "\n".join(out)
    if content is None:
        return ""
    return str(content)


def _line_maybe_relevant(cli: str, raw_line: bytes) -> bool:
    """Cheap C-level substring pre-filter to skip giant filler lines before json.loads()."""
    if not raw_line.startswith(b"{"):
        return False
    if cli == "claude":
        return (b'"user"' in raw_line) or (b'"assistant"' in raw_line)
    if cli == "codex":
        return b'"response_item"' in raw_line
    if cli == "agy":
        return (b'"USER_INPUT"' in raw_line) or (b'"PLANNER_RESPONSE"' in raw_line) or (b'"TOOL_RESULT"' in raw_line)
    return True


def _parse_claude_items_indexed(
    rows: list[tuple[int, dict[str, Any]]],
    *,
    session_name: str,
    owner_by_text: dict[str, dict[str, Any]],
    audit_shas: set[str],
    state_dir: Path | None = None,
    lookahead_rows: list[dict[str, Any]] | None = None,
) -> list[tuple[int, int, dict[str, Any]]]:
    items: list[tuple[int, int, dict[str, Any]]] = []
    tools_by_id: dict[str, dict[str, Any]] = {}

    for line_off, d in rows:
        t = d.get("type")
        if t not in ("user", "assistant"):
            continue
        if d.get("isCompactSummary") or d.get("isVisibleInTranscriptOnly"):
            continue
        ts = d.get("timestamp")
        at = str(ts) if isinstance(ts, str) and ts.strip() else None
        uid = str(d.get("uuid") or "").strip()
        msg = d.get("message") if isinstance(d.get("message"), dict) else {}
        content = msg.get("content")
        sub_idx = 0

        if t == "user":
            img_count = 0
            if isinstance(content, list):
                text_parts: list[str] = []
                for blk in content:
                    if not isinstance(blk, dict):
                        continue
                    bt = blk.get("type")
                    if bt == "tool_result":
                        tuid = str(blk.get("tool_use_id") or "").strip()
                        tool_it = tools_by_id.get(tuid)
                        if tool_it is not None:
                            out_txt, out_cut = scrub_tool_text(_extract_tool_result_text(blk.get("content")))
                            tool_it["output"] = out_txt
                            tool_it["state"] = "failed" if bool(blk.get("is_error")) else "done"
                            if out_cut:
                                tool_it["cut"] = True
                    elif bt == "image":
                        img_count += 1
                    elif bt == "text" and isinstance(blk.get("text"), str):
                        text_parts.append(blk["text"])
                raw_txt = "\n\n".join(text_parts)
            elif isinstance(content, str):
                raw_txt = content
            else:
                raw_txt = ""

            if not raw_txt.strip() and img_count > 0:
                raw_txt = " ".join(f"[Image #{i + 1}]" for i in range(img_count))
            if not raw_txt.strip():
                continue
            if d.get("isMeta") and not (isinstance(d.get("origin"), dict) and d["origin"].get("kind") == "peer"):
                continue
            clean_txt, env_sender, had_peer = _strip_chat_machinery(raw_txt)
            if not clean_txt and img_count > 0:
                clean_txt = " ".join(f"[Image #{i + 1}]" for i in range(img_count))
            if not clean_txt:
                continue
            role, from_name, cid, files_meta, display_txt = _classify_user_turn_role(
                clean_txt,
                session_name=session_name,
                env_sender=env_sender,
                had_peer_env=had_peer,
                claude_origin=d.get("origin"),
                claude_is_meta=bool(d.get("isMeta")),
                owner_by_text=owner_by_text,
                audit_shas=audit_shas,
                state_dir=state_dir,
            )
            item_id = f"cl:{uid}" if uid else _stable_hash_id("cl", at, line_off, clean_txt[:120])
            shown_txt = display_txt if (role == "owner" and files_meta and display_txt is not None) else clean_txt
            entry: dict[str, Any] = {
                "id": item_id,
                "kind": "text",
                "at": at,
                "role": role,
                "text": shown_txt,
            }
            if role == "session":
                entry["from"] = from_name
            if cid:
                entry["client_msg_id"] = cid
            if files_meta:
                entry["files"] = files_meta
            items.append((line_off, sub_idx, entry))
            continue

        blocks = content if isinstance(content, list) else ([{"type": "text", "text": content}] if isinstance(content, str) else [])
        text_buf: list[str] = []
        text_seq = 0

        def _flush_text() -> None:
            nonlocal text_seq, sub_idx
            if not text_buf:
                return
            joined = "\n\n".join(text_buf)
            text_buf.clear()
            clean_a, _, _ = _strip_chat_machinery(joined)
            if not clean_a:
                return
            item_id = f"cl:{uid}:t{text_seq}" if (uid and text_seq > 0) else (f"cl:{uid}" if uid else _stable_hash_id("cla", at, line_off, text_seq, clean_a[:120]))
            text_seq += 1
            items.append((
                line_off,
                sub_idx,
                {
                    "id": item_id,
                    "kind": "text",
                    "at": at,
                    "role": "agent",
                    "text": clean_a,
                },
            ))
            sub_idx += 1

        for b_i, blk in enumerate(blocks):
            if not isinstance(blk, dict):
                continue
            bt = blk.get("type")
            if bt == "thinking":
                continue
            if bt == "text" and isinstance(blk.get("text"), str):
                if blk["text"].strip():
                    text_buf.append(blk["text"])
            elif bt == "tool_use" and blk.get("name"):
                _flush_text()
                tuid = str(blk.get("id") or "").strip()
                tname = str(blk["name"])
                raw_in = blk.get("input")
                in_txt, in_cut = scrub_tool_text(raw_in)
                tid = f"clt:{tuid}" if tuid else _stable_hash_id("clt", uid or line_off, b_i, tname)
                t_label, t_desc, t_detail, t_summary = _summarize_tool_fields(tname, raw_in)
                tool_item: dict[str, Any] = {
                    "id": tid,
                    "kind": "tool",
                    "at": at,
                    "name": tname,
                    "label": t_label,
                    "description": t_desc,
                    "detail": t_detail,
                    "summary": t_summary,
                    "state": "running",
                    "input": in_txt,
                    "output": "",
                    "cut": bool(in_cut),
                }
                if tuid:
                    tools_by_id[tuid] = tool_item
                items.append((line_off, sub_idx, tool_item))
                sub_idx += 1
        _flush_text()

    # Apply bounded lookahead tool_results for tools whose result fell right across a window boundary
    if lookahead_rows and tools_by_id:
        for d in lookahead_rows:
            if d.get("type") != "user":
                continue
            msg = d.get("message") if isinstance(d.get("message"), dict) else {}
            content = msg.get("content")
            if not isinstance(content, list):
                continue
            for blk in content:
                if not isinstance(blk, dict) or blk.get("type") != "tool_result":
                    continue
                tuid = str(blk.get("tool_use_id") or "").strip()
                tool_it = tools_by_id.get(tuid)
                if tool_it is not None and tool_it["state"] == "running":
                    out_txt, out_cut = scrub_tool_text(_extract_tool_result_text(blk.get("content")))
                    tool_it["output"] = out_txt
                    tool_it["state"] = "failed" if bool(blk.get("is_error")) else "done"
                    if out_cut or bool(blk.get("_truncated")):
                        tool_it["cut"] = True

    return items


def _parse_codex_items_indexed(
    rows: list[tuple[int, dict[str, Any]]],
    *,
    session_name: str,
    owner_by_text: dict[str, dict[str, Any]],
    audit_shas: set[str],
    state_dir: Path | None = None,
    lookahead_rows: list[dict[str, Any]] | None = None,
) -> list[tuple[int, int, dict[str, Any]]]:
    items: list[tuple[int, int, dict[str, Any]]] = []
    tools_by_call_id: dict[str, dict[str, Any]] = {}

    for line_off, d in rows:
        if d.get("type") != "response_item":
            continue
        p = d.get("payload")
        if not isinstance(p, dict):
            continue
        ptype = p.get("type")
        ts = d.get("timestamp")
        at = str(ts) if isinstance(ts, str) and ts.strip() else None

        if ptype == "reasoning":
            continue

        if ptype in ("function_call", "custom_tool_call"):
            call_id = str(p.get("call_id") or p.get("id") or "").strip()
            tname = str(p.get("name") or "tool")
            raw_args = p.get("arguments") if p.get("arguments") is not None else p.get("input")
            parsed_args: Any = raw_args
            if isinstance(raw_args, str):
                try:
                    parsed_args = json.loads(raw_args)
                except ValueError:
                    parsed_args = raw_args
            in_txt, in_cut = scrub_tool_text(parsed_args)
            tid = f"cxt:{call_id}" if call_id else _stable_hash_id("cxt", at, line_off, tname)
            t_label, t_desc, t_detail, t_summary = _summarize_tool_fields(tname, parsed_args)
            tool_item: dict[str, Any] = {
                "id": tid,
                "kind": "tool",
                "at": at,
                "name": tname,
                "label": t_label,
                "description": t_desc,
                "detail": t_detail,
                "summary": t_summary,
                "state": "running",
                "input": in_txt,
                "output": "",
                "cut": bool(in_cut),
            }
            if call_id:
                tools_by_call_id[call_id] = tool_item
            items.append((line_off, 0, tool_item))
            continue

        if ptype in ("function_call_output", "custom_tool_call_output"):
            call_id = str(p.get("call_id") or "").strip()
            tool_it = tools_by_call_id.get(call_id)
            if tool_it is not None:
                raw_out = p.get("output")
                out_txt, out_cut = scrub_tool_text(raw_out)
                failed = False
                if isinstance(raw_out, str):
                    m_rc = re.search(r"exited with code\s+(-?\d+)", raw_out, re.IGNORECASE)
                    if m_rc and m_rc.group(1) != "0":
                        failed = True
                elif isinstance(raw_out, dict) and raw_out.get("is_error"):
                    failed = True
                tool_it["output"] = out_txt
                tool_it["state"] = "failed" if failed else "done"
                if out_cut:
                    tool_it["cut"] = True
            continue

        if ptype != "message":
            continue
        role_raw = p.get("role")
        if role_raw not in ("user", "assistant"):
            continue
        content = p.get("content") if isinstance(p.get("content"), list) else []
        text_parts: list[str] = []
        img_count = 0
        for c in content:
            if not isinstance(c, dict):
                continue
            ct = c.get("type")
            if ct == "input_image":
                img_count += 1
            elif ct in ("input_text", "output_text", "text") and isinstance(c.get("text"), str):
                text_parts.append(c["text"])
        raw_txt = "\n".join(x for x in text_parts if x.strip())
        if not raw_txt.strip() and img_count > 0:
            raw_txt = " ".join(f"[Image #{i + 1}]" for i in range(img_count))
        if not raw_txt.strip():
            continue
        if role_raw == "user" and _is_codex_boilerplate_user(raw_txt):
            continue

        clean_txt, env_sender, had_peer = _strip_chat_machinery(raw_txt)
        if not clean_txt and img_count > 0:
            clean_txt = " ".join(f"[Image #{i + 1}]" for i in range(img_count))
        if not clean_txt:
            continue
        msg_id_raw = str(p.get("id") or "").strip()
        item_id = f"cx:{msg_id_raw}" if msg_id_raw else _stable_hash_id("cx", role_raw, at, line_off, clean_txt[:120])

        if role_raw == "assistant":
            items.append((
                line_off,
                0,
                {
                    "id": item_id,
                    "kind": "text",
                    "at": at,
                    "role": "agent",
                    "text": clean_txt,
                },
            ))
        else:
            role, from_name, cid, files_meta, display_txt = _classify_user_turn_role(
                clean_txt,
                session_name=session_name,
                env_sender=env_sender,
                had_peer_env=had_peer,
                owner_by_text=owner_by_text,
                audit_shas=audit_shas,
                state_dir=state_dir,
            )
            shown_txt = display_txt if (role == "owner" and files_meta and display_txt is not None) else clean_txt
            entry: dict[str, Any] = {
                "id": item_id,
                "kind": "text",
                "at": at,
                "role": role,
                "text": shown_txt,
            }
            if role == "session":
                entry["from"] = from_name
            if cid:
                entry["client_msg_id"] = cid
            if files_meta:
                entry["files"] = files_meta
            items.append((line_off, 0, entry))

    if lookahead_rows and tools_by_call_id:
        for d in lookahead_rows:
            if d.get("type") != "response_item":
                continue
            p = d.get("payload")
            if not isinstance(p, dict) or p.get("type") not in ("function_call_output", "custom_tool_call_output"):
                continue
            call_id = str(p.get("call_id") or "").strip()
            tool_it = tools_by_call_id.get(call_id)
            if tool_it is not None and tool_it["state"] == "running":
                raw_out = p.get("output")
                out_txt, out_cut = scrub_tool_text(raw_out)
                failed = False
                if isinstance(raw_out, str):
                    m_rc = re.search(r"exited with code\s+(-?\d+)", raw_out, re.IGNORECASE)
                    if m_rc and m_rc.group(1) != "0":
                        failed = True
                elif isinstance(raw_out, dict) and raw_out.get("is_error"):
                    failed = True
                tool_it["output"] = out_txt
                tool_it["state"] = "failed" if failed else "done"
                if out_cut or bool(p.get("_truncated")):
                    tool_it["cut"] = True

    return items


def _parse_agy_items_indexed(
    rows: list[tuple[int, dict[str, Any]]],
    *,
    session_name: str,
    owner_by_text: dict[str, dict[str, Any]],
    audit_shas: set[str],
    state_dir: Path | None = None,
    lookahead_rows: list[dict[str, Any]] | None = None,
) -> list[tuple[int, int, dict[str, Any]]]:
    items: list[tuple[int, int, dict[str, Any]]] = []
    pending_tools: list[dict[str, Any]] = []

    for line_off, d in rows:
        tp = d.get("type")
        step_idx = d.get("step_index")
        ts = d.get("created_at")
        at = str(ts) if isinstance(ts, str) and ts.strip() else None

        if tp == "USER_INPUT":
            for pt in pending_tools:
                if pt["state"] == "running":
                    pt["state"] = "done"
            pending_tools.clear()
            raw_txt = _clean_agy_user_content(str(d.get("content") or ""))
            clean_txt, env_sender, had_peer = _strip_chat_machinery(raw_txt)
            if not clean_txt:
                continue
            role, from_name, cid, files_meta, display_txt = _classify_user_turn_role(
                clean_txt,
                session_name=session_name,
                env_sender=env_sender,
                had_peer_env=had_peer,
                owner_by_text=owner_by_text,
                audit_shas=audit_shas,
                state_dir=state_dir,
            )
            item_id = f"ag:{step_idx}" if step_idx is not None else _stable_hash_id("ag", at, line_off, clean_txt[:120])
            shown_txt = display_txt if (role == "owner" and files_meta and display_txt is not None) else clean_txt
            entry: dict[str, Any] = {
                "id": item_id,
                "kind": "text",
                "at": at,
                "role": role,
                "text": shown_txt,
            }
            if role == "session":
                entry["from"] = from_name
            if cid:
                entry["client_msg_id"] = cid
            if files_meta:
                entry["files"] = files_meta
            items.append((line_off, 0, entry))
            continue

        if tp == "TOOL_RESULT":
            if pending_tools:
                pt = pending_tools.pop(0)
                out_txt, out_cut = scrub_tool_text(d.get("output") or d.get("content") or d.get("result"))
                pt["output"] = out_txt
                pt["state"] = "failed" if bool(d.get("is_error") or d.get("error")) else "done"
                if out_cut:
                    pt["cut"] = True
            continue

        if tp == "PLANNER_RESPONSE":
            for pt in pending_tools:
                if pt["state"] == "running":
                    pt["state"] = "done"
            pending_tools.clear()
            sub_idx = 0

            raw_content = str(d.get("content") or "")
            clean_a, _, _ = _strip_chat_machinery(raw_content)
            if clean_a:
                item_id = f"ag:{step_idx}" if step_idx is not None else _stable_hash_id("aga", at, line_off, clean_a[:120])
                items.append((
                    line_off,
                    sub_idx,
                    {
                        "id": item_id,
                        "kind": "text",
                        "at": at,
                        "role": "agent",
                        "text": clean_a,
                    },
                ))
                sub_idx += 1
            for tc_i, tc in enumerate(d.get("tool_calls") or []):
                if not isinstance(tc, dict) or not tc.get("name"):
                    continue
                tname = str(tc["name"])
                targs = tc.get("args") if tc.get("args") is not None else tc.get("arguments")
                in_txt, in_cut = scrub_tool_text(targs)
                tid = f"agt:{step_idx}:{tc_i}" if step_idx is not None else _stable_hash_id("agt", at, line_off, tc_i, tname)
                is_done = str(d.get("status") or "").upper() == "DONE"
                t_label, t_desc, t_detail, t_summary = _summarize_tool_fields(tname, targs)
                tool_item: dict[str, Any] = {
                    "id": tid,
                    "kind": "tool",
                    "at": at,
                    "name": tname,
                    "label": t_label,
                    "description": t_desc,
                    "detail": t_detail,
                    "summary": t_summary,
                    "state": "done" if is_done else "running",
                    "input": in_txt,
                    "output": "",
                    "cut": bool(in_cut),
                }
                items.append((line_off, sub_idx, tool_item))
                sub_idx += 1
                if not is_done:
                    pending_tools.append(tool_item)

    if lookahead_rows and pending_tools:
        for d in lookahead_rows:
            if d.get("type") == "TOOL_RESULT" and pending_tools:
                pt = pending_tools.pop(0)
                out_txt, out_cut = scrub_tool_text(d.get("output") or d.get("content") or d.get("result"))
                pt["output"] = out_txt
                pt["state"] = "failed" if bool(d.get("is_error") or d.get("error")) else "done"
                if out_cut:
                    pt["cut"] = True
            elif d.get("type") in ("USER_INPUT", "PLANNER_RESPONSE"):
                for pt in pending_tools:
                    if pt["state"] == "running":
                        pt["state"] = "done"
                pending_tools.clear()
                break

    return items


def _parse_window_rows(
    cli: str,
    rows: list[tuple[int, dict[str, Any]]],
    *,
    session_name: str,
    owner_by_text: dict[str, dict[str, Any]],
    audit_shas: set[str],
    state_dir: Path | None = None,
    lookahead_rows: list[dict[str, Any]] | None = None,
) -> list[tuple[int, int, dict[str, Any]]]:
    if cli == "claude":
        return _parse_claude_items_indexed(
            rows,
            session_name=session_name,
            owner_by_text=owner_by_text,
            audit_shas=audit_shas,
            state_dir=state_dir,
            lookahead_rows=lookahead_rows,
        )
    if cli == "codex":
        return _parse_codex_items_indexed(
            rows,
            session_name=session_name,
            owner_by_text=owner_by_text,
            audit_shas=audit_shas,
            state_dir=state_dir,
            lookahead_rows=lookahead_rows,
        )
    if cli == "agy":
        return _parse_agy_items_indexed(
            rows,
            session_name=session_name,
            owner_by_text=owner_by_text,
            audit_shas=audit_shas,
            state_dir=state_dir,
            lookahead_rows=lookahead_rows,
        )
    return []


def _find_prev_newline_offset(fh: Any, before_pos: int, chunk_bytes: int = 262144) -> int:
    """Walk backwards from `before_pos` in bounded chunks to find the line start of an oversized (>4 MiB) line."""
    pos = before_pos
    while pos > 0:
        step = min(chunk_bytes, pos)
        pos -= step
        fh.seek(pos)
        buf = fh.read(step)
        nl = buf.rfind(b"\n")
        if nl >= 0:
            return pos + nl + 1
    return 0


def _decode_json_string_prefix(raw_escaped: str) -> str:
    """Safely unescape a possibly-truncated JSON string body (no surrounding quotes)."""
    # Strip trailing unfinished escape sequence so json.loads can decode cleanly
    s = raw_escaped
    while s.endswith("\\"):
        s = s[:-1]
    if "\\u" in s[-6:]:
        s = re.sub(r"\\u[0-9a-fA-F]{0,3}$", "", s)
    try:
        return json.loads(f'"{s}"')
    except ValueError:
        return s.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')


def _extract_oversized_tool_result_stub(raw_prefix: bytes) -> dict[str, Any] | None:
    """Extract a bounded lookahead stub from the first <=32 KiB of a giant (>1 MiB) tool_result JSONL line."""
    head = raw_prefix[:32768].decode("utf-8", errors="replace")
    if '"tool_result"' in head and '"tool_use_id"' in head:
        m_id = re.search(r'"tool_use_id"\s*:\s*"([^"]+)"', head)
        if m_id:
            tuid = m_id.group(1)
            m_err = re.search(r'"is_error"\s*:\s*(true|false)', head)
            is_err = bool(m_err and m_err.group(1) == "true")
            m_con = re.search(r'"content"\s*:\s*"((?:[^"\\]|\\.){0,12000})', head)
            if not m_con:
                m_con = re.search(r'"text"\s*:\s*"((?:[^"\\]|\\.){0,12000})', head[m_id.start():])
            out_prefix = _decode_json_string_prefix(m_con.group(1)) if m_con else ""
            return {
                "type": "user",
                "message": {
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": tuid,
                        "is_error": is_err,
                        "content": out_prefix,
                        "_truncated": True,
                    }]
                },
            }
    if ("function_call_output" in head or "custom_tool_call_output" in head) and '"call_id"' in head:
        m_cid = re.search(r'"call_id"\s*:\s*"([^"]+)"', head)
        if m_cid:
            cid = m_cid.group(1)
            m_out = re.search(r'"output"\s*:\s*"((?:[^"\\]|\\.){0,12000})', head)
            out_prefix = _decode_json_string_prefix(m_out.group(1)) if m_out else ""
            return {
                "type": "response_item",
                "payload": {
                    "type": "function_call_output",
                    "call_id": cid,
                    "output": out_prefix,
                    "_truncated": True,
                },
            }
    return None


def _read_tool_lookahead(fh: Any, *, start_pos: int, file_size: int) -> list[dict[str, Any]]:
    """Bounded <=1 MiB lookahead past `start_pos` ONLY to resolve tool_result lines across a window/line cut."""
    lookahead: list[dict[str, Any]] = []
    if start_pos >= file_size:
        return lookahead
    la_end = min(file_size, start_pos + TOOL_LOOKAHEAD_MAX_BYTES)
    fh.seek(start_pos)
    la_pos = start_pos
    while la_pos < la_end:
        raw_la = fh.readline(la_end - la_pos)
        if not raw_la:
            break
        if not raw_la.endswith(b"\n"):
            # Giant single tool_result line (>1 MiB): extract its ID + output prefix in <=32 KiB without loading whole!
            stub = _extract_oversized_tool_result_stub(raw_la)
            if stub is not None:
                lookahead.append(stub)
            break
        la_pos = fh.tell()
        ln_la = raw_la.strip()
        if (b"tool_result" in ln_la) or (b"_call_output" in ln_la) or (b"TOOL_RESULT" in ln_la):
            try:
                obj_la = json.loads(ln_la.decode("utf-8", errors="replace"))
            except ValueError:
                obj_la = None
            if isinstance(obj_la, dict):
                lookahead.append(obj_la)
    return lookahead


def _read_bounded_window(
    fh: Any,
    *,
    cli: str,
    cursor_end: int,
    file_size: int,
    window_bytes: int = WINDOW_READ_MAX_BYTES,
) -> tuple[int, list[tuple[int, dict[str, Any]]], list[dict[str, Any]]]:
    """Read at most `window_bytes` ending at `cursor_end`, aligned to a complete line start.

    Returns `(aligned_start, rows_with_offsets, lookahead_rows)`. Never keeps >1 window in memory.
    """
    win_start = max(0, cursor_end - window_bytes)
    fh.seek(win_start)
    if win_start > 0:
        # Discard partial line that began before `win_start`; it will be read whole on the next older window.
        fh.readline(cursor_end - win_start + 1)
        aligned_start = fh.tell()
        if aligned_start >= cursor_end:
            # A single JSONL line spanned >= `window_bytes`: step back cleanly past its start without loading it whole.
            line_start = _find_prev_newline_offset(fh, win_start)
            return line_start, [], []
    else:
        aligned_start = 0

    rows: list[tuple[int, dict[str, Any]]] = []
    pos = aligned_start
    while pos < cursor_end:
        rem = cursor_end - pos
        raw_line = fh.readline(min(rem, window_bytes))
        if not raw_line:
            break
        next_pos = fh.tell()
        if next_pos <= pos:
            break
        ln_bytes = raw_line.strip()
        if _line_maybe_relevant(cli, ln_bytes):
            try:
                obj = json.loads(ln_bytes.decode("utf-8", errors="replace"))
            except ValueError:
                obj = None
            if isinstance(obj, dict):
                rows.append((pos, obj))
        pos = next_pos

    lookahead = _read_tool_lookahead(fh, start_pos=cursor_end, file_size=file_size)
    return aligned_start, rows, lookahead


def _locate_item_id_backward(
    fh: Any,
    *,
    cli: str,
    file_size: int,
    target_id: str,
    session_name: str,
    owner_by_text: dict[str, dict[str, Any]],
    audit_shas: set[str],
    state_dir: Path | None = None,
    window_bytes: int = WINDOW_READ_MAX_BYTES,
) -> tuple[int, int] | None:
    """Locate `(line_start_offset, sub_idx)` for an item ID by scanning backwards in bounded <=4 MiB windows."""
    cursor_end = file_size
    while cursor_end > 0:
        aligned_start, rows, lookahead = _read_bounded_window(
            fh, cli=cli, cursor_end=cursor_end, file_size=file_size, window_bytes=window_bytes
        )
        parsed = _parse_window_rows(
            cli,
            rows,
            session_name=session_name,
            owner_by_text=owner_by_text,
            audit_shas=audit_shas,
            state_dir=state_dir,
            lookahead_rows=lookahead,
        )
        rows.clear()
        lookahead.clear()
        for off, sub, it in reversed(parsed):
            if str(it.get("id") or "") == target_id:
                return off, sub
        if aligned_start >= cursor_end:
            break
        cursor_end = aligned_start
    return None


def get_clean_chat_page(
    sess: dict[str, Any],
    *,
    limit: int = DEFAULT_PAGE_LIMIT,
    before: str | None = None,
    state_dir: Path | None = None,
    window_bytes: int = WINDOW_READ_MAX_BYTES,
) -> dict[str, Any]:
    """Page backward through a session's transcript using byte-offset cursors (`off:<byte>[:<sub>]`) or item IDs.

    Seeks backward in <=4 MiB windows (never loading >1 window into memory) so multi-GB transcripts
    can be scrolled all the way to byte 0 with bounded RSS and zero duplicates/skips.
    """
    lim = max(1, min(MAX_PAGE_LIMIT, int(limit or DEFAULT_PAGE_LIMIT)))
    tpath = resolve_session_transcript_path(sess)
    if not tpath or not tpath.is_file():
        return {"items": [], "older": None}
    try:
        file_size = int(tpath.stat().st_size)
    except OSError:
        return {"items": [], "older": None}
    if file_size <= 0:
        return {"items": [], "older": None}

    sname = str(sess.get("name") or "")
    cli = str(sess.get("cli") or "").strip().lower()
    if cli not in ("claude", "codex", "agy"):
        return {"items": [], "older": None}
    owner_by_text, audit_shas = _load_recorded_owner_index(sname, state_dir=state_dir)

    cur_str = str(before or "").strip()
    end_byte = file_size
    end_sub: int | None = None

    try:
        with tpath.open("rb") as fh:
            if cur_str:
                m_off = _OFFSET_CURSOR_RE.match(cur_str)
                if m_off:
                    end_byte = max(0, min(file_size, int(m_off.group(1))))
                    end_sub = int(m_off.group(2)) if m_off.group(2) is not None else None
                else:
                    loc = _locate_item_id_backward(
                        fh,
                        cli=cli,
                        file_size=file_size,
                        target_id=cur_str,
                        session_name=sname,
                        owner_by_text=owner_by_text,
                        audit_shas=audit_shas,
                        state_dir=state_dir,
                        window_bytes=window_bytes,
                    )
                    if loc is None:
                        return {"items": [], "older": None}
                    end_byte, found_sub = loc
                    end_sub = found_sub if found_sub > 0 else None

            collected: list[tuple[int, int, dict[str, Any]]] = []

            # If cursor pointed to a sub-item inside a multi-item JSONL line, collect items < end_sub on that line first.
            if end_sub is not None and end_sub > 0 and end_byte < file_size:
                fh.seek(end_byte)
                raw_one = fh.readline(window_bytes)
                after_one = fh.tell()
                ln_one = raw_one.strip()
                if _line_maybe_relevant(cli, ln_one):
                    try:
                        obj_one = json.loads(ln_one.decode("utf-8", errors="replace"))
                    except ValueError:
                        obj_one = None
                    if isinstance(obj_one, dict):
                        la_one = _read_tool_lookahead(fh, start_pos=after_one, file_size=file_size)
                        one_items = _parse_window_rows(
                            cli,
                            [(end_byte, obj_one)],
                            session_name=sname,
                            owner_by_text=owner_by_text,
                            audit_shas=audit_shas,
                            state_dir=state_dir,
                            lookahead_rows=la_one,
                        )
                        collected = [(o, s, it) for o, s, it in one_items if s < end_sub]

            cursor_end = end_byte
            earliest_window_start = end_byte

            while len(collected) < lim and cursor_end > 0:
                aligned_start, rows, lookahead = _read_bounded_window(
                    fh,
                    cli=cli,
                    cursor_end=cursor_end,
                    file_size=file_size,
                    window_bytes=window_bytes,
                )
                win_items = _parse_window_rows(
                    cli,
                    rows,
                    session_name=sname,
                    owner_by_text=owner_by_text,
                    audit_shas=audit_shas,
                    state_dir=state_dir,
                    lookahead_rows=lookahead,
                )
                rows.clear()
                lookahead.clear()
                if win_items:
                    collected = win_items + collected
                earliest_window_start = aligned_start
                if aligned_start >= cursor_end:
                    break
                cursor_end = aligned_start
    except OSError:
        return {"items": [], "older": None}

    if not collected:
        return {"items": [], "older": None}

    had_more_in_collected = len(collected) > lim
    page_tuples = collected[-lim:]
    first_off, first_sub, _ = page_tuples[0]

    older_cursor: str | None = None
    if first_sub > 0:
        older_cursor = f"off:{first_off}:{first_sub}"
    elif had_more_in_collected or earliest_window_start > 0:
        if first_off > 0:
            older_cursor = f"off:{first_off}"

    return {
        "items": [it for _, _, it in page_tuples],
        "older": older_cursor,
    }


def read_clean_chat_items(
    sess: dict[str, Any],
    *,
    state_dir: Path | None = None,
    max_bytes: int = WINDOW_READ_MAX_BYTES,
) -> list[dict[str, Any]]:
    """Read the latest <=4 MiB tail window of clean chat items (oldest to newest) for live SSE tailing."""
    tpath = resolve_session_transcript_path(sess)
    if not tpath or not tpath.is_file():
        return []
    try:
        file_size = int(tpath.stat().st_size)
    except OSError:
        return []
    if file_size <= 0:
        return []
    sname = str(sess.get("name") or "")
    cli = str(sess.get("cli") or "").strip().lower()
    if cli not in ("claude", "codex", "agy"):
        return []
    owner_by_text, audit_shas = _load_recorded_owner_index(sname, state_dir=state_dir)
    try:
        with tpath.open("rb") as fh:
            _, rows, _ = _read_bounded_window(
                fh, cli=cli, cursor_end=file_size, file_size=file_size, window_bytes=max_bytes
            )
    except OSError:
        return []
    parsed = _parse_window_rows(
        cli, rows, session_name=sname, owner_by_text=owner_by_text, audit_shas=audit_shas, state_dir=state_dir
    )
    return [it for _, _, it in parsed]


def paginate_clean_chat_items(
    items: list[dict[str, Any]],
    *,
    limit: int = DEFAULT_PAGE_LIMIT,
    before: str | None = None,
) -> dict[str, Any]:
    """In-memory slice helper (used only by tests or callers holding an already-small list)."""
    lim = max(1, min(MAX_PAGE_LIMIT, int(limit or DEFAULT_PAGE_LIMIT)))
    if not items:
        return {"items": [], "older": None}
    end_idx = len(items)
    cur = str(before or "").strip()
    if cur:
        for i, it in enumerate(items):
            if str(it.get("id") or "") == cur:
                end_idx = i
                break
    start_idx = max(0, end_idx - lim)
    page = items[start_idx:end_idx]
    older_cursor: str | None = str(page[0]["id"]) if (start_idx > 0 and page) else None
    return {"items": page, "older": older_cursor}


def transcript_stat_key(sess: dict[str, Any], *, state_dir: Path | None = None) -> tuple[Any, ...]:
    """Cheap stat tuple `(tx_path, tx_size, tx_mtime_ns, owner_sends_mtime_ns)` for SSE change detection."""
    tpath = resolve_session_transcript_path(sess)
    tx_size = 0
    tx_mt = 0
    if tpath and tpath.is_file():
        try:
            st = tpath.stat()
            tx_size = int(st.st_size)
            tx_mt = int(st.st_mtime_ns)
        except OSError:
            pass
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    os_mt = 0
    os_f = sd / "owner_sends.json"
    if os_f.is_file():
        try:
            os_mt = int(os_f.stat().st_mtime_ns)
        except OSError:
            pass
    return (str(tpath) if tpath else "", tx_size, tx_mt, os_mt)


def item_digest(item: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(item, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
