"""Owner-verified message & file delivery (`as_owner` verbatim + Deck "Send files as you").

Pure Python 3 standard library only, zero hardcoded personal paths/slugs.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import (
    ensure_dirs,
    get_or_create_auth_token,
    get_primary_workspace,
    get_state_dir,
    get_workspaces_root,
    load_settings,
    read_json,
    write_json_atomic,
)
from .messaging import _claude_transcript_path, _codex_transcript_path, _sock_call
from .owner import record_owner_send
from .pins import _extract_effort_from_argv, _extract_flag_from_argv, proc_argv
from .pty_host import detect_interactive_prompt_waiting

MAX_SEND_FILES = 20
MAX_SEND_TEXT_CHARS = 8000
MAX_LIST_ENTRIES = 500
THUMB_MAX_PX = 240
THUMB_CACHE_MAX_FILES = 400
PEER_INJECTION_WINDOW_SEC = 300.0

IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif"})

_FORBIDDEN_PATH_COMPONENTS = frozenset({
    ".ssh",
    ".aws",
    ".gnupg",
    "credentials",
    "credential",
    "secrets",
    "secret",
    "keys",
    "private_keys",
    "vault",
})

_FORBIDDEN_FILENAME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\.(?:pem|key|p12|pfx|kdbx|jks|keystore)$", re.IGNORECASE),
    re.compile(r"^id_(?:rsa|ed25519|ecdsa|dsa)(?:\.|$)", re.IGNORECASE),
    re.compile(r"^(?:passkeys|auth|tokens|credentials)\.json$", re.IGNORECASE),
    re.compile(r"^(?:auth_token|\.netrc|\.env(?:\..+)?)$", re.IGNORECASE),
)

_DISALLOWED_VERBATIM_PREFIXES: tuple[str, ...] = (
    "[message from",
    "[fleet interrupt",
    "<task-notification>",
    "<system-reminder>",
    "<command-",
    "another claude session",
)

_TOKEN_STRIP_CHARS = "\"'`()[]{}<>.,;:!?"


class OwnerSendError(Exception):
    """Structured HTTP-mapped error for owner send & file browser endpoints."""

    def __init__(
        self,
        status: int,
        reason: str,
        message: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = int(status)
        self.reason = str(reason)
        self.message = str(message)
        self.extra = dict(extra or {})

    def to_payload(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": False, "error": self.message, "reason": self.reason}
        out.update(self.extra)
        return out


class ResumeModelCheckError(OwnerSendError):
    """Raised when a Codex resume-with-images fails post-relaunch kernel argv verification."""

    def __init__(self, message: str, *, reason: str = "resume_model_check_failed", parked: bool = True) -> None:
        super().__init__(502, reason, message, extra={"parked": bool(parked)})


def _proc_argv(pid: int) -> tuple[str, list[str]]:
    """Indirection around `pins.proc_argv` so tests can mock post-relaunch argv verification."""
    return proc_argv(pid)


def allowlist_root_dir() -> Path:
    """Canonical realpathed allowlist root (`~/Documents/GitHub` or configured `workspaces_root`)."""
    raw = get_workspaces_root()
    return Path(os.path.realpath(str(raw)))


def is_image_path(path: Path | str) -> bool:
    return Path(path).suffix.lower() in IMAGE_EXTENSIONS


def _is_forbidden_rel_parts(rel_parts: tuple[str, ...]) -> str | None:
    for part in rel_parts:
        low = part.lower()
        if part.startswith("."):
            return f"hidden path component '{part}' is not allowed"
        if low in _FORBIDDEN_PATH_COMPONENTS:
            return f"sensitive path component '{part}' is not allowed"
    if rel_parts:
        fname = rel_parts[-1]
        for pat in _FORBIDDEN_FILENAME_PATTERNS:
            if pat.search(fname):
                return f"sensitive filename '{fname}' is not allowed"
    return None


def validate_allowed_path(
    raw_path: str | Path,
    *,
    allow_dir: bool = True,
    allow_file: bool = True,
    root: Path | None = None,
) -> Path:
    """Resolve and strictly validate `raw_path` under the workspace allowlist.

    Refuses:
      - paths outside `allowlist_root_dir()` (including symlinks whose target escapes the allowlist),
      - dotfiles / dotdirs anywhere along the relative path,
      - `.ssh`, `.aws`, `.gnupg`, `credentials`, `keys`, `secrets`, `vault` path segments or key files,
      - non-regular / special files (sockets, FIFOs, devices).
    """
    raw_s = str(raw_path or "").strip()
    if not raw_s or "\x00" in raw_s:
        raise OwnerSendError(403, "path_refused", "Invalid or empty path")

    base_root = Path(os.path.realpath(str(root))) if root is not None else allowlist_root_dir()
    p_in = Path(os.path.expanduser(raw_s))
    if not p_in.is_absolute():
        p_in = base_root / p_in

    # Check lexical relative components BEFORE following symlinks too (catches symlink named `.env` etc.)
    try:
        abs_lex = Path(os.path.abspath(str(p_in)))
        if abs_lex == base_root or base_root in abs_lex.parents:
            lex_rel = abs_lex.relative_to(base_root).parts
            forb_lex = _is_forbidden_rel_parts(lex_rel)
            if forb_lex:
                raise OwnerSendError(403, "path_refused", f"Path refused: {forb_lex}")
    except OwnerSendError:
        raise
    except Exception:
        pass

    resolved = Path(os.path.realpath(str(p_in)))
    if resolved != base_root and base_root not in resolved.parents:
        raise OwnerSendError(403, "path_refused", "Path is outside the allowed workspace root")

    rel_parts = () if resolved == base_root else resolved.relative_to(base_root).parts
    forb = _is_forbidden_rel_parts(rel_parts)
    if forb:
        raise OwnerSendError(403, "path_refused", f"Path refused: {forb}")

    if not resolved.exists():
        raise OwnerSendError(404, "not_found", f"Path not found: {resolved.name or str(resolved)}")

    try:
        st = resolved.stat()
    except PermissionError as exc:
        raise OwnerSendError(403, "not_readable", f"Path is not readable: {exc}") from exc
    except OSError as exc:
        raise OwnerSendError(404, "not_found", f"Path unavailable: {exc}") from exc

    import stat as _stat

    if _stat.S_ISDIR(st.st_mode):
        if not allow_dir:
            raise OwnerSendError(400, "expected_file", "Expected a regular file, got a directory")
        return resolved
    if _stat.S_ISREG(st.st_mode):
        if not allow_file:
            raise OwnerSendError(400, "expected_dir", "Expected a directory, got a file")
        return resolved
    raise OwnerSendError(403, "path_refused", "Special files (sockets/devices/FIFOs) are not allowed")


def sha256_file_stream(path: Path, *, chunk_size: int = 65536) -> str:
    """Compute SHA-256 hex digest streaming in fixed chunks (never loads whole file into RAM)."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def resolve_default_browse_dir(*, session_cwd: str | None = None, root: Path | None = None) -> Path:
    """Pick the default folder for `GET /api/fs/list` (creates nothing; falls back to nearest existing ancestor)."""
    base_root = Path(os.path.realpath(str(root))) if root is not None else allowlist_root_dir()
    candidates: list[Path] = []

    env_def = (os.environ.get("FLEET_SEND_FILES_DEFAULT_DIR") or "").strip()
    if env_def:
        p = Path(os.path.expanduser(env_def))
        candidates.append(p if p.is_absolute() else (base_root / p))

    try:
        set_def = str(load_settings().get("send_files_default_dir") or "").strip()
        if set_def:
            p = Path(os.path.expanduser(set_def))
            candidates.append(p if p.is_absolute() else (base_root / p))
    except Exception:
        pass

    if session_cwd:
        sc = Path(os.path.expanduser(str(session_cwd)))
        candidates.append(sc / "local" / "ref" / "drop-here")
        candidates.append(sc)

    prim = get_primary_workspace()
    if prim is not None:
        candidates.append(prim)

    candidates.append(base_root)

    for cand in candidates:
        # Walk up to nearest existing ancestor inside `base_root` (creating nothing!)
        cur = Path(os.path.abspath(str(cand)))
        while True:
            try:
                if cur.exists() and cur.is_dir():
                    real = validate_allowed_path(cur, allow_dir=True, allow_file=False, root=base_root)
                    return real
            except OwnerSendError:
                pass
            if cur == base_root or cur.parent == cur:
                break
            cur = cur.parent

    return base_root


def _dir_has_direct_image(dir_path: Path, *, root: Path) -> bool:
    """Fast shallow scan: True iff at least one allowed image file sits directly inside `dir_path`."""
    try:
        with os.scandir(dir_path) as it:
            for ent in it:
                name = ent.name
                if not name or name.startswith("."):
                    continue
                if not is_image_path(name):
                    continue
                try:
                    validate_allowed_path(dir_path / name, allow_dir=False, allow_file=True, root=root)
                    return True
                except (OwnerSendError, OSError):
                    continue
    except OSError:
        return False
    return False


def list_allowed_directory(
    raw_path: str | None = None,
    *,
    session_cwd: str | None = None,
    max_entries: int = MAX_LIST_ENTRIES,
    root: Path | None = None,
) -> dict[str, Any]:
    """List one allowed directory for the Deck file picker (folders first newest-first, then files newest-first)."""
    base_root = Path(os.path.realpath(str(root))) if root is not None else allowlist_root_dir()
    default_dir = resolve_default_browse_dir(session_cwd=session_cwd, root=base_root)

    if raw_path and str(raw_path).strip():
        target = validate_allowed_path(str(raw_path).strip(), allow_dir=True, allow_file=False, root=base_root)
    else:
        target = default_dir

    try:
        it = list(os.scandir(target))
    except PermissionError as exc:
        raise OwnerSendError(403, "not_readable", f"Folder is not readable: {exc}") from exc
    except OSError as exc:
        raise OwnerSendError(404, "not_found", f"Folder not found: {exc}") from exc

    dirs_out: list[tuple[int, dict[str, Any]]] = []
    files_out: list[tuple[int, dict[str, Any]]] = []

    for ent in it:
        name = ent.name
        if not name or name.startswith("."):
            continue
        cand_path = target / name
        try:
            real_child = validate_allowed_path(cand_path, allow_dir=True, allow_file=True, root=base_root)
            st = real_child.stat()
        except (OwnerSendError, OSError):
            continue
        is_dir = real_child.is_dir()
        mtime_ns = int(st.st_mtime_ns)
        if is_dir:
            img_flag = _dir_has_direct_image(real_child, root=base_root)
            thumb_url = None
        else:
            img_flag = is_image_path(real_child)
            thumb_url = f"/api/fs/thumb?path={urllib.parse.quote(str(real_child), safe='')}" if img_flag else None
        row: dict[str, Any] = {
            "path": str(real_child),
            "name": name,
            "kind": "dir" if is_dir else "file",
            "is_image": img_flag,
            "size": 0 if is_dir else int(st.st_size),
            "mtime_ns": str(mtime_ns),
            "thumb": thumb_url,
        }
        if is_dir:
            dirs_out.append((mtime_ns, row))
        else:
            files_out.append((mtime_ns, row))

    dirs_out.sort(key=lambda t: (-t[0], t[1]["name"].lower()))
    files_out.sort(key=lambda t: (-t[0], t[1]["name"].lower()))
    combined = [r for _, r in dirs_out] + [r for _, r in files_out]
    total = len(combined)
    cap = max(1, min(int(max_entries or MAX_LIST_ENTRIES), 2000))
    truncated = total > cap
    entries = combined[:cap]

    parent_str: str | None = None
    if target != base_root and base_root in target.parents:
        parent_str = str(target.parent)

    return {
        "path": str(target),
        "name": target.name or str(target),
        "parent": parent_str,
        "is_default": target == default_dir,
        "total": total,
        "truncated": truncated,
        "entries": entries,
    }


def generate_thumbnail(
    raw_path: str,
    *,
    max_px: int = THUMB_MAX_PX,
    state_dir: Path | None = None,
    root: Path | None = None,
) -> tuple[bytes, str]:
    """Generate/cache a ~240px JPEG thumbnail for an allowed image file (read-only on source)."""
    real_path = validate_allowed_path(raw_path, allow_dir=False, allow_file=True, root=root)
    if not is_image_path(real_path):
        raise OwnerSendError(400, "not_an_image", "Thumbnail is only available for image files")

    st = real_path.stat()
    key_raw = f"{real_path}|{st.st_size}|{st.st_mtime_ns}|{int(max_px)}"
    cache_key = hashlib.sha256(key_raw.encode("utf-8")).hexdigest()[:32]
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    cache_dir = sd / "thumb-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(cache_dir, 0o700)
    except OSError:
        pass
    out_file = cache_dir / f"{cache_key}.jpg"
    if out_file.is_file():
        try:
            return out_file.read_bytes(), "image/jpeg"
        except OSError:
            pass

    sips_bin = "/usr/bin/sips"
    if os.path.exists(sips_bin):
        tmp_out = cache_dir / f".tmp-{cache_key}-{os.getpid()}.jpg"
        try:
            r = subprocess.run(
                [sips_bin, "-Z", str(int(max_px)), "-s", "format", "jpeg", "-s", "formatOptions", "78", str(real_path), "--out", str(tmp_out)],
                capture_output=True,
                timeout=6.0,
            )
            if r.returncode == 0 and tmp_out.is_file() and tmp_out.stat().st_size > 0:
                try:
                    os.chmod(tmp_out, 0o600)
                except OSError:
                    pass
                os.replace(tmp_out, out_file)
                _prune_thumb_cache(cache_dir)
                return out_file.read_bytes(), "image/jpeg"
        except Exception:
            pass
        finally:
            try:
                if tmp_out.exists():
                    tmp_out.unlink()
            except OSError:
                pass

    # Fallback (e.g. if sips unavailable): serve bounded small source bytes directly
    if st.st_size > 2 * 1024 * 1024:
        raise OwnerSendError(500, "thumb_unavailable", "Thumbnail generator unavailable for large image")
    ext = real_path.suffix.lower()
    ctype = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
        ".gif": "image/gif",
    }.get(ext, "application/octet-stream")
    return real_path.read_bytes(), ctype


def _prune_thumb_cache(cache_dir: Path) -> None:
    try:
        files = sorted(
            (p for p in cache_dir.iterdir() if p.is_file() and not p.name.startswith(".")),
            key=lambda p: p.stat().st_mtime,
        )
        if len(files) > THUMB_CACHE_MAX_FILES:
            for old in files[: len(files) - THUMB_CACHE_MAX_FILES]:
                try:
                    old.unlink()
                except OSError:
                    pass
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Chief verbatim transcript verification (`as_owner`)
# ---------------------------------------------------------------------------

def _parse_iso_epoch(raw: Any) -> float | None:
    if isinstance(raw, (int, float)) and float(raw) > 0:
        return float(raw)
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _extract_plain_user_text(content: Any) -> tuple[str | None, str | None]:
    """Extract strictly plain user text from a Claude transcript user entry.

    Returns `(text, error_reason)` — refuses `tool_result` or non-text blocks.
    """
    if isinstance(content, str):
        return content, None
    if isinstance(content, list):
        parts: list[str] = []
        for blk in content:
            if not isinstance(blk, dict):
                return None, "non_text_content_block"
            btype = str(blk.get("type") or "")
            if btype == "tool_result":
                return None, "tool_result_entry"
            if btype != "text" or not isinstance(blk.get("text"), str):
                return None, f"unsupported_block_{btype or 'unknown'}"
            parts.append(blk["text"])
        if not parts:
            return None, "empty_user_content"
        return "\n\n".join(parts), None
    return None, "missing_user_content"


def is_peer_injected_text(
    text: str,
    *,
    target_session: str,
    entry_ts: float | None = None,
    state_dir: Path | None = None,
    window_sec: float = PEER_INJECTION_WINDOW_SEC,
) -> bool:
    """Return True if `text` matches a Fleet non-owner injection recorded in `logs/peer-injections.jsonl`."""
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    log_path = sd / "logs" / "peer-injections.jsonl"
    if not log_path.is_file():
        return False
    raw_h = hashlib.sha256(text.encode("utf-8")).hexdigest()
    strip_h = hashlib.sha256(text.strip().encode("utf-8")).hexdigest()
    want_hashes = {raw_h, strip_h}
    tgt_low = str(target_session or "").strip().lower()

    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as fh:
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
                rec_to = str(rec.get("to") or "").strip().lower()
                if tgt_low and rec_to and rec_to != tgt_low:
                    continue
                rec_hashes = {
                    str(rec.get(k) or "")
                    for k in ("raw_sha256", "stripped_sha256", "uds_sha256", "pty_sha256")
                    if rec.get(k)
                }
                if not (want_hashes & rec_hashes):
                    continue
                rec_ts = rec.get("ts")
                if entry_ts is not None and isinstance(rec_ts, (int, float)):
                    if abs(float(entry_ts) - float(rec_ts)) <= float(window_sec):
                        return True
                else:
                    return True
    except OSError:
        return False
    return False


MAX_OWNER_TURN_AGE_SEC = 86400.0  # 24 hours
MAX_OWNER_TURN_FUTURE_SKEW_SEC = 300.0
_REAL_HUMAN_PROMPT_SOURCES = frozenset({"typed", "queued", "sdk"})


def _has_real_claude_human_turn_fields(
    entry: dict[str, Any],
    *,
    expected_session_id: str | None = None,
) -> tuple[bool, str | None]:
    """Verify Claude Code's real human-turn metadata fields (measured from live chief transcripts)."""
    if str(entry.get("userType") or "").strip() != "external":
        return False, "missing or invalid userType (expected 'external')"
    if not (isinstance(entry.get("entrypoint"), str) and entry["entrypoint"].strip()):
        return False, "missing entrypoint"
    if not (isinstance(entry.get("promptId"), str) and entry["promptId"].strip()):
        return False, "missing promptId"
    if not (isinstance(entry.get("version"), str) and entry["version"].strip()):
        return False, "missing version"
    sid = str(entry.get("sessionId") or "").strip()
    if not sid:
        return False, "missing sessionId"
    if expected_session_id and sid != expected_session_id:
        return False, "sessionId does not match chief-of-staff's live session"
    origin = entry.get("origin")
    if not (isinstance(origin, dict) and str(origin.get("kind") or "").strip().lower() == "human"):
        return False, "missing origin.kind='human'"
    prompt_src = str(entry.get("promptSource") or "").strip().lower()
    if prompt_src not in _REAL_HUMAN_PROMPT_SOURCES:
        return False, f"unexpected promptSource '{prompt_src or ''}'"
    turn_origin = str(entry.get("turnOrigin") or "").strip().lower()
    if turn_origin != "human":
        return False, f"unexpected turnOrigin '{turn_origin or ''}'"
    return True, None


def verify_chief_verbatim_turn(
    chief_sess: dict[str, Any],
    owner_ref: str,
    message: str,
    *,
    state_dir: Path | None = None,
    transcript_path: Path | None = None,
    now: float | None = None,
) -> tuple[bool, str | None, str | None, dict[str, Any]]:
    """Verify `message` is character-for-character identical to owner turn `owner_ref` in chief's OWN transcript.

    Streams chief's transcript JSONL line-by-line (never reads whole file into RAM).
    Structural & recency checks raised to match real Claude Code human turns:
      1. `parentUuid` must name an EARLIER entry's `uuid` in the same transcript file.
      2. A LATER `type == "assistant"` entry must exist in the same file whose `parentUuid` chain
         reaches `owner_ref` and carries a non-empty API `requestId`.
      3. Metadata fields must match a real Claude Code human turn (`userType`, `entrypoint`,
         `promptId`, `sessionId`, `version`, `origin.kind == "human"`, `promptSource`, `turnOrigin`).
      4. `timestamp` must be valid and not older than 24 h (nor >5 min in the future).

    Trust-boundary limit: this verifies the owner's exact words and stops casual/accidental edits,
    stale entries, peer-injected turns, and naive appended lines. Because the `chief-of-staff`
    process runs under the same OS user and can write to its own transcript file, these checks do
    NOT make a deliberate forgery by a compromised chief process cryptographically impossible.

    Returns `(ok, reason_code, error_message, entry_meta)`.
    """
    ref = str(owner_ref or "").strip()
    if not ref:
        return False, "missing_owner_ref", "Refused: owner_ref (chief transcript entry uuid) is required", {}
    if not isinstance(message, str) or not message:
        return False, "not_exact_owner_words", "Refused: not his exact words (empty message)", {}

    if transcript_path is not None:
        tpath: Path | None = Path(transcript_path)
    else:
        eff_chief = dict(chief_sess)
        if not eff_chief.get("config_dir") and eff_chief.get("account"):
            from .config import get_account as _get_account

            acc_rec = _get_account(str(eff_chief["account"]))
            if isinstance(acc_rec, dict) and acc_rec.get("config_dir"):
                eff_chief["config_dir"] = str(acc_rec["config_dir"])
        tpath = _claude_transcript_path(eff_chief)
    if not tpath or not tpath.is_file():
        return False, "chief_transcript_unavailable", "Refused: cannot locate chief-of-staff transcript", {}

    found_entry: dict[str, Any] | None = None
    found_offset: int = -1
    found_reply_req_id: str | None = None
    ref_needle = ref.encode("utf-8", errors="ignore")
    try:
        with tpath.open("rb") as fh:
            chain_uuids: set[str] = set()
            while True:
                line_start = fh.tell()
                raw_line = fh.readline()
                if not raw_line:
                    break
                if found_entry is None:
                    if ref_needle not in raw_line:
                        continue
                    try:
                        obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                    except ValueError:
                        continue
                    if isinstance(obj, dict) and str(obj.get("uuid") or "") == ref:
                        found_entry = obj
                        found_offset = line_start
                        chain_uuids.add(ref)
                    continue

                # Streaming forward AFTER `found_entry`: look for a later assistant entry carrying
                # a non-empty API `requestId` whose `parentUuid` chain reaches `owner_ref`.
                if b'"parentUuid"' not in raw_line:
                    continue
                try:
                    later = json.loads(raw_line.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                if not isinstance(later, dict):
                    continue
                lp = later.get("parentUuid")
                if isinstance(lp, str) and lp in chain_uuids:
                    lu = later.get("uuid")
                    if isinstance(lu, str) and lu:
                        chain_uuids.add(lu)
                    if later.get("type") == "assistant":
                        req_id = later.get("requestId")
                        if isinstance(req_id, str) and req_id.strip():
                            found_reply_req_id = req_id.strip()
                            break
    except OSError as exc:
        return False, "chief_transcript_unreadable", f"Refused: cannot read chief transcript ({exc})", {}

    if found_entry is None:
        return False, "not_exact_owner_words", "Refused: not his exact words (owner_ref not found in chief's transcript)", {}

    if found_entry.get("type") != "user":
        return False, "not_exact_owner_words", "Refused: not his exact words (entry is not a user turn)", {}

    if found_entry.get("isMeta") or found_entry.get("isCompactSummary") or found_entry.get("isVisibleInTranscriptOnly"):
        return False, "not_exact_owner_words", "Refused: not his exact words (meta or compact summary entry)", {}

    origin = found_entry.get("origin")
    if isinstance(origin, dict):
        o_kind = str(origin.get("kind") or "").strip().lower()
        if o_kind and o_kind != "human":
            return False, "peer_injected_turn", f"Refused: transcript entry origin is '{o_kind}', not human", {}
    turn_origin = str(found_entry.get("turnOrigin") or "").strip().lower()
    if turn_origin in ("peer", "scheduled", "task_notification", "system"):
        return False, "peer_injected_turn", f"Refused: transcript entry turnOrigin is '{turn_origin}', not human", {}
    prompt_src = str(found_entry.get("promptSource") or "").strip().lower()
    if prompt_src == "system":
        return False, "peer_injected_turn", "Refused: system promptSource entry is not owner input", {}

    msg_obj = found_entry.get("message")
    raw_content = msg_obj.get("content") if isinstance(msg_obj, dict) else None
    entry_text, extract_err = _extract_plain_user_text(raw_content)
    if extract_err or entry_text is None:
        return False, "not_exact_owner_words", f"Refused: not his exact words ({extract_err or 'not plain text'})", {}

    stripped_low = entry_text.lstrip().lower()
    for pref in _DISALLOWED_VERBATIM_PREFIXES:
        if stripped_low.startswith(pref):
            return False, "peer_injected_turn", f"Refused: transcript entry starts with disallowed prefix '{pref}'", {}

    entry_ts = _parse_iso_epoch(found_entry.get("timestamp"))
    chief_name = str(chief_sess.get("name") or "chief-of-staff")
    if is_peer_injected_text(entry_text, target_session=chief_name, entry_ts=entry_ts, state_dir=state_dir):
        return False, "peer_injected_turn", "Refused: transcript entry matches a Fleet-injected non-owner message", {}

    # Check (3): real Claude Code human-turn fields
    chief_sid = str(chief_sess.get("session_id") or "").strip() or None
    fields_ok, fields_err = _has_real_claude_human_turn_fields(found_entry, expected_session_id=chief_sid)
    if not fields_ok:
        return False, "invalid_turn_metadata", f"Refused: transcript entry does not match a real typed owner turn ({fields_err})", {}

    # Check (4): timestamp present and not older than 24 h (nor future-dated)
    now_ts = time.time() if now is None else float(now)
    if entry_ts is None:
        return False, "invalid_turn_timestamp", "Refused: transcript entry has no valid timestamp", {}
    if (now_ts - entry_ts) > MAX_OWNER_TURN_AGE_SEC:
        return False, "owner_turn_too_old", "Refused: transcript turn is older than 24 hours", {}
    if (entry_ts - now_ts) > MAX_OWNER_TURN_FUTURE_SKEW_SEC:
        return False, "invalid_turn_timestamp", "Refused: transcript entry timestamp is in the future", {}

    # Check (1): parentUuid must name an EARLIER entry in the same transcript file
    parent_uuid = str(found_entry.get("parentUuid") or "").strip()
    if not parent_uuid or found_offset <= 0:
        return False, "missing_earlier_parent", "Refused: transcript entry has no earlier parentUuid in the same file", {}
    parent_found_earlier = False
    parent_needle = parent_uuid.encode("utf-8", errors="ignore")
    try:
        with tpath.open("rb") as fh:
            while fh.tell() < found_offset:
                raw_line = fh.readline()
                if not raw_line:
                    break
                if parent_needle not in raw_line:
                    continue
                try:
                    prev_obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                if isinstance(prev_obj, dict) and str(prev_obj.get("uuid") or "") == parent_uuid:
                    parent_found_earlier = True
                    break
    except OSError as exc:
        return False, "chief_transcript_unreadable", f"Refused: cannot verify parent entry ({exc})", {}
    if not parent_found_earlier:
        return False, "missing_earlier_parent", "Refused: transcript entry parentUuid does not match any earlier entry in this file", {}

    # Check (2): later assistant reply carrying API requestId reachable via parentUuid chain
    if not found_reply_req_id:
        return False, "missing_assistant_reply", "Refused: no later assistant reply with an API requestId chains from this turn", {}

    sent_sha = hashlib.sha256(message.encode("utf-8")).hexdigest()
    entry_sha = hashlib.sha256(entry_text.encode("utf-8")).hexdigest()
    if sent_sha != entry_sha:
        return False, "not_exact_owner_words", "Refused: not his exact words (message must match his turn character for character)", {}

    return True, None, None, {
        "uuid": ref,
        "parent_uuid": parent_uuid,
        "reply_request_id": found_reply_req_id,
        "timestamp": found_entry.get("timestamp"),
        "ts": entry_ts,
        "text_sha256": sent_sha,
    }


# ---------------------------------------------------------------------------
# Optional literal-path file filtering for `as_owner` (never refuses!)
# ---------------------------------------------------------------------------

def extract_literal_path_tokens(owner_text: str, *, root: Path | None = None) -> list[tuple[str, Path]]:
    """Extract literal path tokens containing `/` from `owner_text` and resolve allowed targets."""
    base_root = Path(os.path.realpath(str(root))) if root is not None else allowlist_root_dir()
    prim = get_primary_workspace()
    search_bases: list[Path] = [base_root]
    if prim is not None:
        try:
            prim_real = Path(os.path.realpath(str(prim)))
            if prim_real == base_root or base_root in prim_real.parents:
                search_bases.append(prim_real)
        except OSError:
            pass

    out: list[tuple[str, Path]] = []
    seen: set[Path] = set()
    for raw_tok in re.split(r"\s+", str(owner_text or "")):
        tok = raw_tok.strip(_TOKEN_STRIP_CHARS)
        if not tok or "/" not in tok:
            continue
        if tok.startswith(("http://", "https://", "mailto:", "file://")):
            continue
        candidates: list[Path] = []
        if tok.startswith(("~/", "/")):
            candidates.append(Path(os.path.expanduser(tok)))
        else:
            clean_rel = tok.lstrip("./")
            for sb in search_bases:
                candidates.append(sb / clean_rel)
        for cand in candidates:
            try:
                resolved = validate_allowed_path(cand, allow_dir=True, allow_file=True, root=base_root)
            except OwnerSendError:
                continue
            if resolved not in seen:
                seen.add(resolved)
                out.append((tok, resolved))
            break
    return out


def _is_covered_by_tokens(resolved: Path, tokens: list[tuple[str, Path]]) -> str | None:
    for tok, tok_path in tokens:
        if resolved == tok_path:
            return tok
        if tok_path.is_dir() and tok_path in resolved.parents:
            return tok
    return None


def filter_files_covered_by_owner_text(
    owner_text: str,
    requested_files: list[str] | None,
    *,
    root: Path | None = None,
    max_files: int = MAX_SEND_FILES,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Filter optional `files` for `as_owner`: attach ONLY allowed files covered by literal paths in `owner_text`.

    Never raises or refuses — uncovered, disallowed, missing, or excess files are returned in `skipped_files`.
    """
    reqs = [str(f).strip() for f in (requested_files or []) if isinstance(f, str) and str(f).strip()]
    if not reqs:
        return [], []

    base_root = Path(os.path.realpath(str(root))) if root is not None else allowlist_root_dir()
    tokens = extract_literal_path_tokens(owner_text, root=base_root)

    attached: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    seen_attached: set[Path] = set()

    def _try_attach_file(fp: Path, covering_tok: str) -> None:
        if fp in seen_attached:
            return
        if len(attached) >= max_files:
            skipped.append({"path": str(fp), "reason": "max_files_exceeded"})
            return
        try:
            st = fp.stat()
            digest = sha256_file_stream(fp)
        except OSError as exc:
            skipped.append({"path": str(fp), "reason": f"unreadable: {exc}"})
            return
        seen_attached.add(fp)
        attached.append({
            "path": str(fp),
            "name": fp.name,
            "is_image": is_image_path(fp),
            "size": int(st.st_size),
            "mtime_ns": str(int(st.st_mtime_ns)),
            "sha256": digest,
            "covered_by_token": covering_tok,
        })

    for raw_f in reqs:
        try:
            resolved = validate_allowed_path(raw_f, allow_dir=True, allow_file=True, root=base_root)
        except OwnerSendError as exc:
            skipped.append({"path": raw_f, "reason": exc.reason})
            continue

        cov = _is_covered_by_tokens(resolved, tokens)
        if cov is None:
            skipped.append({"path": str(resolved), "reason": "not_covered_by_owner_text"})
            continue

        if resolved.is_dir():
            # Expand direct allowed regular files (newest first)
            kids: list[tuple[int, Path]] = []
            try:
                for ent in os.scandir(resolved):
                    if not ent.name or ent.name.startswith("."):
                        continue
                    try:
                        rp = validate_allowed_path(resolved / ent.name, allow_dir=False, allow_file=True, root=base_root)
                        kids.append((int(rp.stat().st_mtime_ns), rp))
                    except (OwnerSendError, OSError):
                        continue
            except OSError as exc:
                skipped.append({"path": str(resolved), "reason": f"dir_unreadable: {exc}"})
                continue
            kids.sort(key=lambda t: (-t[0], t[1].name.lower()))
            for _, kp in kids:
                _try_attach_file(kp, cov)
        else:
            _try_attach_file(resolved, cov)

    return attached, skipped


# ---------------------------------------------------------------------------
# Codex resume-with-images sidecar + model/effort resolver + delivery engine
# ---------------------------------------------------------------------------

def _safe_sidecar_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "seat").strip()) or "seat"


_CODEX_VALUE_FLAGS = frozenset({
    "-c",
    "--config",
    "-m",
    "--model",
    "-s",
    "--sandbox",
    "-a",
    "--ask-for-approval",
    "-C",
    "--cd",
    "-p",
    "--profile",
    "--enable",
    "--disable",
    "--add-dir",
    "--local-provider",
    "--remote",
    "--remote-auth-token-env",
    "--env",
})


def extract_preserved_codex_resume_flags(child_argv: list[str]) -> list[str]:
    """Extract all Codex flags from a seat's live argv to preserve verbatim on resume.

    Strips ONLY binary name, subcommand `resume`, `-m`/`--model`, `-c model_reasoning_effort=...`,
    `-i`/`--image` (and its file arguments), `--`, and positional `<sid>`/`<prompt>` arguments.
    Preserves approval/sandbox flags, custom `-c` settings, `-C`, `--profile`, `--add-dir`, etc.
    NEVER injects `--dangerously-bypass-approvals-and-sandbox` if the running seat did not have it.
    """
    if not child_argv:
        return []
    args = [str(a) for a in child_argv]
    i = 1
    if i < len(args) and args[i] == "resume":
        i += 1
    out: list[str] = []
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok in ("-m", "--model"):
            i += 2
            continue
        if tok.startswith("--model="):
            i += 1
            continue
        if tok in ("-i", "--image"):
            i += 1
            while i < len(args) and args[i] != "--" and not args[i].startswith("-"):
                i += 1
            continue
        if tok.startswith("--image="):
            i += 1
            continue
        if tok in ("-c", "--config"):
            if i + 1 < len(args):
                val = args[i + 1]
                if val.strip().startswith("model_reasoning_effort="):
                    i += 2
                    continue
                out.extend([tok, val])
                i += 2
                continue
            i += 1
            continue
        if tok.startswith("--config="):
            val = tok.split("=", 1)[1]
            if not val.strip().startswith("model_reasoning_effort="):
                out.append(tok)
            i += 1
            continue
        if tok in _CODEX_VALUE_FLAGS:
            if i + 1 < len(args):
                out.extend([tok, args[i + 1]])
                i += 2
            else:
                out.append(tok)
                i += 1
            continue
        if tok.startswith("-"):
            out.append(tok)
            i += 1
            continue
        # Positional argument (<sid> or <prompt>) -> skip
        i += 1
    return out


def verify_codex_resume_argv_preservation(
    old_argv: list[str],
    new_argv: list[str],
    *,
    expected_model: str,
    expected_effort: str | None = None,
) -> tuple[bool, str | None]:
    """Compare relaunched Codex child's full argv against old seat's argv.

    Only `-i`/`--`/`<sid>`/`<prompt>` (and newly-supplied `-m`/`model_reasoning_effort`) may differ.
    Every sandbox/approval/`-c`/other flag MUST match the old seat verbatim, and `-m` & effort MUST match.
    """
    if not new_argv:
        return False, "relaunched child argv is empty/unreadable"
    actual_model = _extract_flag_from_argv(new_argv, "--model", "-m")
    if actual_model != expected_model:
        return False, f"expected model={expected_model!r}, got model={actual_model!r}"
    actual_effort = _extract_effort_from_argv(new_argv)
    if expected_effort and actual_effort != expected_effort:
        return False, f"expected effort={expected_effort!r}, got effort={actual_effort!r}"
    if old_argv:
        old_flags = extract_preserved_codex_resume_flags(old_argv)
        new_flags = extract_preserved_codex_resume_flags(new_argv)
        if new_flags != old_flags:
            return False, f"relaunched flags drifted from live seat argv: expected {old_flags!r}, got {new_flags!r}"
    return True, None


def write_codex_resume_attachments_sidecar(
    *,
    name: str,
    resume_id: str,
    images: list[str],
    prompt: str,
    preserved_flags: list[str] | None = None,
    state_dir: Path | None = None,
    ttl_sec: float = 60.0,
) -> Path:
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    sdir = sd / "resume-attachments"
    sdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(sdir, 0o700)
    except OSError:
        pass
    now = time.time()
    path = sdir / f"{_safe_sidecar_name(name)}.json"
    payload_sc: dict[str, Any] = {
        "name": str(name),
        "resume_id": str(resume_id),
        "images": [str(p) for p in images],
        "prompt": str(prompt or ""),
        "created_at": now,
        "expires_at": now + float(ttl_sec),
    }
    if preserved_flags is not None:
        payload_sc["preserved_flags"] = [str(a) for a in preserved_flags]
    write_json_atomic(path, payload_sc, mode=0o600)
    return path


def pop_codex_resume_attachments_sidecar(
    *,
    name: str,
    resume_id: str,
    state_dir: Path | None = None,
) -> dict[str, Any] | None:
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    path = sd / "resume-attachments" / f"{_safe_sidecar_name(name)}.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        data = None
    try:
        path.unlink()
    except OSError:
        pass
    if not isinstance(data, dict):
        return None
    if str(data.get("name") or "").strip().lower() != str(name or "").strip().lower():
        return None
    if str(data.get("resume_id") or "").strip() != str(resume_id or "").strip():
        return None
    exp = float(data.get("expires_at") or 0.0)
    if exp and exp < time.time():
        return None
    return data


def _read_latest_codex_thread_settings_model_and_effort(
    sess: dict[str, Any],
    *,
    chunk_bytes: int = 262144,
    max_scan_bytes: int = 2 * 1024 * 1024,
) -> tuple[str | None, str | None]:
    """Stream backwards through a Codex rollout to read latest `thread_settings_applied` (model, effort)."""
    rpath = _codex_transcript_path(sess)
    if not rpath or not rpath.is_file():
        return None, None
    try:
        fsize = rpath.stat().st_size
    except OSError:
        return None, None
    if fsize <= 0:
        return None, None
    scanned = 0
    pos = fsize
    carry = b""
    try:
        with rpath.open("rb") as fh:
            while pos > 0 and scanned < max_scan_bytes:
                step = min(chunk_bytes, pos, max_scan_bytes - scanned)
                pos -= step
                fh.seek(pos)
                buf = fh.read(step) + carry
                scanned += step
                lines = buf.split(b"\n")
                if pos > 0:
                    carry = lines[0]
                    body_lines = lines[1:]
                else:
                    carry = b""
                    body_lines = lines
                for raw_ln in reversed(body_lines):
                    if b"thread_settings_applied" not in raw_ln:
                        continue
                    ln = raw_ln.decode("utf-8", errors="ignore").strip()
                    if not ln.startswith("{"):
                        continue
                    try:
                        obj = json.loads(ln)
                    except ValueError:
                        continue
                    pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
                    if str(pl.get("type") or "") != "thread_settings_applied":
                        continue
                    ts = pl.get("thread_settings") if isinstance(pl.get("thread_settings"), dict) else {}
                    cm = ts.get("collaboration_mode") if isinstance(ts.get("collaboration_mode"), dict) else {}
                    cm_s = cm.get("settings") if isinstance(cm.get("settings"), dict) else {}
                    mod = str(ts.get("model") or cm_s.get("model") or "").strip() or None
                    eff = str(ts.get("reasoning_effort") or cm_s.get("reasoning_effort") or "").strip() or None
                    if mod or eff:
                        return mod, eff
    except OSError:
        return None, None
    return None, None


def resolve_codex_resume_model_effort(
    sess: dict[str, Any],
    *,
    argv_fn: Callable[[int], tuple[str, list[str]]] | None = None,
    state_dir: Path | None = None,
) -> tuple[str | None, str | None]:
    """Resolve `(model, effort)` for a Codex resume: live argv -> manifest -> latest `thread_settings_applied` (NEVER default)."""
    av_fn = argv_fn or _proc_argv
    child_pid = sess.get("child_pid")
    child_argv: list[str] = []
    if isinstance(child_pid, int) and child_pid > 1:
        try:
            _, child_argv = av_fn(int(child_pid))
        except Exception:
            child_argv = []

    model = _extract_flag_from_argv(child_argv, "--model", "-m")
    effort = _extract_effort_from_argv(child_argv)

    # Manifest lookup
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    man = read_json(sd / "manifest.json", {"sessions": []}) or {"sessions": []}
    sname_low = str(sess.get("name") or "").strip().lower()
    man_ent = next(
        (e for e in (man.get("sessions") or []) if isinstance(e, dict) and str(e.get("name") or "").strip().lower() == sname_low),
        {},
    )
    if not model:
        model = str(man_ent.get("model") or sess.get("model") or "").strip() or None
    if not effort:
        effort = str(man_ent.get("effort") or sess.get("effort") or "").strip() or None

    # Latest rollout `thread_settings_applied` fallback
    if not model or not effort:
        tx_mod, tx_eff = _read_latest_codex_thread_settings_model_and_effort(sess)
        if not model and tx_mod:
            model = tx_mod
        if not effort and tx_eff:
            effort = tx_eff

    return model, effort


def seat_delivery_capabilities(sess: dict[str, Any] | None) -> dict[str, Any]:
    """Probe a local seat's live delivery capability (`can_send_files`, `delivery_images`, `delivery_files`)."""
    if not isinstance(sess, dict):
        return {"can_send_files": False, "delivery": "message", "delivery_images": "message", "delivery_files": "message"}
    sock_path = str(sess.get("sock_path") or "").strip()
    if sess.get("managed") is not True or not sock_path:
        return {"can_send_files": False, "delivery": "message", "delivery_images": "message", "delivery_files": "message"}

    cli = str(sess.get("cli") or "").strip().lower()
    supports_att = False
    bracketed = False
    sock_reachable = False
    try:
        st = _sock_call(sock_path, {"op": "status"}, timeout=2.0)
        if isinstance(st, dict) and st.get("ok"):
            sock_reachable = True
            supports_att = bool(st.get("supports_attachments"))
            bracketed = bool(st.get("bracketed_paste", True))
    except Exception:
        sock_reachable = False

    if not sock_reachable:
        return {"can_send_files": False, "delivery": "message", "delivery_images": "message", "delivery_files": "message"}

    if cli == "codex":
        deliv_img = "message" if (supports_att and bracketed) else "resume"
    else:
        deliv_img = "message"
    return {
        "can_send_files": True,
        "delivery": deliv_img,
        "delivery_images": deliv_img,
        "delivery_files": "message",
        "supports_attachments": supports_att,
        "bracketed_paste": bracketed,
    }


def check_seat_prompt_waiting(sess: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Query `pty_host` `status` + `peek` and return `(status_dict, waiting_dialog_or_none)`."""
    sock_path = str(sess.get("sock_path") or "").strip()
    if not sock_path:
        raise OwnerSendError(400, "cannot_send_files", f"Seat '{sess.get('name')}' has no local PTY control socket")
    try:
        st = _sock_call(sock_path, {"op": "status"}, timeout=2.5)
    except Exception as exc:
        raise OwnerSendError(502, "seat_unreachable", f"Seat '{sess.get('name')}' PTY socket is unreachable: {exc}") from exc
    if not isinstance(st, dict) or not st.get("ok"):
        raise OwnerSendError(502, "seat_unreachable", f"Seat '{sess.get('name')}' status check failed")

    peek_lines: list[str] = []
    try:
        pk = _sock_call(sock_path, {"op": "peek", "lines": 25}, timeout=2.5)
        if isinstance(pk, dict) and isinstance(pk.get("lines"), list):
            peek_lines = [str(ln) for ln in pk["lines"]]
    except Exception:
        pass

    waiting = detect_interactive_prompt_waiting(
        peek_lines,
        blocked_dialog=st.get("blocked_dialog"),
        state=st.get("state"),
    )
    return st, waiting


def _park_manifest_entry_intact(
    sess: dict[str, Any],
    *,
    session_id: str,
    model: str | None,
    effort: str | None,
    state_dir: Path,
) -> None:
    """Persist seat as `parked` in manifest.json with `session_id` / STATE intact."""
    man_file = state_dir / "manifest.json"
    man = read_json(man_file, {"sessions": []}) or {"sessions": []}
    rows = [e for e in (man.get("sessions") or []) if isinstance(e, dict)]
    sname = str(sess.get("name") or "")
    sname_low = sname.strip().lower()
    now = time.time()
    updated = False
    for e in rows:
        if str(e.get("name") or "").strip().lower() == sname_low:
            e["status"] = "parked"
            e["parked_at"] = now
            e["session_id"] = session_id
            if model:
                e["model"] = model
            if effort:
                e["effort"] = effort
            updated = True
            break
    if not updated:
        rows.append({
            "name": sname,
            "cli": str(sess.get("cli") or "codex"),
            "account": str(sess.get("account") or ""),
            "role": str(sess.get("role") or "worker"),
            "cwd": str(sess.get("cwd") or ""),
            "model": model or "",
            "effort": effort or "",
            "session_id": session_id,
            "status": "parked",
            "parked_at": now,
            "created_at": sess.get("started_at") or now,
        })
    man["sessions"] = rows
    write_json_atomic(man_file, man, mode=0o600)


def _stop_pid_gracefully(pid: int) -> None:
    if not isinstance(pid, int) or pid <= 1:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except OSError:
            return
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def deliver_owner_payload(
    target_sess: dict[str, Any],
    *,
    text: str,
    attached_files: list[dict[str, Any]] | None = None,
    delivery_mode: str = "message",
    reject_if_draft: bool = True,
    require_idle_for_images: bool = True,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """Deliver bare owner text + optional real image attachments / file paths to `target_sess`."""
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    files = list(attached_files or [])
    image_paths = [str(f["path"]) for f in files if f.get("is_image")]
    non_image_paths = [str(f["path"]) for f in files if not f.get("is_image")]

    st, waiting = check_seat_prompt_waiting(target_sess)
    if waiting:
        raise OwnerSendError(
            409,
            "seat_waiting",
            f"Seat '{target_sess.get('name')}' is waiting at a prompt ({waiting}); refusing to press Enter",
            extra={"dialog": waiting},
        )

    cur_state = str(st.get("state") or "idle")
    has_draft = (st.get("input_empty") is False) or bool(st.get("human_typing"))

    # Compose bare owner text (append non-image file paths only if not already verbatim in `text`)
    extra_paths = [p for p in non_image_paths if p not in (text or "")]
    composed_parts: list[str] = []
    if extra_paths:
        composed_parts.append("\n".join(extra_paths))
    if (text or "").strip():
        composed_parts.append(text)
    composed_text = "\n\n".join(composed_parts)
    image_placeholder_text = " ".join(f"[Image #{i + 1}]" for i in range(len(image_paths)))
    delivered_text_for_attachments = composed_text or image_placeholder_text

    if delivery_mode == "resume":
        if has_draft:
            raise OwnerSendError(
                409,
                "seat_busy",
                f"{target_sess.get('name')} has unsent words in its input box. Try again when it's clear.",
                extra={"why": "draft"},
            )
        if cur_state not in ("idle", "idle+bg"):
            raise OwnerSendError(
                409,
                "seat_busy",
                f"{target_sess.get('name')} is in the middle of something. Try again when it's idle.",
                extra={"why": "turn"},
            )
        r_res = _deliver_codex_resume_with_images(
            target_sess,
            text=composed_text,
            image_paths=image_paths,
            state_dir=sd,
        )
        r_res["delivered_text"] = delivered_text_for_attachments
        return r_res

    # Live `"message"` delivery path:
    # - Unsent human draft -> refuse 409 seat_busy (why="draft")
    # - Mid-turn with empty input box -> queue cleanly in pty_host without interrupting!
    if reject_if_draft and has_draft:
        raise OwnerSendError(
            409,
            "seat_busy",
            f"{target_sess.get('name')} has unsent words in its input box. Try again when it's clear.",
            extra={"why": "draft"},
        )

    sock_path = str(target_sess["sock_path"])
    if st.get("supports_attachments"):
        res = _sock_call(
            sock_path,
            {
                "op": "inject_owner",
                "text": composed_text,
                "image_paths": image_paths,
                "queue_if_busy": True,
                "reject_if_draft": bool(reject_if_draft),
            },
            timeout=15.0,
        )
        if not isinstance(res, dict) or not res.get("ok"):
            reason = str((res or {}).get("reason") or "delivery_failed")
            err = str((res or {}).get("error") or "Owner delivery failed")
            code = 409 if reason in ("seat_waiting", "seat_busy") else 502
            extra: dict[str, Any] = {}
            if isinstance(res, dict) and res.get("dialog"):
                extra["dialog"] = res["dialog"]
            if isinstance(res, dict) and res.get("why"):
                extra["why"] = res["why"]
            raise OwnerSendError(code, reason, err, extra=extra)
        return {
            "ok": True,
            "delivered": bool(res.get("delivered", True)),
            "queued": bool(res.get("queued", False)),
            "delivery": "message",
            "attached_images": int(res.get("attached_images", len(image_paths))),
            "delivered_via": str(res.get("delivered_via") or "pty-owner-bare"),
            "delivered_text": delivered_text_for_attachments,
        }

    # Pre-7.2 pty_host fallback:
    # - Non-image / text-only: deliver directly via existing `op: "inject"` with `force_pty=True, sender="owner"`
    # - Codex with images: must use `delivery == "resume"`
    cli = str(target_sess.get("cli") or "").strip().lower()
    if image_paths and cli == "codex":
        raise OwnerSendError(
            409,
            "delivery_changed",
            "This Codex seat requires a clean idle resume to attach images.",
            extra={"delivery": "resume"},
        )
    fallback_body = composed_text
    if image_paths:
        img_lines = "\n".join(image_paths)
        fallback_body = f"{img_lines}\n\n{composed_text}".strip() if composed_text else img_lines
    res = _sock_call(
        sock_path,
        {
            "op": "inject",
            "text": fallback_body,
            "interrupt": False,
            "sender": "owner",
            "force_pty": True,
        },
        timeout=10.0,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        raise OwnerSendError(502, "delivery_failed", str((res or {}).get("error") or "PTY delivery failed"))
    return {
        "ok": True,
        "delivered": bool(res.get("delivered", True)),
        "queued": bool(res.get("queued", False)),
        "delivery": "message",
        "attached_images": len(image_paths),
        "delivered_via": "pty-owner-bare-legacy",
        "delivered_text": fallback_body,
    }


def _deliver_codex_resume_with_images(
    target_sess: dict[str, Any],
    *,
    text: str,
    image_paths: list[str],
    state_dir: Path,
) -> dict[str, Any]:
    """Idle-only Codex `resume -i` fallback with explicit `--model`/`effort` and post-relaunch kernel argv check."""
    from . import messaging as _msg
    from . import spawner as _spawner

    sname = str(target_sess.get("name") or "").strip()
    cli = str(target_sess.get("cli") or "").strip().lower()
    if cli != "codex":
        raise OwnerSendError(400, "resume_not_supported", f"Resume attachment fallback only applies to Codex seats (got {cli})")

    sid = str(target_sess.get("session_id") or "").strip()
    if not sid:
        man = read_json(state_dir / "manifest.json", {"sessions": []}) or {"sessions": []}
        ent = next((e for e in (man.get("sessions") or []) if isinstance(e, dict) and str(e.get("name") or "").lower() == sname.lower()), {})
        sid = str(ent.get("session_id") or "").strip()
    if not sid:
        raise OwnerSendError(409, "missing_session_id", f"Seat '{sname}' has no recorded Codex session_id to resume")

    # Capture old seat's live argv BEFORE stopping it so we rebuild with its EXACT flags (never adding bypass!)
    old_child_pid = target_sess.get("child_pid")
    old_argv: list[str] = []
    if isinstance(old_child_pid, int) and old_child_pid > 1:
        try:
            _, old_argv = _proc_argv(int(old_child_pid))
        except Exception:
            old_argv = []
    if not old_argv:
        raise OwnerSendError(
            409,
            "argv_unreadable",
            f"Cannot read live flags for '{sname}'; refusing Codex resume to avoid changing sandbox/approval flags",
        )
    preserved_flags = extract_preserved_codex_resume_flags(old_argv)

    model, effort = resolve_codex_resume_model_effort(
        target_sess,
        argv_fn=lambda _pid: ("", old_argv),
        state_dir=state_dir,
    )
    if not model:
        raise OwnerSendError(
            409,
            "missing_model",
            f"Cannot determine explicit model for '{sname}' (argv/manifest/rollout); refusing Codex resume without --model",
        )

    account = str(target_sess.get("account") or "").strip() or "codex"
    cwd = str(target_sess.get("cwd") or "").strip() or str(allowlist_root_dir())
    role = str(target_sess.get("role") or "worker").strip()
    headless = not bool(target_sess.get("tty"))

    # 1. Record parked state with session_id/model/effort intact BEFORE stopping the old seat!
    _park_manifest_entry_intact(target_sess, session_id=sid, model=model, effort=effort, state_dir=state_dir)
    _spawner._terminate_and_cleanup_session(target_sess, sname)

    # 2. Write single-use 0600 sidecar so live seatd -> fresh seat_command -> build_child_command
    #    rebuilds with the EXACT `preserved_flags` + `-m <model>` + effort + `-i ... -- <sid> <prompt>`!
    sidecar = write_codex_resume_attachments_sidecar(
        name=sname,
        resume_id=sid,
        images=image_paths,
        prompt=text,
        preserved_flags=preserved_flags,
        state_dir=state_dir,
    )

    new_child_pid: int | None = None
    new_host_pid: int | None = None
    try:
        spawn_res = _spawner.spawn_session(
            name=sname,
            cli="codex",
            account=account,
            cwd=cwd,
            role=role,
            prompt=None,
            model=model,
            effort=effort,
            remote_control=False,
            resume_id=sid,
            migrate_from=None,
            owner_token=get_or_create_auth_token(),
            headless=headless,
        )
        if not isinstance(spawn_res, dict) or not spawn_res.get("ok", True):
            raise ResumeModelCheckError(f"resume failed: {spawn_res}", reason="resume_failed", parked=True)

        # Wait up to 8s for new seat's child_pid to appear if not directly returned
        new_child_pid = spawn_res.get("child_pid")
        new_host_pid = spawn_res.get("host_pid")
        deadline = time.monotonic() + 8.0
        while not (isinstance(new_child_pid, int) and new_child_pid > 1) and time.monotonic() < deadline:
            found = _msg.find_exact_session(sname)
            if isinstance(found, dict):
                cp = found.get("child_pid")
                hp = found.get("host_pid")
                if isinstance(cp, int) and cp > 1:
                    new_child_pid = cp
                    new_host_pid = hp if isinstance(hp, int) else new_host_pid
                    break
            time.sleep(0.2)

        if not (isinstance(new_child_pid, int) and new_child_pid > 1):
            if isinstance(new_host_pid, int) and new_host_pid > 1:
                _stop_pid_gracefully(new_host_pid)
            _park_manifest_entry_intact(target_sess, session_id=sid, model=model, effort=effort, state_dir=state_dir)
            raise ResumeModelCheckError(
                f"resume model check failed: relaunched '{sname}' did not report a live child pid",
                reason="resume_model_check_failed",
                parked=True,
            )

        # 3. Full kernel argv verification: preserved flags MUST match old seat verbatim + `-m` & effort MUST match!
        _, actual_argv = _proc_argv(int(new_child_pid))
        argv_ok, argv_err = verify_codex_resume_argv_preservation(
            old_argv,
            actual_argv,
            expected_model=model,
            expected_effort=effort,
        )
        if not argv_ok:
            _stop_pid_gracefully(int(new_child_pid))
            if isinstance(new_host_pid, int) and new_host_pid > 1:
                _stop_pid_gracefully(int(new_host_pid))
            _park_manifest_entry_intact(target_sess, session_id=sid, model=model, effort=effort, state_dir=state_dir)
            raise ResumeModelCheckError(
                f"resume model check failed: {argv_err}; seat stopped and left parked with STATE intact",
                reason="resume_model_check_failed",
                parked=True,
            )

        return {
            "ok": True,
            "delivered": True,
            "queued": False,
            "delivery": "resume",
            "attached_images": len(image_paths),
            "delivered_via": "codex-resume-image",
            "session_id": sid,
            "model": model,
            "effort": effort,
            "account": account,
        }
    except ResumeModelCheckError:
        raise
    except Exception as exc:
        if isinstance(new_child_pid, int) and new_child_pid > 1:
            _stop_pid_gracefully(new_child_pid)
        if isinstance(new_host_pid, int) and new_host_pid > 1:
            _stop_pid_gracefully(new_host_pid)
        _park_manifest_entry_intact(target_sess, session_id=sid, model=model, effort=effort, state_dir=state_dir)
        raise ResumeModelCheckError(f"resume failed: {exc}", reason="resume_failed", parked=True) from exc
    finally:
        try:
            if sidecar.exists():
                sidecar.unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# 0600 Audit log + top-level `send_as_owner_verbatim`
# ---------------------------------------------------------------------------

def append_owner_send_audit(
    *,
    path: str,
    seat: str,
    text: str,
    caller: str = "",
    owner_ref: str | None = None,
    delivery: str = "",
    attached_files: list[dict[str, Any]] | None = None,
    skipped_files: list[dict[str, str]] | None = None,
    result: dict[str, Any] | None = None,
    state_dir: Path | None = None,
) -> None:
    """Write one 0600 structured audit entry to `logs/owner-send-audit.jsonl`."""
    try:
        sd = Path(state_dir) if state_dir is not None else get_state_dir()
        ensure_dirs()
        log_path = sd / "logs" / "owner-send-audit.jsonl"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        files_audit = [
            {
                "path": str(f.get("path") or ""),
                "size": int(f.get("size") or 0),
                "sha256": str(f.get("sha256") or ""),
                **({"covered_by_token": str(f["covered_by_token"])} if f.get("covered_by_token") else {}),
            }
            for f in (attached_files or [])
            if isinstance(f, dict)
        ]
        rec: dict[str, Any] = {
            "ts": round(time.time(), 3),
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "path": str(path),
            "caller": str(caller),
            "seat": str(seat),
            "owner_ref": str(owner_ref) if owner_ref else None,
            "text_sha256": hashlib.sha256(str(text or "").encode("utf-8")).hexdigest(),
            "text_len": len(str(text or "")),
            "delivery": str(delivery or ""),
            "attached_files": files_audit,
            "skipped_files": list(skipped_files or []),
            "result": dict(result or {}),
        }
        line = (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError:
        pass


def send_as_owner_verbatim(
    *,
    chief_sess: dict[str, Any],
    target_sess: dict[str, Any],
    message: str,
    owner_ref: str,
    files: list[str] | None = None,
    state_dir: Path | None = None,
    transcript_path: Path | None = None,
) -> dict[str, Any]:
    """Execute chief-of-staff's verbatim `as_owner` send (NO tap, NO file refusal, 0600 audited)."""
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    target_name = str(target_sess.get("name") or "")
    chief_name = str(chief_sess.get("name") or "chief-of-staff")

    ok, reason, err_msg, _meta = verify_chief_verbatim_turn(
        chief_sess,
        owner_ref,
        message,
        state_dir=sd,
        transcript_path=transcript_path,
    )
    if not ok:
        append_owner_send_audit(
            path="verbatim",
            seat=target_name,
            text=message,
            caller=chief_name,
            owner_ref=owner_ref,
            result={"ok": False, "reason": reason, "error": err_msg},
            state_dir=sd,
        )
        raise OwnerSendError(403, str(reason or "not_exact_owner_words"), str(err_msg or "Refused: not his exact words"))

    attached, skipped = filter_files_covered_by_owner_text(message, files)
    has_images = any(f.get("is_image") for f in attached)
    caps = seat_delivery_capabilities(target_sess)
    delivery_mode = caps["delivery_images"] if has_images else caps["delivery_files"]

    try:
        res = deliver_owner_payload(
            target_sess,
            text=message,
            attached_files=attached,
            delivery_mode=delivery_mode,
            reject_if_draft=False,
            require_idle_for_images=True,
            state_dir=sd,
        )
    except OwnerSendError as exc:
        # If pre-7.2 Codex seat was busy during an image resume, skip the images rather than refusing on files?
        # Wait: only prompt-waiting (seat_waiting) refuses verbatim sends; if an optional image attachment
        # cannot attach because seat is busy on resume, never refuse because of files — deliver text & mark skipped!
        if attached and exc.reason in ("seat_busy", "missing_model", "missing_session_id", "delivery_changed"):
            for af in attached:
                skipped.append({"path": str(af["path"]), "reason": exc.reason})
            attached = []
            delivery_mode = "message"
            res = deliver_owner_payload(
                target_sess,
                text=message,
                attached_files=[],
                delivery_mode="message",
                reject_if_draft=False,
                require_idle_for_images=False,
                state_dir=sd,
            )
        else:
            append_owner_send_audit(
                path="verbatim",
                seat=target_name,
                text=message,
                caller=chief_name,
                owner_ref=owner_ref,
                delivery=delivery_mode,
                attached_files=attached,
                skipped_files=skipped,
                result={"ok": False, "reason": exc.reason, "error": exc.message},
                state_dir=sd,
            )
            raise

    msg_id = f"ow-{uuid.uuid4().hex[:16]}"
    sent_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    delivered_text = str(res.get("delivered_text") or "").strip() or message
    files_meta = [
        {"name": str(f.get("name") or Path(str(f.get("path") or "")).name), "is_image": bool(f.get("is_image"))}
        for f in attached
        if isinstance(f, dict) and (f.get("name") or f.get("path"))
    ]
    record_owner_send(
        target_name,
        delivered_text,
        source="chief-verbatim",
        sent_at=sent_at,
        client_msg_id=msg_id,
        files=files_meta or None,
        display_text=message.strip() if (files_meta and delivered_text != message.strip()) else None,
    )
    append_owner_send_audit(
        path="verbatim",
        seat=target_name,
        text=delivered_text,
        caller=chief_name,
        owner_ref=owner_ref,
        delivery=str(res.get("delivery") or delivery_mode),
        attached_files=attached,
        skipped_files=skipped,
        result={"ok": True, "delivered_via": res.get("delivered_via"), "msg_id": msg_id},
        state_dir=sd,
    )
    return {
        "ok": True,
        "delivered": bool(res.get("delivered", True)),
        "queued": bool(res.get("queued", False)),
        "to": target_name,
        "cli": target_sess.get("cli"),
        "path": "verbatim",
        "owner_ref": owner_ref,
        "delivery": res.get("delivery") or delivery_mode,
        "delivered_via": res.get("delivered_via"),
        "delivered_at": sent_at,
        "msg_id": msg_id,
        "attached_images": int(res.get("attached_images", 0)),
        "attached_files": [f["path"] for f in attached],
        "skipped_files": skipped,
    }


def send_as_owner_verbatim_local(
    *,
    to: str,
    message: str,
    owner_ref: str,
    files: list[str] | None = None,
) -> dict[str, Any]:
    """Local-fallback `as_owner` entry point (still strictly verifies caller process tree is live managed keeper-born chief)."""
    from .messaging import find_session
    from .security import resolve_local_process_chief_seat

    chief_sess, reason = resolve_local_process_chief_seat()
    if chief_sess is None:
        raise PermissionError(f"Refused: as_owner requires live managed keeper-born chief-of-staff ({reason})")
    target_sess = find_session(to)
    if not target_sess:
        raise ValueError(f"Live session not found: {to}")
    return send_as_owner_verbatim(
        chief_sess=chief_sess,
        target_sess=target_sess,
        message=message,
        owner_ref=owner_ref,
        files=files,
    )


# ---------------------------------------------------------------------------
# Deck "Send files as you" (`POST /api/sessions/<name>/send-files`)
# ---------------------------------------------------------------------------

import threading as _threading

_ACTION_SNAP_LOCK = _threading.Lock()
_ACTION_SNAPSHOTS: dict[str, tuple[float, dict[str, Any]]] = {}  # action_name -> (expires_at, snapshot)


def remember_send_files_action_snapshot(action_name: str, prepared: dict[str, Any], *, ttl_sec: float = 240.0) -> None:
    """Remember `(seat, delivery, text, file_hashes)` for a issued 428 action to detect preserved-mtime drift."""
    now = time.time()
    snap = {
        "seat": str(prepared["seat"]),
        "delivery": str(prepared["delivery"]),
        "text": str(prepared["text"]),
        "file_hashes": {str(f["path"]): str(f["sha256"]) for f in prepared["expanded_files"]},
    }
    with _ACTION_SNAP_LOCK:
        for k in [k for k, (exp, _) in _ACTION_SNAPSHOTS.items() if exp < now]:
            _ACTION_SNAPSHOTS.pop(k, None)
        if len(_ACTION_SNAPSHOTS) > 256:
            oldest = sorted(_ACTION_SNAPSHOTS.items(), key=lambda kv: kv[1][0])[:64]
            for k, _ in oldest:
                _ACTION_SNAPSHOTS.pop(k, None)
        _ACTION_SNAPSHOTS[str(action_name)] = (now + float(ttl_sec), snap)


def detect_file_drift_against_action_snapshot(
    old_action: str | None,
    prepared: dict[str, Any],
) -> list[str] | None:
    """If `old_action` was issued for the SAME `(seat, delivery, text, file paths)` with different file sha256s, return changed paths."""
    if not old_action or not str(old_action).startswith("send-files:"):
        return None
    now = time.time()
    with _ACTION_SNAP_LOCK:
        rec = _ACTION_SNAPSHOTS.get(str(old_action))
    if not rec or rec[0] < now:
        return None
    snap = rec[1]
    if (
        snap["seat"] != str(prepared["seat"])
        or snap["delivery"] != str(prepared["delivery"])
        or snap["text"] != str(prepared["text"])
    ):
        return None
    old_hashes: dict[str, str] = snap["file_hashes"]
    cur_hashes = {str(f["path"]): str(f["sha256"]) for f in prepared["expanded_files"]}
    if set(old_hashes.keys()) != set(cur_hashes.keys()):
        # Same picked folder/files had a member added or removed!
        diff = sorted(set(old_hashes.keys()) ^ set(cur_hashes.keys()))
        return diff or sorted(cur_hashes.keys())
    changed = sorted(p for p, h in cur_hashes.items() if old_hashes.get(p) != h)
    return changed if changed else None


def prepare_deck_send_files_payload(
    target_sess: dict[str, Any],
    *,
    raw_files: Any,
    raw_text: Any,
    requested_delivery: str | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    """Validate, expand, hash, and bind a Deck `send-files` payload (checked BOTH before and after Face ID)."""
    text = str(raw_text or "")
    if len(text) > MAX_SEND_TEXT_CHARS:
        raise OwnerSendError(
            400,
            "text_too_long",
            f"Text exceeds the maximum length of {MAX_SEND_TEXT_CHARS} characters",
            extra={"max": MAX_SEND_TEXT_CHARS},
        )
    if raw_files is None:
        raw_list: list[Any] = []
    elif isinstance(raw_files, list):
        raw_list = raw_files
    else:
        raise OwnerSendError(400, "invalid_files", "'files' must be a list")

    if not raw_list and not text.strip():
        raise OwnerSendError(400, "empty_payload", "Pick at least one file or enter a message")

    if len(raw_list) > MAX_SEND_FILES:
        raise OwnerSendError(
            400,
            "too_many_files",
            f"You can send at most {MAX_SEND_FILES} files at once",
            extra={"max": MAX_SEND_FILES},
        )

    base_root = Path(os.path.realpath(str(root))) if root is not None else allowlist_root_dir()
    expanded: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    changed_paths: list[str] = []

    for item in raw_list:
        if isinstance(item, str):
            item_obj: dict[str, Any] = {"path": item}
        elif isinstance(item, dict):
            item_obj = item
        else:
            raise OwnerSendError(400, "invalid_files", "Each file entry must be an object with 'path'")

        raw_p = str(item_obj.get("path") or "").strip()
        resolved = validate_allowed_path(raw_p, allow_dir=True, allow_file=True, root=base_root)
        st = resolved.stat()
        cur_mtime = str(int(st.st_mtime_ns))
        exp_mtime = item_obj.get("mtime_ns")
        exp_size = item_obj.get("size")
        kind_hint = str(item_obj.get("kind") or ("dir" if resolved.is_dir() else "file")).strip().lower()

        if resolved.is_dir():
            if kind_hint == "file":
                changed_paths.append(str(resolved))
                continue
            if exp_mtime is not None and str(exp_mtime) != cur_mtime:
                changed_paths.append(str(resolved))
                continue
            # Expand direct allowed regular files (newest first); empty folder sends its own path
            kids: list[tuple[int, Path]] = []
            try:
                for ent in os.scandir(resolved):
                    if not ent.name or ent.name.startswith("."):
                        continue
                    try:
                        rp = validate_allowed_path(resolved / ent.name, allow_dir=False, allow_file=True, root=base_root)
                        kids.append((int(rp.stat().st_mtime_ns), rp))
                    except (OwnerSendError, OSError):
                        continue
            except OSError as exc:
                raise OwnerSendError(403, "not_readable", f"Folder is not readable: {exc}") from exc
            kids.sort(key=lambda t: (-t[0], t[1].name.lower()))
            if not kids:
                p_str = str(resolved)
                if p_str not in seen_paths:
                    if len(expanded) >= MAX_SEND_FILES:
                        raise OwnerSendError(
                            400,
                            "too_many_files",
                            f"You can send at most {MAX_SEND_FILES} files at once",
                            extra={"max": MAX_SEND_FILES},
                        )
                    seen_paths.add(p_str)
                    expanded.append({
                        "path": p_str,
                        "name": resolved.name,
                        "kind": "dir",
                        "is_image": False,
                        "size": 0,
                        "mtime_ns": cur_mtime,
                        "sha256": hashlib.sha256(b"").hexdigest(),
                    })
            else:
                for _, kp in kids:
                    p_str = str(kp)
                    if p_str in seen_paths:
                        continue
                    if len(expanded) >= MAX_SEND_FILES:
                        raise OwnerSendError(
                            400,
                            "too_many_files",
                            f"You can send at most {MAX_SEND_FILES} files at once",
                            extra={"max": MAX_SEND_FILES},
                        )
                    kst = kp.stat()
                    seen_paths.add(p_str)
                    expanded.append({
                        "path": p_str,
                        "name": kp.name,
                        "kind": "file",
                        "is_image": is_image_path(kp),
                        "size": int(kst.st_size),
                        "mtime_ns": str(int(kst.st_mtime_ns)),
                        "sha256": sha256_file_stream(kp),
                    })
        else:
            if kind_hint == "dir":
                changed_paths.append(str(resolved))
                continue
            cur_size = int(st.st_size)
            if (exp_size is not None and int(exp_size) != cur_size) or (
                exp_mtime is not None and str(exp_mtime) != cur_mtime
            ):
                changed_paths.append(str(resolved))
                continue
            p_str = str(resolved)
            if p_str in seen_paths:
                continue
            if len(expanded) >= MAX_SEND_FILES:
                raise OwnerSendError(
                    400,
                    "too_many_files",
                    f"You can send at most {MAX_SEND_FILES} files at once",
                    extra={"max": MAX_SEND_FILES},
                )
            seen_paths.add(p_str)
            expanded.append({
                "path": p_str,
                "name": resolved.name,
                "kind": "file",
                "is_image": is_image_path(resolved),
                "size": cur_size,
                "mtime_ns": cur_mtime,
                "sha256": sha256_file_stream(resolved),
            })

    if changed_paths:
        raise OwnerSendError(
            409,
            "file_changed",
            "A file changed. Pick again.",
            extra={"changed": changed_paths},
        )

    caps = seat_delivery_capabilities(target_sess)
    if not caps.get("can_send_files"):
        raise OwnerSendError(
            400,
            "cannot_send_files",
            f"Seat '{target_sess.get('name')}' cannot receive files directly from Fleet",
        )

    has_images = any(f.get("is_image") for f in expanded)
    expected_delivery = str(caps["delivery_images"] if has_images else caps["delivery_files"])
    req_deliv = str(requested_delivery or "").strip().lower()
    if req_deliv and req_deliv != expected_delivery:
        raise OwnerSendError(
            409,
            "delivery_changed",
            f"Delivery mode for '{target_sess.get('name')}' changed to '{expected_delivery}'. Confirm again.",
            extra={"delivery": expected_delivery},
        )

    # Pre-check seat waiting / busy BEFORE requesting Face ID so the owner never wastes a tap
    st, waiting = check_seat_prompt_waiting(target_sess)
    if waiting:
        raise OwnerSendError(
            409,
            "seat_waiting",
            f"Seat '{target_sess.get('name')}' is waiting at a prompt ({waiting}); refusing to press Enter",
            extra={"dialog": waiting},
        )
    cur_state = str(st.get("state") or "idle")
    has_draft = (st.get("input_empty") is False) or bool(st.get("human_typing"))
    if expected_delivery == "resume":
        if has_draft:
            raise OwnerSendError(
                409,
                "seat_busy",
                f"{target_sess.get('name')} has unsent words in its input box. Try again when it's clear.",
                extra={"why": "draft"},
            )
        if cur_state not in ("idle", "idle+bg"):
            raise OwnerSendError(
                409,
                "seat_busy",
                f"{target_sess.get('name')} is in the middle of something. Try again when it's idle.",
                extra={"why": "turn"},
            )
    else:
        if has_draft:
            raise OwnerSendError(
                409,
                "seat_busy",
                f"{target_sess.get('name')} has unsent words in its input box. Try again when it's clear.",
                extra={"why": "draft"},
            )

    seat_name = str(target_sess.get("name") or "")
    canonical = {
        "seat": seat_name,
        "delivery": expected_delivery,
        "text": text,
        "files": sorted(
            [
                {
                    "path": str(f["path"]),
                    "kind": str(f.get("kind") or "file"),
                    "size": int(f["size"]),
                    "sha256": str(f["sha256"]),
                }
                for f in expanded
            ],
            key=lambda x: x["path"],
        ),
    }
    digest = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    action_name = f"send-files:{digest}"
    return {
        "seat": seat_name,
        "delivery": expected_delivery,
        "text": text,
        "expanded_files": expanded,
        "has_images": has_images,
        "payload_digest": digest,
        "action": action_name,
    }


def execute_deck_send_files(
    target_sess: dict[str, Any],
    prepared: dict[str, Any],
    *,
    credential_id: str,
    owner_send_source: str = "remote-deck",
    client_msg_id: str | None = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """Deliver a verified Face-ID-bound Deck `send-files` payload and write 0600 audit + owner_send record."""
    sd = Path(state_dir) if state_dir is not None else get_state_dir()
    cred_hash = hashlib.sha256(str(credential_id or "").encode("utf-8")).hexdigest()[:32]
    caller_tag = f"passkey:{cred_hash}"
    seat_name = str(prepared["seat"])
    text = str(prepared["text"])
    expanded = list(prepared["expanded_files"])
    delivery_mode = str(prepared["delivery"])

    try:
        res = deliver_owner_payload(
            target_sess,
            text=text,
            attached_files=expanded,
            delivery_mode=delivery_mode,
            reject_if_draft=True,
            require_idle_for_images=True,
            state_dir=sd,
        )
    except OwnerSendError as exc:
        append_owner_send_audit(
            path="deck-send-files",
            seat=seat_name,
            text=text,
            caller=caller_tag,
            delivery=delivery_mode,
            attached_files=expanded,
            result={"ok": False, "reason": exc.reason, "error": exc.message},
            state_dir=sd,
        )
        raise

    clean_cid = str(client_msg_id or "").strip()[:80]
    msg_id = clean_cid or f"ow-{uuid.uuid4().hex[:16]}"
    sent_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    delivered_text = str(res.get("delivered_text") or "").strip()
    img_count = sum(1 for f in expanded if f.get("is_image"))
    record_text = (
        delivered_text
        or text.strip()
        or (" ".join(f"[Image #{i + 1}]" for i in range(img_count)) if img_count > 0 else "")
        or ", ".join(str(f.get("name") or f.get("path")) for f in expanded)
    )
    files_meta = [
        {"name": str(f.get("name") or Path(str(f.get("path") or "")).name), "is_image": bool(f.get("is_image"))}
        for f in expanded
        if isinstance(f, dict) and (f.get("name") or f.get("path"))
    ]
    record_owner_send(
        seat_name,
        record_text,
        source=owner_send_source,
        sent_at=sent_at,
        client_msg_id=msg_id,
        files=files_meta or None,
        display_text=text.strip() if files_meta else None,
    )
    append_owner_send_audit(
        path="deck-send-files",
        seat=seat_name,
        text=record_text,
        caller=caller_tag,
        delivery=str(res.get("delivery") or delivery_mode),
        attached_files=expanded,
        result={"ok": True, "delivered_via": res.get("delivered_via"), "msg_id": msg_id},
        state_dir=sd,
    )
    return {
        "ok": True,
        "sent": len(expanded),
        "queued": bool(res.get("queued", False)),
        "delivery": str(res.get("delivery") or delivery_mode),
        "attached_images": int(res.get("attached_images", 0)),
        "delivered_via": res.get("delivered_via"),
        "delivered_at": sent_at,
        "msg_id": msg_id,
    }
