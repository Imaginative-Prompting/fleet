"""Fleet Watchdog: transient API-error auto-retry, director stall heartbeats, and stalled-team status.

Lives entirely inside `fleetd` (zero crons inside agent sessions).
1. Auto-retry: when a session goes idle after a transient API/network error (e.g.
   "API Error: Connection lost mid-response", overloaded, 5xx — never rate/quota limits),
   waits ~60s and sends ONE "continue". If another API error occurs after that retry,
   posts ONE Fleet Brief instead of looping.
2. Director heartbeat: groups each project's director + workers. Only when the project
   has open work (open items in its STATE/director doc, or a worker went idle after the
   director's last turn waiting on a reply) AND is NOT stopped/paused/quota-limited/waiting
   on the owner, if the director AND all its workers sit idle > ~30 min, marks the team
   "stalled" and sends the director ONE "resume: check your workers and open items".
"""
from __future__ import annotations

import glob
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable

from .briefs import classify_project_slug, list_briefs, load_project_pauses, post_brief
from .config import (
    IM_PROMPTING_ROOT,
    LOGIN_EXPIRY_AUTO_RESEAT_SEC,
    LOGIN_EXPIRY_WARN_TIERS,
    REPO_ROOT,
    get_chief_self_heal,
    get_state_dir,
    has_chrome_ext_tag,
    load_accounts,
    load_settings,
    read_json,
    send_owner_webpush,
    state_lock,
    write_json_atomic,
)
from .messaging import _sock_call, list_sessions, send_message
from .orphans import classify_seat_auth_vs_stranding
from .owner import meta_role_names, role_name
from .projects import pick_recovery_account
from .usage import (
    _scoped_footer_disagrees_with_fresh_cache,
    _scoped_match_is_quoted_or_message,
    cached_scoped_limit_for_account,
    evaluate_account_identities,
    fmt_countdown,
    parse_claude_scoped_limit_text,
    probe_claude_account,
    record_scoped_limit_observation,
)

API_ERROR_RETRY_DELAY_SEC = 60.0
API_ERROR_ESCALATE_WINDOW_SEC = 1800.0
DIRECTOR_STALL_IDLE_SEC = 1800.0  # 30 minutes
DIRECTOR_HEARTBEAT_COOLDOWN_SEC = 7200.0  # at most 1 heartbeat per stall episode / 2h
STALE_LOCK_DEAD_PID_SEC = 60.0
STALE_LOCK_IDLE_SESSION_SEC = 1200.0  # 20 minutes idle with zero bg processes
SCOPED_EARLY_WARN_PCT = 95.0
LIMIT_STALL_COOLDOWN_SEC = 14400.0  # 4 hours per (session, account, limit message)
QUOTA_ALERT_MIN_COOLDOWN_SEC = 900.0  # 15m floor per (account, scope, tier) even if reset_text formatting varies
AUTO_PROBE_STALE_SEC = 1800.0  # 30 minutes stale cachedUsage while sessions on that account are active
CHIEF_OF_STAFF_SESSION = "chief-of-staff"
FLEET_USAGE_SESSION = "fleet-usage"

DEFAULT_LOCK_GLOBS: tuple[str, ...] = ()


def load_lock_globs() -> tuple[str, ...]:
    """Load optional stale-lock watch globs from settings.json['lock_globs'] (empty by default)."""
    raw = load_settings().get("lock_globs")
    if isinstance(raw, list):
        out = [str(Path(g).expanduser()) for g in raw if isinstance(g, str) and g.strip()]
        return tuple(out)
    return DEFAULT_LOCK_GLOBS

PID_IN_LOCK_RE = re.compile(r"\bpid\s*[:=]\s*(\d{2,7})\b", re.IGNORECASE)

# Explicit exclusions: quota/rate/auth limits are NEVER transient retryable API errors.
NON_RETRYABLE_ERROR_RE = re.compile(
    r"(hit your .{0,40}limit|usage limit|rate limit|resets [A-Z][a-z]{2}\s+\d|"
    r"HTTP\s*429|\b429\b|too many requests|credit balance|billing|"
    r"not\s*logged\s*in|please\s*run\s*/login|run\s*/login|"
    r"invalid_api_key|authentication_error|HTTP\s*40[13]|\b401\b|\b403\b)",
    re.IGNORECASE,
)

# Strict anchored CLI auth-error patterns (NEVER match quoted prose, tool output, or website/page text!):
# 1) Exact Claude Code API-error assistant turn: "Not logged in · Please run /login" / "Login reached its time limit · Please run /login" / etc.
STRICT_AUTH_SNIPPET_RE = re.compile(
    r"^\s*(?:not\s+logged\s+in|invalid\s+api\s+key|login\s+reached\s+its\s+time\s+limit|login\s+expired|oauth\s+token\s+revoked)\s*[·•\-:]\s*(?:please\s+)?run\s+/login\s*\.?\s*$",
    re.IGNORECASE,
)
# 2) Claude Code's own bottom status-bar / prompt sign-out banner ONLY (anchored full-line; never tool output or page text):
_AUTH_BANNER_PHRASE_PAT = (
    r"(?:not\s*logged\s*in|invalid\s*api\s*key|"
    r"login\s*reached\s*its\s*time\s*limit|login\s*expired|oauth\s*token\s*revoked)"
    r"\s*[·•]\s*(?:please\s*)?run\s*/login"
)
STRICT_AUTH_STANDALONE_FOOTER_RE = re.compile(
    r"^\s*(?P<phrase>" + _AUTH_BANNER_PHRASE_PAT + r")\s*\.?\s*$",
    re.IGNORECASE,
)
STRICT_AUTH_STATUSBAR_FOOTER_RE = re.compile(
    r"^\s*(?:"
    r"(?:claude-\d+\s*[·•]\s*)?(?:opus|sonnet|haiku|fable|claude)[^\n\"'`<>│┌└├┤┬┴┼{}\[\]]{0,120}(?:\d+%\s*[·•]?|[·•])\s*"
    r"|[^\n\"'`<>│┌└├┤┬┴┼{}\[\]]{0,100}(?:ctx|5h|7d)\s*\d+%\s*[·•]?\s*"
    r")(?P<phrase>" + _AUTH_BANNER_PHRASE_PAT + r")\s*\.?\s*$",
    re.IGNORECASE,
)
STRICT_AUTH_FOOTER_RE = re.compile(
    r"^(?:"
    r"\s*(?:" + _AUTH_BANNER_PHRASE_PAT + r")\s*\.?\s*"
    r"|\s*(?:(?:claude-\d+\s*[·•]\s*)?(?:opus|sonnet|haiku|fable|claude)[^\n\"'`<>│┌└├┤┬┴┼{}\[\]]{0,120}(?:\d+%\s*[·•]?|[·•])\s*"
    r"|[^\n\"'`<>│┌└├┤┬┴┼{}\[\]]{0,100}(?:ctx|5h|7d)\s*\d+%\s*[·•]?\s*)(?:" + _AUTH_BANNER_PHRASE_PAT + r")\s*\.?\s*"
    r")$",
    re.IGNORECASE,
)
_AUTH_FOOTER_DISQUALIFY_RE = re.compile(
    r"(?:https?://|[\"'`<>{}\[\]│┌└├┤┬┴┼]|^\s*⎿|\b(?:stdout|stderr|error|warning|http|html|json|page|tool|result)\s*[:=])",
    re.IGNORECASE,
)
_PTY_PROMPT_BOUNDARY_RE = re.compile(r"^\s*(?:[❯›](?:\s|$)|[─━═\-]{8,}\s*$)")
_PTY_TOOL_OUTPUT_RE = re.compile(r"^\s*(?:⎿|[⏺●]\s*[A-Za-z0-9_.-]+\s*\()")
AUTH_PROSE_EXCLUDE_RE = re.compile(
    r"(watchdog|auth-blocked|blocked:auth|from\s+fleet|from\s+chief-of-staff|please\s+match|false\s+positive)",
    re.IGNORECASE,
)

# Transient mid-stream / 5xx / overloaded / network failures eligible for 1 auto-"continue".
TRANSIENT_API_ERROR_RE = re.compile(
    r"(API Error:\s*(?:Connection lost|5\d\d|Overloaded|Internal server error|"
    r"Bad gateway|Service unavailable|Gateway timeout|Request timed out|terminated|"
    r"fetch failed|network|Unable to connect)|"
    r"Connection lost mid-response|"
    r"overloaded_error|internal_server_error|\b529\b\s*Overloaded|"
    r"ECONNRESET|ETIMEDOUT|EPIPE|socket hang up|stream ended unexpectedly)",
    re.IGNORECASE,
)

# Project-level STOP / HOLD / PAUSED / PARKED / CANCELLED markers in director.md / STATE.md / SESSIONS.md.
DOC_STOPPED_RE = re.compile(
    r"(STOPPED,\s*on your word|TEAM IS STOPPED|TEAM IS PARKED|STOPPED FOR USAGE|"
    r"FILM IS CANCELLED|FILM WAS CANCELLED|CANCELLED ON \d|"
    r"all\s+\w+\s+are\s+(?:closed|parked)|"
    r"^\*\*[^*\n]*\b(STOPPED|PAUSED|ON HOLD|PARKED|CANCELLED|CANCELED)\b|"
    r"\b(?:work is stopped|grid is stopped|team is parked|sessions? parked|stood down|standing down)\b)",
    re.IGNORECASE | re.MULTILINE,
)

# Snippet markers indicating a director or worker explicitly stood down / parked / stopped.
SNIPPET_STOPPED_RE = re.compile(
    r"\b(still stopped|is stopped|stays held|standing down|stood down|"
    r"team is parked|is parked|parked until|film is cancelled|is cancelled|are parked|paused on his word)\b",
    re.IGNORECASE,
)

# Explicit open-work markers inside a project's STATE / director doc.
DOC_OPEN_WORK_RE = re.compile(
    r"(^\s*-\s*\[\s\]\s+\S|"
    r"^##\s+(?:Open|In[- ]flight|Active|Next(?:\s+up)?|To ?do|Remaining)\b|"
    r"\b(?:in flight|in a gate|being built|waiting on a gate|open items?)\b)",
    re.IGNORECASE | re.MULTILINE,
)

# Worker snippet hints indicating the worker finished and is waiting on its director.
WORKER_WAITING_DIR_RE = re.compile(
    r"(waiting on the director|checked in with (?:the )?director|awaiting director|"
    r"handoff is refreshed and the lead has been told|sent .* to (?:the )?(?:director|lead))",
    re.IGNORECASE,
)

# Meta/infrastructure directors are never nudged as project teams.
META_DIRECTORS = {"chief-of-staff", "fleet-director", "fleet-usage"}


def load_usage_manager_paused_rules(doc_path: Path | None = None) -> dict[str, set[str]]:
    """Parse the `- **Paused**` bullet list from `usage-manager.md` into match rules.

    Extracts exact session names, wildcard prefixes (e.g. `app-*`), short session suffixes
    (e.g. `-3a`, `-70`), and project titles. Checks `<state_dir>/usage-manager.md` before
    `<repo>/docs/usage-manager.md` and degrades cleanly to empty rules when absent.
    """
    rules: dict[str, set[str]] = {"exact": set(), "prefixes": set(), "suffixes": set(), "keywords": set()}
    if doc_path is not None:
        path = doc_path
    else:
        state_doc = get_state_dir() / "usage-manager.md"
        path = state_doc if state_doc.is_file() else (REPO_ROOT / "docs" / "usage-manager.md")
    if not path.is_file():
        return rules
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return rules

    in_paused = False
    for raw in lines:
        if not in_paused:
            if re.match(r"^\s*-\s*\*\*Paused\*\*", raw, re.IGNORECASE):
                in_paused = True
            continue
        # Stop at the next top-level bullet, blank-followed heading, or non-indented line
        if re.match(r"^(?:#|-\s+\*\*|-\s+\S)", raw):
            break
        m_sub = re.match(r"^\s{2,}-\s+(.+)$", raw)
        if not m_sub:
            continue
        item = m_sub.group(1).strip()
        # Split "Title (members; note)" into lead title + parenthetical list
        m_par = re.match(r"^([^(]+?)(?:\(([^)]*)\))?$", item)
        lead = (m_par.group(1) if m_par else item).strip().lower()
        inside = (m_par.group(2) if (m_par and m_par.group(2)) else "").strip().lower()

        if lead:
            if re.fullmatch(r"-[0-9a-f]{2,4}", lead):
                rules["suffixes"].add(lead)
            else:
                rules["exact"].add(lead)
                if len(lead) >= 4:
                    rules["keywords"].add(lead)

        # Strip "; ..." trailing notes inside parens (e.g. "; grid stopped 19 Nov ~20:40")
        member_part = inside.split(";", 1)[0]
        if "streamer" in inside:
            rules["keywords"].add("streamer")
        for raw_tok in re.split(r"[,+]", member_part):
            tok = raw_tok.strip().strip("`'\"").lower()
            if not tok or tok == "director":
                continue
            if tok.endswith("*"):
                pref = tok[:-1].strip()
                if pref:
                    rules["prefixes"].add(pref)
            elif re.fullmatch(r"-[0-9a-f]{2,4}", tok):
                rules["suffixes"].add(tok)
            elif " " in tok or "-" in tok:
                # Avoid generic descriptive prose like "the streamer chat study"
                if not tok.startswith(("the ", "project ", "grid ")):
                    rules["exact"].add(tok)
    return rules


def load_manifest_paused_names() -> set[str]:
    """Return lowercased session names explicitly marked `paused: true` in `manifest.json`."""
    m = read_json(get_state_dir() / "manifest.json", {}) or {}
    out: set[str] = set()
    for entry in m.get("sessions") or []:
        if isinstance(entry, dict) and entry.get("paused") is True and entry.get("name"):
            out.add(str(entry["name"]).strip().lower())
    return out


def is_session_paused(
    name: str,
    *,
    paused_rules: dict[str, set[str]],
    manifest_paused: set[str],
    project_pauses: dict[str, dict[str, Any]] | None = None,
    slug: str = "",
    title: str = "",
    project: str = "",
    cwd: str = "",
    explicit_paused: bool = False,
) -> tuple[bool, str]:
    """Return `(True, reason)` if a session or project/team is paused in Fleet, manifest, or `docs/usage-manager.md`."""
    nlow = (name or "").strip().lower()
    if explicit_paused or (nlow and nlow in manifest_paused):
        return True, "paused in manifest"
    if project_pauses:
        cand_slugs: list[str] = []
        if slug:
            cand_slugs.append(slug.strip().lower())
        inferred = classify_project_slug(name=name, project=project or slug, cwd=cwd)
        if inferred and inferred not in cand_slugs:
            cand_slugs.append(inferred)
        for pslug in cand_slugs:
            if pslug and bool((project_pauses.get(pslug) or {}).get("paused")):
                return True, f"project '{pslug}' paused in Fleet"
    if nlow in paused_rules.get("exact", ()):
        return True, "paused in docs/usage-manager.md"
    for pref in paused_rules.get("prefixes", ()):
        if nlow.startswith(pref):
            return True, f"paused prefix '{pref}*' in docs/usage-manager.md"
    for suf in paused_rules.get("suffixes", ()):
        if nlow == suf or nlow.endswith(suf):
            return True, f"paused session '{suf}' in docs/usage-manager.md"
    hay = " ".join(x for x in (nlow, (slug or "").lower(), (title or "").lower()) if x)
    for kw in paused_rules.get("keywords", ()):
        if kw and kw in hay:
            return True, f"paused project '{kw}' in docs/usage-manager.md"
    return False, ""

# Optional user-configured project teams (loaded from `<state_dir>/projects.json`; empty by default).
PROJECT_TEAMS: list[dict[str, Any]] = []


def load_project_teams() -> list[dict[str, Any]]:
    """Return configured watchdog project teams from `<state_dir>/projects.json` (empty by default)."""
    if PROJECT_TEAMS:
        return list(PROJECT_TEAMS)
    raw = read_json(get_state_dir() / "projects.json", None)
    entries = raw.get("projects") if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    if not isinstance(entries, list):
        return []
    teams: list[dict[str, Any]] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        slug = str(item.get("slug") or item.get("id") or "").strip()
        director = str(item.get("director") or "").strip()
        if not slug or not director:
            continue
        prefixes = tuple(str(p).strip() for p in (item.get("worker_prefixes") or item.get("prefixes") or ()) if str(p).strip())
        globs = tuple(str(Path(str(g)).expanduser()) for g in (item.get("state_globs") or ()) if str(g).strip())
        teams.append(
            {
                "slug": slug,
                "title": str(item.get("title") or item.get("label") or slug).strip(),
                "director": director,
                "worker_prefixes": prefixes,
                "state_globs": globs,
            }
        )
    return teams


def _watchdog_state_path() -> Path:
    return get_state_dir() / "watchdog-state.json"


def load_watchdog_state() -> dict[str, Any]:
    raw = read_json(_watchdog_state_path(), {})
    if not isinstance(raw, dict):
        raw = {}
    return {
        "api_retries": raw.get("api_retries") if isinstance(raw.get("api_retries"), dict) else {},
        "heartbeats": raw.get("heartbeats") if isinstance(raw.get("heartbeats"), dict) else {},
        "stale_locks": raw.get("stale_locks") if isinstance(raw.get("stale_locks"), dict) else {},
        "quota_alerts": raw.get("quota_alerts") if isinstance(raw.get("quota_alerts"), dict) else {},
        "limit_stalls": raw.get("limit_stalls") if isinstance(raw.get("limit_stalls"), dict) else {},
        "auth_stalls": raw.get("auth_stalls") if isinstance(raw.get("auth_stalls"), dict) else {},
        "auth_briefs": raw.get("auth_briefs") if isinstance(raw.get("auth_briefs"), dict) else {},
        "account_identity_alerts": (
            raw.get("account_identity_alerts") if isinstance(raw.get("account_identity_alerts"), dict) else {}
        ),
        "login_expiry_warnings": (
            raw.get("login_expiry_warnings") if isinstance(raw.get("login_expiry_warnings"), dict) else {}
        ),
        "login_auto_reseat": (
            raw.get("login_auto_reseat") if isinstance(raw.get("login_auto_reseat"), dict) else {}
        ),
        "login_auto_reseat_history": (
            raw.get("login_auto_reseat_history") if isinstance(raw.get("login_auto_reseat_history"), list) else []
        ),
        "auto_probes": raw.get("auto_probes") if isinstance(raw.get("auto_probes"), dict) else {},
        "recent_actions": raw.get("recent_actions") if isinstance(raw.get("recent_actions"), list) else [],
    }


def _fmt_since(ts: float) -> str:
    try:
        return time.strftime("%H:%M %Z", time.localtime(float(ts)))
    except Exception:
        return "unknown"


def _pid_is_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _short_lock_label(path: Path) -> str:
    try:
        return str(path.relative_to(IM_PROMPTING_ROOT))
    except ValueError:
        try:
            return "~/" + str(path.relative_to(Path.home()))
        except ValueError:
            return str(path)


def _read_lock_metadata(lock_path: Path) -> tuple[str, int | None, float]:
    """Read `(holder_hint, pid_or_none, mtime)` from a lock file or POSIX lock directory (`landing.lock/who`)."""
    st = lock_path.stat()
    mtime = float(st.st_mtime)
    texts: list[str] = []
    if lock_path.is_dir():
        for fname in ("who", "pid", "owner", "lock", "meta.json"):
            fp = lock_path / fname
            if fp.is_file():
                try:
                    fst = fp.stat()
                    mtime = max(mtime, float(fst.st_mtime))
                    texts.append(fp.read_text(encoding="utf-8", errors="replace")[:2000])
                except OSError:
                    continue
        if not texts:
            for fp in sorted(lock_path.iterdir())[:4]:
                if fp.is_file():
                    try:
                        fst = fp.stat()
                        mtime = max(mtime, float(fst.st_mtime))
                        texts.append(fp.read_text(encoding="utf-8", errors="replace")[:2000])
                    except OSError:
                        continue
    elif lock_path.is_file():
        try:
            texts.append(lock_path.read_text(encoding="utf-8", errors="replace")[:2000])
        except OSError:
            pass

    combined = "\n".join(t.strip() for t in texts if t.strip()).strip()
    pid: int | None = None
    holder = ""

    if combined:
        # JSON lock payload: {"pid": 12345, "session": "..."}
        if combined.startswith("{"):
            try:
                obj = json.loads(combined)
                if isinstance(obj, dict):
                    if obj.get("pid") is not None:
                        pid = int(obj["pid"])
                    holder = str(obj.get("session") or obj.get("who") or obj.get("owner") or "").strip()
            except (ValueError, TypeError):
                pass
        if pid is None:
            m_pid = PID_IN_LOCK_RE.search(combined)
            if m_pid:
                pid = int(m_pid.group(1))
            else:
                for ln in combined.splitlines():
                    s = ln.strip()
                    if s.isdigit() and 2 <= len(s) <= 7:
                        pid = int(s)
                        break
        if not holder:
            first_line = combined.splitlines()[0].strip()
            tok = first_line.split()[0].rstrip(":,;") if first_line else ""
            if tok and not tok.isdigit():
                holder = tok
    return holder, pid, mtime


def scan_stale_locks(
    sessions: list[dict[str, Any]],
    *,
    now: float,
    lock_globs: tuple[str, ...] | list[str] = DEFAULT_LOCK_GLOBS,
    dead_pid_age_sec: float = STALE_LOCK_DEAD_PID_SEC,
    idle_session_age_sec: float = STALE_LOCK_IDLE_SESSION_SEC,
    pid_alive_fn: Callable[[int], bool] = _pid_is_alive,
) -> list[dict[str, Any]]:
    """Find `landing.lock`-style locks whose holder PID is dead or whose holder session is idle with no bg gate."""
    by_low = {str(s.get("name") or "").lower(): s for s in sessions}
    seen: set[str] = set()
    stale: list[dict[str, Any]] = []

    for pat in lock_globs:
        for hit in sorted(glob.glob(pat)):
            p = Path(hit)
            rpath = str(p)
            if rpath in seen or not p.exists():
                continue
            seen.add(rpath)
            try:
                holder, pid, mtime = _read_lock_metadata(p)
            except OSError:
                continue
            age_sec = max(0.0, now - mtime)
            label = _short_lock_label(p)
            reason = ""
            holder_session: str | None = None

            if pid is not None:
                if not pid_alive_fn(pid) and age_sec >= dead_pid_age_sec:
                    reason = f"holder PID {pid} is dead"
            elif holder:
                sess = by_low.get(holder.lower())
                if sess is None:
                    if age_sec >= idle_session_age_sec:
                        reason = f"holder session '{holder}' is not running"
                else:
                    holder_session = str(sess["name"])
                    st = str(sess.get("state") or "idle").lower()
                    bg = sess.get("bg_procs") or []
                    if st == "idle" and not bg and age_sec >= idle_session_age_sec:
                        reason = f"holder '{holder_session}' is idle with no background gate running"
            elif age_sec >= max(idle_session_age_sec, 3600.0):
                reason = "lock file has no live holder info"

            if reason:
                stale.append(
                    {
                        "path": rpath,
                        "label": label,
                        "holder": holder or "unknown",
                        "holder_session": holder_session,
                        "pid": pid,
                        "mtime": int(mtime),
                        "age_min": int(age_sec // 60),
                        "since": _fmt_since(mtime),
                        "reason": reason,
                    }
                )
    return stale


def save_watchdog_state(state: dict[str, Any]) -> None:
    state["recent_actions"] = list(state.get("recent_actions") or [])[-30:]
    with state_lock("watchdog"):
        write_json_atomic(_watchdog_state_path(), state, mode=0o600)


def detect_transient_api_error(text: str | None) -> str | None:
    """Return a short normalized transient API error summary, or None if not a retryable API error."""
    s = str(text or "").strip()
    if not s:
        return None
    if NON_RETRYABLE_ERROR_RE.search(s):
        return None
    m = TRANSIENT_API_ERROR_RE.search(s)
    if not m:
        return None
    return s[:120]


# Explicit CLI quota-wall banners (unambiguous on their own when unquoted).
_QUOTA_CLI_BANNER_RE = re.compile(
    r"(you['’]?ve\s+hit\s+your\s+[^\n]{0,40}limit[^\n]*|"
    r"usage\s+limit\s+reached[^\n]*|"
    r"limit\s+reached[^\n]{0,50}resets[^\n]*)",
    re.IGNORECASE,
)

# API/CLI error lines (NEVER match bare "rate limit" in engineering prose; must be anchored as an error line).
_QUOTA_API_ERROR_LINE_RE = re.compile(
    r"^(?:api\s+error:\s*429\b[^\n]*|"
    r"(?:(?:api\s+)?error(?:\s*\([^)]*\))?:\s*(?:429\b[^\n]{0,120})?|"
    r"http\s*429\b[:\s-]*|"
    r"anthropic\s+)?(?:"
    r"rate[\s_-]+limit\s+(?:exceeded|reached|error)\b[^\n]*|"
    r"rate_limit_error\b[^\n]*|"
    r"quota\s+exceeded\b[^\n]*|"
    r"too\s+many\s+requests\b[^\n]*|"
    r"http\s*429\b[^\n]*"
    r"))",
    re.IGNORECASE,
)

QUOTA_LIMIT_STALL_RE = re.compile(
    r"(you['’]?ve\s+hit\s+your\s+[^\n]{0,40}limit[^\n]*|"
    r"usage\s+limit\s+reached[^\n]*|"
    r"limit\s+reached[^\n]{0,50}resets[^\n]*|"
    r"rate[\s_-]+limit\s+(?:exceeded|reached|error)\b[^\n]*|"
    r"rate_limit_error\b[^\n]*|"
    r"quota\s+exceeded\b[^\n]*|"
    r"(?:api\s+error:\s*429|HTTP\s*429)\b[^\n]*)",
    re.IGNORECASE,
)


def is_quota_limited_snippet(text: str | None) -> bool:
    s = str(text or "").strip()
    return bool(s and (detect_quota_limit_stall(s) or detect_auth_blocked(s)))


def detect_quota_limit_stall(text: str | None) -> str | None:
    """Return the matched quota/rate limit message when a session stopped on a limit, else None.

    Never matches bare 'rate limit' in normal prose (e.g. 'the chat's rate limit spreads over several minutes').
    """
    s = str(text or "").strip()
    if not s:
        return None
    # 1. Explicit CLI limit banners anywhere on an unquoted line
    for m in _QUOTA_CLI_BANNER_RE.finditer(s):
        if _scoped_match_is_quoted_or_message(s, m.start(), m.end()):
            continue
        return m.group(0).strip()[:120]
    # 2. Structured API/HTTP 429 / rate_limit_error lines — require line-start error shape so prose never triggers
    for raw_ln in s.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        m_err = _QUOTA_API_ERROR_LINE_RE.match(ln)
        if not m_err:
            continue
        idx = s.find(ln)
        if idx >= 0 and _scoped_match_is_quoted_or_message(s, idx, idx + len(ln)):
            continue
        return ln[:120]
    return None


_SCOPED_LIMIT_HIT_RE = re.compile(
    r"you['’]?ve\s+hit\s+your\s+([a-z0-9][a-z0-9 ._-]{0,30}?)\s+limit\b",
    re.IGNORECASE,
)
_LIMIT_RESET_TEXT_RE = re.compile(
    r"(?:resets?\s+(?:at\s+)?|try\s+again\s+(?:at|in)\s+)([^.\n]+)",
    re.IGNORECASE,
)
_LIMIT_DATE_RE = re.compile(
    r"\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|mon|tue|wed|thu|fri|sat|sun)\b",
    re.IGNORECASE,
)
_LIMIT_CLOCK_RE = re.compile(r"\b\d{1,2}(?::\d{2})?\s*(?:am|pm)\b", re.IGNORECASE)
_LIMIT_WEEK_RE = re.compile(r"\b(?:weekly|7[\s-]?day|7d|week)\b", re.IGNORECASE)
_LIMIT_5H_RE = re.compile(r"\b(?:5[\s-]?hour|5h|session)\b", re.IGNORECASE)
_LIMIT_RATE_RE = re.compile(
    r"(?:\b429\b|rate[\s_-]+limit|rate_limit_error|too\s+many\s+requests)",
    re.IGNORECASE,
)


def _to_epoch_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if f > 0 else None
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            f = float(s)
            return f if f > 0 else None
        except ValueError:
            pass
        try:
            from datetime import datetime

            return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _extract_limit_reset_text(limit_msg: str) -> str | None:
    m = _LIMIT_RESET_TEXT_RE.search(limit_msg or "")
    if not m:
        return None
    txt = m.group(1).strip()
    txt = re.split(r"\s+(?:/model|/upgrade|please\s+)", txt, maxsplit=1, flags=re.IGNORECASE)[0]
    txt = txt.strip(" ·,;:-\t")
    return txt[:64] if txt else None


def _norm_scope_kind(raw: str) -> str:
    low = raw.strip().lower()
    if low in ("5-hour", "5 hour", "5h", "session"):
        return "5h"
    if low in ("weekly", "7-day", "7 day", "7d", "week"):
        return "week"
    slug = re.sub(r"[^a-z0-9]+", "-", low).strip("-")
    return slug or "quota"


def _find_matching_scoped_limit(acct_usage: dict[str, Any] | None, kind: str) -> dict[str, Any] | None:
    if not isinstance(acct_usage, dict):
        return None
    for sc in acct_usage.get("scoped_limits") or []:
        if not isinstance(sc, dict):
            continue
        sc_name = _norm_scope_kind(str(sc.get("name") or ""))
        if sc_name == kind:
            return sc
    return None


def _infer_limit_kind(
    limit_msg: str,
    reset_text: str | None,
    acct_usage: dict[str, Any] | None,
) -> str:
    m_sc = _SCOPED_LIMIT_HIT_RE.search(limit_msg)
    if m_sc:
        return _norm_scope_kind(m_sc.group(1))
    if _LIMIT_WEEK_RE.search(limit_msg):
        return "week"
    if _LIMIT_5H_RE.search(limit_msg):
        return "5h"
    if _LIMIT_RATE_RE.search(limit_msg):
        return "rate"
    if isinstance(acct_usage, dict):
        five_pct = acct_usage.get("five_hour_pct")
        seven_pct = acct_usage.get("seven_day_pct")
        five_full = isinstance(five_pct, (int, float)) and float(five_pct) >= 99.0
        seven_full = isinstance(seven_pct, (int, float)) and float(seven_pct) >= 99.0
        if seven_full and not five_full:
            return "week"
        if five_full:
            return "5h"
    if reset_text and _LIMIT_DATE_RE.search(reset_text):
        return "week"
    if (reset_text and _LIMIT_CLOCK_RE.search(reset_text)) or (
        isinstance(acct_usage, dict) and _to_epoch_float(acct_usage.get("five_hour_resets_at")) is not None
    ):
        return "5h"
    return "quota"


def _account_limit_has_reset(
    *,
    kind: str,
    since_ts: float,
    acct_usage: dict[str, Any] | None,
    prev_lim: dict[str, Any] | None,
    now: float,
) -> bool:
    """Return True when cached account usage shows the hit limit window has reset since `since_ts` (zero new polling)."""
    if isinstance(prev_lim, dict):
        prev_ra = _to_epoch_float(prev_lim.get("resets_at"))
        if prev_ra is not None and now >= prev_ra:
            return True
    if not isinstance(acct_usage, dict):
        return False

    acct_updated = max(
        _to_epoch_float(acct_usage.get("updated_at")) or 0.0,
        _to_epoch_float(acct_usage.get("cached_usage_fetched_at")) or 0.0,
    )
    if kind == "5h":
        ra = _to_epoch_float(acct_usage.get("five_hour_resets_at"))
        if ra is not None:
            if ra <= now:
                return True
            if (ra - 5 * 3600.0) > since_ts + 60.0:
                return True
        pct = acct_usage.get("five_hour_pct")
        if isinstance(pct, (int, float)) and float(pct) < 90.0 and acct_updated > since_ts:
            return True
        return False

    if kind == "week":
        ra = _to_epoch_float(acct_usage.get("seven_day_resets_at"))
        if ra is not None:
            if ra <= now:
                return True
            if (ra - 7 * 86400.0) > since_ts + 60.0:
                return True
        pct = acct_usage.get("seven_day_pct")
        if isinstance(pct, (int, float)) and float(pct) < 90.0 and acct_updated > since_ts:
            return True
        return False

    if kind not in ("rate", "quota"):
        sc = _find_matching_scoped_limit(acct_usage, kind)
        if sc is not None:
            sc_ra = _to_epoch_float(sc.get("resets_at"))
            if sc_ra is not None and sc_ra <= now:
                return True
            sc_updated = max(
                _to_epoch_float(acct_usage.get("scoped_updated_at")) or 0.0,
                _to_epoch_float(acct_usage.get("cached_usage_fetched_at")) or 0.0,
            )
            sc_pct = sc.get("percent")
            if isinstance(sc_pct, (int, float)) and float(sc_pct) < 90.0 and sc_updated > since_ts:
                return True
        return False

    if kind == "quota":
        pcts = [
            float(acct_usage[k])
            for k in ("five_hour_pct", "seven_day_pct")
            if isinstance(acct_usage.get(k), (int, float))
        ]
        if pcts and all(p < 90.0 for p in pcts) and acct_updated > since_ts:
            return True
    return False


def build_session_limit_info(
    limit_msg: str,
    *,
    account: str,
    since_ts: float,
    acct_usage: dict[str, Any] | None = None,
    prev_lim: dict[str, Any] | None = None,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Build structured per-session `limit` object or None if cached account usage shows the limit already reset."""
    ts_now = float(now if now is not None else time.time())
    reset_text = _extract_limit_reset_text(limit_msg)
    kind = _infer_limit_kind(limit_msg, reset_text, acct_usage)

    if _account_limit_has_reset(
        kind=kind,
        since_ts=since_ts,
        acct_usage=acct_usage,
        prev_lim=prev_lim,
        now=ts_now,
    ):
        return None

    resets_at: float | None = None
    if isinstance(acct_usage, dict):
        if kind == "5h":
            resets_at = _to_epoch_float(acct_usage.get("five_hour_resets_at"))
        elif kind == "week":
            resets_at = _to_epoch_float(acct_usage.get("seven_day_resets_at"))
        elif kind not in ("rate", "quota"):
            sc = _find_matching_scoped_limit(acct_usage, kind)
            if sc is not None:
                resets_at = _to_epoch_float(sc.get("resets_at"))
                if not reset_text:
                    sc_txt = str(sc.get("reset_text") or "").strip()
                    if sc_txt and sc_txt != "—":
                        reset_text = sc_txt[:64]
    if resets_at is None and isinstance(prev_lim, dict):
        prev_ra = _to_epoch_float(prev_lim.get("resets_at"))
        if prev_ra is not None and prev_ra > ts_now:
            resets_at = prev_ra

    return {
        "account": str(account or ""),
        "kind": kind,
        "resets_at": round(resets_at, 3) if resets_at is not None else None,
        "reset_text": reset_text,
        "since": round(float(since_ts), 3),
    }


def _load_cached_usage_accounts() -> list[dict[str, Any]]:
    """Read already-cached per-account usage files from `<state_dir>` without any polling."""
    sd = get_state_dir()
    cfg_by_id = {
        str(c["id"]): c
        for c in (load_accounts() or [])
        if isinstance(c, dict) and c.get("id")
    }

    def _overlay_cfg(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        udir_local = sd / "usage"
        merged: list[dict[str, Any]] = []
        for raw in items:
            if not isinstance(raw, dict) or not raw.get("id"):
                continue
            item = dict(raw)
            aid = str(item["id"])
            cfg = cfg_by_id.get(aid)
            if cfg is not None:
                item["enabled"] = bool(cfg.get("enabled", True))
                if cfg.get("expected_email"):
                    item["expected_email"] = cfg["expected_email"]
                else:
                    item.pop("expected_email", None)
                # Read ONLY cached disk metadata (`usage/auth-<id>.json`); never call macOS Keychain from watchdog/state ticks.
                if str(cfg.get("cli") or item.get("cli") or "").lower() == "claude" and not item.get("keychain_checked"):
                    auth_disk = read_json(udir_local / f"auth-{aid}.json", None)
                    if isinstance(auth_disk, dict) and auth_disk.get("keychain_checked"):
                        item["keychain_checked"] = True
                        item["login_expires_at"] = auth_disk.get("login_expires_at")
                        item["login_ended"] = auth_disk.get("login_ended")
                        if auth_disk.get("login_ended") or auth_disk.get("has_tokens") is False:
                            item["logged_in"] = False
            merged.append(item)
        return merged

    snap = read_json(sd / "state-snapshot.json", None)
    if isinstance(snap, dict) and isinstance(snap.get("accounts"), list) and snap["accounts"]:
        return _overlay_cfg(snap["accounts"])

    by_id: dict[str, dict[str, Any]] = {}
    udir = sd / "usage"
    if not udir.is_dir():
        return []
    try:
        for pattern in ("account-*.json", "*-summary-cache.json", "*-cache.json"):
            for p in sorted(udir.glob(pattern)):
                rec = read_json(p, None)
                if isinstance(rec, dict) and rec.get("id"):
                    by_id.setdefault(str(rec["id"]), rec)
    except OSError:
        pass
    return _overlay_cfg(list(by_id.values()))


def _normalized_auth_error_label(matched_text: str) -> str:
    compact = re.sub(r"\s+", "", str(matched_text or "").lower())
    if "timelimit" in compact:
        return "Login reached its time limit · Please run /login"
    if "revoked" in compact:
        return "OAuth token revoked · Please run /login"
    if "loginexpired" in compact:
        return "Login expired · Please run /login"
    if "invalidapikey" in compact:
        return "Invalid API key · Please run /login"
    return "Not logged in · Please run /login"


def _is_oauth_expiry_auth_message(msg: str | None) -> bool:
    """True for account-level Anthropic OAuth expiry/revocation banners (never macOS TCC/Keychain stranding)."""
    compact = re.sub(r"\s+", "", str(msg or "").lower())
    return (
        "timelimit" in compact
        or "loginexpired" in compact
        or "oauthtokenrevoked" in compact
    )


def detect_auth_blocked(text: str | None, *, footer_only: bool = False) -> str | None:
    """Strictly match ONLY Claude Code's own auth-error turn or bottom status-bar/prompt banner.

    Never matches quoted prose, tool output, or website/page text.
    """
    s = str(text or "").strip()
    if not s:
        return None
    if footer_only:
        raw_lines = [ln.rstrip() for ln in s.splitlines() if ln.strip()]
        if not raw_lines:
            return None
        # When the PTY tail includes Claude's prompt (`❯`) or horizontal separator (`────`),
        # inspect ONLY lines after the last boundary so scrollback / tool output above the prompt cannot match.
        last_boundary = -1
        for idx, ln in enumerate(raw_lines):
            if _PTY_PROMPT_BOUNDARY_RE.match(ln):
                last_boundary = idx
        window = raw_lines[last_boundary + 1 :] if last_boundary >= 0 else raw_lines
        in_tool_block = any(_PTY_TOOL_OUTPUT_RE.match(ln) for ln in window)
        # Only inspect the bottom 2 non-empty lines of the live footer/status bar.
        tail_lines = [ln.strip() for ln in window[-2:] if ln.strip()]
        for ln in tail_lines:
            if len(ln) > 200 or AUTH_PROSE_EXCLUDE_RE.search(ln) or _AUTH_FOOTER_DISQUALIFY_RE.search(ln):
                continue
            m_bar = STRICT_AUTH_STATUSBAR_FOOTER_RE.match(ln)
            if m_bar:
                return _normalized_auth_error_label(m_bar.group("phrase"))
            if not in_tool_block:
                m_line = STRICT_AUTH_STANDALONE_FOOTER_RE.match(ln)
                if m_line:
                    return _normalized_auth_error_label(m_line.group("phrase"))
        return None
    if AUTH_PROSE_EXCLUDE_RE.search(s):
        return None
    if STRICT_AUTH_SNIPPET_RE.match(s):
        return _normalized_auth_error_label(s)
    return None


def _last_claude_turn_auth_failed(sess: dict[str, Any]) -> tuple[bool | None, str | None]:
    """Inspect the session's actual `.jsonl` transcript tail.

    Returns:
      `(True, reason)` if the very last assistant turn has `isApiErrorMessage=True` and is the CLI login error;
      `(False, None)` if the transcript exists and its last assistant turn succeeded (proving NOT auth-blocked);
      `(None, None)` if no transcript file is available on disk (e.g. unit tests / non-Claude).
    """
    if str(sess.get("cli") or "").lower() != "claude":
        return None, None
    try:
        from .messaging import _claude_transcript_path

        tpath = _claude_transcript_path(sess)
    except Exception:
        return None, None
    if not tpath or not tpath.is_file():
        return None, None
    try:
        with tpath.open("rb") as f:
            sz = f.seek(0, os.SEEK_END)
            f.seek(max(0, sz - 131072))
            chunk = f.read(131072).decode("utf-8", errors="replace")
    except OSError:
        return None, None

    last_asst: dict[str, Any] | None = None
    for ln in reversed(chunk.splitlines()):
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("type") == "assistant":
            last_asst = obj
            break
    if last_asst is None:
        return None, None
    is_err = bool(last_asst.get("isApiErrorMessage"))
    msg = last_asst.get("message") or {}
    content = msg.get("content") if isinstance(msg, dict) else ""
    if isinstance(content, list):
        text = " ".join(str(b.get("text") or "") for b in content if isinstance(b, dict)).strip()
    else:
        text = str(content or "").strip()
    if is_err and STRICT_AUTH_SNIPPET_RE.match(text):
        return True, _normalized_auth_error_label(text)
    return False, None


def inspect_state_docs(doc_globs: tuple[str, ...] | list[str]) -> tuple[bool, bool, str]:
    """Inspect project STATE/director/SESSIONS markdown docs.

    Checks both the top banner and the tail of append-only docs (like `director.md`)
    as well as `SESSIONS.md` parked/cancelled notices.

    Returns `(is_stopped, has_open_items, reason)`.
    """
    paths: list[Path] = []
    seen: set[Path] = set()
    for pat in doc_globs:
        for hit in sorted(glob.glob(pat)):
            p = Path(hit)
            if p.is_file() and p not in seen:
                seen.add(p)
                paths.append(p)
    if not paths:
        return False, False, ""

    has_open = False
    open_reason = ""
    for p in paths:
        try:
            raw_size = p.stat().st_size
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                head_chunk = fh.read(8192)
                tail_chunk = ""
                if raw_size > 8192:
                    fh.seek(max(0, raw_size - 8192))
                    tail_chunk = fh.read(8192)
        except OSError:
            continue
        is_sessions_doc = p.name.lower() == "sessions.md"
        head_top = head_chunk[:2500] if is_sessions_doc else head_chunk[:1200]
        tail_check = tail_chunk[-3000:] if tail_chunk else ""
        m_state = re.search(r"^##\s+STATE\b.*$", head_chunk, re.IGNORECASE | re.MULTILINE)
        state_top = head_chunk[m_state.start() : m_state.start() + 450] if m_state else ""
        state_body = head_chunk[m_state.start() : m_state.start() + 2500] if m_state else head_chunk[:2500]
        if (
            DOC_STOPPED_RE.search(head_top)
            or (state_top and DOC_STOPPED_RE.search(state_top))
            or (tail_check and DOC_STOPPED_RE.search(tail_check))
        ):
            return True, False, f"stopped/parked in {p.name}"
        if not is_sessions_doc and not has_open and DOC_OPEN_WORK_RE.search(state_body):
            has_open = True
            open_reason = f"open items in {p.name}"
    if has_open:
        return False, True, open_reason
    return False, False, ""


def _is_idle_like(state: str | None) -> bool:
    return str(state or "").lower() in ("idle", "idle+bg")


def _session_activity_ts(sess: dict[str, Any], fallback: float) -> float:
    for k in ("last_active_at", "last_output_at", "started_at"):
        v = sess.get(k)
        if v:
            try:
                return float(v)
            except (TypeError, ValueError):
                pass
    return fallback


def _match_teams(
    sessions: list[dict[str, Any]],
    team_specs: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Group live sessions into project teams `{slug, title, director, workers, state_globs}`."""
    specs = team_specs if team_specs is not None else load_project_teams()
    by_low = {str(s.get("name") or "").lower(): s for s in sessions}
    claimed_directors: set[str] = set()
    teams: list[dict[str, Any]] = []

    for spec in specs:
        dname_low = str(spec["director"]).lower()
        director = by_low.get(dname_low)
        if not director:
            continue
        claimed_directors.add(dname_low)
        prefixes = tuple(str(p).lower() for p in (spec.get("worker_prefixes") or ()))
        workers = [
            s
            for s in sessions
            if s is not director
            and str(s.get("role") or "") != "director"
            and prefixes
            and str(s.get("name") or "").lower().startswith(prefixes)
        ]
        extra_globs: list[str] = list(spec.get("state_globs") or ())
        dcwd = str(director.get("cwd") or "").strip()
        if dcwd:
            for rel in ("docs/SESSIONS.md", "docs/STATE.md", "SESSIONS.md", "STATE.md"):
                cand = str(Path(dcwd) / rel)
                if cand not in extra_globs:
                    extra_globs.append(cand)
        teams.append(
            {
                "slug": spec["slug"],
                "title": spec.get("title") or spec["slug"],
                "director": director,
                "workers": workers,
                "worker_prefixes": prefixes,
                "state_globs": tuple(extra_globs),
            }
        )

    # Also auto-discover any unlisted project director whose cwd has a STATE.md or docs/director.md
    for s in sessions:
        if s.get("role") != "director":
            continue
        nlow = str(s.get("name") or "").lower()
        if nlow in claimed_directors or nlow in meta_role_names():
            continue
        cwd = str(s.get("cwd") or "").strip()
        globs: list[str] = []
        if cwd:
            globs = [
                str(Path(cwd) / "docs" / "SESSIONS.md"),
                str(Path(cwd) / "SESSIONS.md"),
                str(Path(cwd) / "STATE.md"),
                str(Path(cwd) / "docs" / "STATE.md"),
                str(Path(cwd) / "docs" / "director.md"),
            ]
        teams.append(
            {
                "slug": classify_project_slug(name=str(s["name"]), project=str(s.get("project") or ""), cwd=cwd),
                "title": str(s.get("name")),
                "director": s,
                "workers": [],
                "worker_prefixes": (),
                "state_globs": tuple(globs),
            }
        )
    return teams


def evaluate_watchdog(
    sessions: list[dict[str, Any]],
    briefs: list[dict[str, Any]],
    wd_state: dict[str, Any],
    *,
    now: float | None = None,
    team_specs: list[dict[str, Any]] | None = None,
    lock_globs: tuple[str, ...] | list[str] | None = None,
    usage_manager_path: Path | None = None,
    retry_delay_sec: float = API_ERROR_RETRY_DELAY_SEC,
    stall_idle_sec: float = DIRECTOR_STALL_IDLE_SEC,
    dead_pid_age_sec: float = STALE_LOCK_DEAD_PID_SEC,
    idle_session_age_sec: float = STALE_LOCK_IDLE_SESSION_SEC,
    pid_alive_fn: Callable[[int], bool] = _pid_is_alive,
    peek_fn: Callable[[str], list[str]] | None = None,
    parked_sessions: list[dict[str, Any]] | None = None,
    project_pauses: dict[str, dict[str, Any]] | None = None,
    accounts: list[dict[str, Any]] | None = None,
    auth_probe_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Pure read-only evaluation of API-error status & stalled teams for UI annotation and tick decisions."""
    ts_now = float(now if now is not None else time.time())
    acct_by_id: dict[str, dict[str, Any]] = {
        str(a.get("id") or ""): a
        for a in (accounts or [])
        if isinstance(a, dict) and a.get("id")
    }
    open_brief_sessions = {
        str(b.get("session") or "").lower()
        for b in (briefs or [])
        if str(b.get("status") or "").lower() == "open" and b.get("session")
    }

    api_retries = wd_state.get("api_retries") or {}
    limit_stalls = wd_state.get("limit_stalls") or {}
    auth_stalls = wd_state.get("auth_stalls") or {}
    auth_briefs = wd_state.get("auth_briefs") or {}
    session_flags: dict[str, dict[str, Any]] = {}
    retry_due: list[dict[str, Any]] = []
    escalate_due: list[dict[str, Any]] = []
    limit_stalls_due: list[dict[str, Any]] = []
    limit_recovered: list[str] = []
    auth_stalls_due: list[dict[str, Any]] = []
    auth_recovered: list[str] = []
    auth_blocked_by_account: dict[str, list[str]] = {}
    recovered: list[str] = []
    paused_rules = load_usage_manager_paused_rules(usage_manager_path)
    manifest_paused = load_manifest_paused_names()
    eff_project_pauses = project_pauses if project_pauses is not None else load_project_pauses()
    parked_names_low = {
        str(p.get("name") or "").strip().lower()
        for p in (parked_sessions or [])
        if isinstance(p, dict) and p.get("name")
    }

    # 1.0 Pre-scan raw CLI auth-error signals across all eligible non-paused sessions so sibling
    # comparison (`classify_seat_auth_vs_stranding`) knows whether OTHER seats on the same account
    # also hit auth errors (even via PTY footer peek).
    raw_auth_by_name: dict[str, str] = {}
    paused_session_names: set[str] = set()
    for s in sessions:
        name = str(s.get("name") or "")
        if not name:
            continue
        if is_session_paused(
            name,
            paused_rules=paused_rules,
            manifest_paused=manifest_paused,
            project_pauses=eff_project_pauses,
            project=str(s.get("project") or ""),
            cwd=str(s.get("cwd") or ""),
            explicit_paused=bool(s.get("paused")),
        )[0]:
            paused_session_names.add(name)
            continue
        st = str(s.get("state") or "idle")
        if not (_is_idle_like(st) or st == "blocked:auth"):
            continue
        snippet = str(s.get("last_snippet") or "")
        tr_failed, tr_msg = _last_claude_turn_auth_failed(s)
        found_msg: str | None = None
        if tr_failed is True:
            found_msg = tr_msg
        elif tr_failed is False:
            found_msg = None
        else:
            found_msg = detect_auth_blocked(snippet, footer_only=False)
            if not found_msg and (
                str(s.get("state") or "").strip().lower() == "blocked:auth"
                or bool(s.get("blocked_auth"))
            ):
                found_msg = "Not logged in · Please run /login"
            if not found_msg and str(s.get("cli") or "").lower() == "claude":
                pty_lines: list[str] = []
                if peek_fn is not None:
                    try:
                        pty_lines = peek_fn(name) or []
                    except Exception:
                        pty_lines = []
                elif s.get("sock_path"):
                    try:
                        pk = _sock_call(s["sock_path"], {"op": "peek", "lines": 6}, timeout=0.6)
                        if isinstance(pk, dict) and isinstance(pk.get("lines"), list):
                            pty_lines = [str(x) for x in pk["lines"][-6:]]
                    except Exception:
                        pty_lines = []
                if pty_lines:
                    found_msg = detect_auth_blocked("\n".join(pty_lines), footer_only=True)
        if found_msg:
            raw_auth_by_name[name] = found_msg

    raw_auth_name_set = set(raw_auth_by_name.keys())

    # 1. Transient API-error, auth-blocked, & quota-limit stall inspection per session
    for s in sessions:
        name = str(s.get("name") or "")
        if not name or name in paused_session_names:
            continue
        st = str(s.get("state") or "idle")
        snippet = str(s.get("last_snippet") or "")
        act_ts = _session_activity_ts(s, ts_now)
        account = str(s.get("account") or s.get("cli") or "unknown")

        # 1.0 Logged-out vs. seat-local stranding check:
        # - Distinguish structural/functional stranding (account logged in or healthy sibling)
        #   from genuine account logout (account logged_in=False or multiple non-orphaned seats failing).
        # - Stranded seats NEVER get blocked_auth, NEVER say "run /login", and NEVER trigger /login briefs.
        raw_auth_msg = raw_auth_by_name.get(name)
        prev_auth = auth_stalls.get(name) if isinstance(auth_stalls.get(name), dict) else None
        if raw_auth_msg or s.get("orphaned"):
            auth_cls = classify_seat_auth_vs_stranding(
                s,
                sessions=sessions,
                accounts=accounts,
                has_auth_error=bool(raw_auth_msg),
                is_structurally_orphaned=bool(s.get("orphaned")),
                auth_error_names=raw_auth_name_set,
                probe_fn=auth_probe_fn,
            )
            if auth_cls == "stranded":
                if prev_auth:
                    auth_recovered.append(name)
                if raw_auth_msg:
                    # Account-level Anthropic OAuth expiry/revocation ("Login reached its time limit",
                    # "Login expired", "OAuth token revoked") is NEVER caused by macOS TCC/Keychain
                    # stranding. Once the account is signed back in (logged_in=True), a keeper-born seat
                    # whose last idle turn still holds a stale pre-relogin OAuth error must NOT be marked
                    # functionally stranded / orphaned / access_lost.
                    if _is_oauth_expiry_auth_message(raw_auth_msg) and not bool(s.get("orphaned")):
                        continue
                    o_meta = s.get("orphan") if isinstance(s.get("orphan"), dict) else {}
                    if o_meta.get("healing"):
                        stranded_reason = "Cut off — Fleet is restarting it now."
                    elif o_meta.get("will_auto_relaunch"):
                        stranded_reason = "Cut off — restarts when idle."
                    else:
                        stranded_reason = "Cut off — restart in place to reconnect."
                    session_flags[name] = {
                        **session_flags.get(name, {}),
                        "blocked_auth": False,
                        "functional_stranding": not bool(s.get("orphaned")),
                        "stalled": True,
                        "stalled_reason": stranded_reason,
                        "stalled_idle_min": int(max(0.0, ts_now - act_ts) // 60),
                    }
                    continue
            elif auth_cls == "logged_out" and raw_auth_msg:
                since_str = _fmt_since(act_ts)
                session_flags[name] = {
                    **session_flags.get(name, {}),
                    "blocked_auth": True,
                    "stalled": True,
                    "stalled_reason": f"Signed out ({account}) — run /login",
                    "stalled_idle_min": int(max(0.0, ts_now - act_ts) // 60),
                }
                auth_blocked_by_account.setdefault(account, []).append(name)
                if not prev_auth:
                    auth_stalls_due.append(
                        {
                            "name": name,
                            "account": account,
                            "reason": raw_auth_msg,
                            "error_ts": act_ts,
                            "since": since_str,
                        }
                    )
                continue
            elif prev_auth:
                auth_recovered.append(name)
        elif prev_auth:
            auth_recovered.append(name)

        # 1a. Quota-limit stall detection: alert ONCE per (session, account, limit message) episode!
        # Never re-alert just because an incoming message bounced off the same quota wall (advancing act_ts
        # or briefly flickering state to working); only clear once `last_snippet` is no longer a limit error.
        limit_msg = detect_quota_limit_stall(snippet)
        if limit_msg and str(s.get("cli") or "").lower() == "claude":
            if _last_claude_turn_quota_limited(s) is False:
                limit_msg = None
        prev_lim = limit_stalls.get(name) if isinstance(limit_stalls.get(name), dict) else None
        if limit_msg and _is_idle_like(st):
            prev_alerted = float(prev_lim.get("alerted_at") or 0.0) if prev_lim else 0.0
            prev_msg = str(prev_lim.get("limit") or "") if prev_lim else ""
            prev_acct = str(prev_lim.get("account") or "") if prev_lim else ""
            same_episode = (
                prev_lim is not None
                and prev_msg == limit_msg
                and (not prev_acct or prev_acct == account)
                and (ts_now - prev_alerted) < LIMIT_STALL_COOLDOWN_SEC
            )
            since_ts = (
                float(prev_lim.get("since") or prev_lim.get("error_ts") or act_ts)
                if (prev_lim is not None and prev_msg == limit_msg and (not prev_acct or prev_acct == account))
                else act_ts
            )
            lim_info = build_session_limit_info(
                limit_msg,
                account=account,
                since_ts=since_ts,
                acct_usage=acct_by_id.get(account),
                prev_lim=prev_lim if (prev_lim is not None and prev_msg == limit_msg) else None,
                now=ts_now,
            )
            if lim_info is None:
                # Account usage window has reset, but the seat is still parked on its old limit banner
                # (has not resumed or produced new output yet). Keep it visible as stalled with limit=None,
                # emit NO new limit_stalls_due alert, and keep the 4h cooldown record until non-limit output arrives.
                session_flags[name] = {
                    **session_flags.get(name, {}),
                    "stalled": True,
                    "stalled_reason": "Limit reset; not resumed yet",
                    "stalled_idle_min": int(max(0.0, ts_now - since_ts) // 60),
                    "limit": None,
                }
            else:
                since_str = _fmt_since(since_ts)
                session_flags[name] = {
                    **session_flags.get(name, {}),
                    "stalled": True,
                    "stalled_reason": f"Quota-limited: {limit_msg}",
                    "stalled_idle_min": int(max(0.0, ts_now - since_ts) // 60),
                    "limit": lim_info,
                }
                if not same_episode:
                    limit_stalls_due.append(
                        {
                            "name": name,
                            "account": account,
                            "model": str(s.get("model") or ""),
                            "limit": limit_msg,
                            "kind": lim_info["kind"],
                            "resets_at": lim_info["resets_at"],
                            "reset_text": lim_info["reset_text"],
                            "since_ts": lim_info["since"],
                            "error_ts": act_ts,
                            "since": since_str,
                        }
                    )
        elif prev_lim and not limit_msg:
            limit_recovered.append(name)

        err = detect_transient_api_error(snippet)
        rec = api_retries.get(name) if isinstance(api_retries.get(name), dict) else None

        if not err:
            # Clear retry tracking once the session moves on cleanly
            if rec and (not _is_idle_like(st) or act_ts > float(rec.get("retried_at") or 0) + 5.0):
                recovered.append(name)
            continue

        # Only act when idle/idle+bg and not waiting on a dialog/question/open brief
        if not _is_idle_like(st) or s.get("pending_question") or name.lower() in open_brief_sessions:
            continue

        err_ts = act_ts
        count = int(rec.get("count") or 0) if rec else 0
        retried_at = float(rec.get("retried_at") or 0.0) if rec else 0.0
        brief_ts = float(rec.get("brief_posted_for_ts") or 0.0) if rec else 0.0

        if count == 0:
            elapsed = max(0.0, ts_now - err_ts)
            if elapsed >= retry_delay_sec:
                retry_due.append({"name": name, "error": err, "error_ts": err_ts})
                session_flags[name] = {
                    "api_error_status": {"state": "retrying", "error": err, "retry_in_sec": 0},
                }
            else:
                session_flags[name] = {
                    "api_error_status": {
                        "state": "pending_retry",
                        "error": err,
                        "retry_in_sec": int(max(1, round(retry_delay_sec - elapsed))),
                    },
                }
        else:
            # Already auto-retried once. If it died again (new error timestamp, or still errored >= retry_delay after retry):
            still_failed = (err_ts > retried_at + 1.0) or (ts_now - retried_at >= retry_delay_sec)
            if still_failed:
                session_flags[name] = {
                    "stalled": True,
                    "stalled_reason": f"API error persisted after auto-retry: {err}",
                    "api_error_status": {"state": "failed_after_retry", "error": err},
                }
                if abs(brief_ts - err_ts) > 1.0 and (ts_now - retried_at) <= API_ERROR_ESCALATE_WINDOW_SEC:
                    escalate_due.append({"name": name, "error": err, "error_ts": err_ts})
            else:
                session_flags[name] = {
                    "api_error_status": {"state": "retried", "error": err},
                }

    # 2. Project-team stall detection & director heartbeat evaluation
    stalled_teams: list[dict[str, Any]] = []
    heartbeats_due: list[dict[str, Any]] = []
    hb_records = wd_state.get("heartbeats") or {}

    for team in _match_teams(sessions, team_specs=team_specs):
        director = team["director"]
        workers = team["workers"]
        members = [director, *workers]
        dname = str(director["name"])

        # Never nudge or flag teams paused in Fleet, manifest, or docs/usage-manager.md
        paused_hit, _paused_why = is_session_paused(
            dname,
            paused_rules=paused_rules,
            manifest_paused=manifest_paused,
            project_pauses=eff_project_pauses,
            slug=str(team.get("slug") or ""),
            title=str(team.get("title") or ""),
            project=str(director.get("project") or ""),
            cwd=str(director.get("cwd") or ""),
            explicit_paused=bool(director.get("paused")),
        )
        if paused_hit:
            continue

        # Never wake a director whose team is explicitly parked (e.g. director parked or all its workers parked)
        w_prefixes = tuple(team.get("worker_prefixes") or ())
        if dname.lower() in parked_names_low:
            continue
        if w_prefixes and not workers and any(pn.startswith(w_prefixes) for pn in parked_names_low):
            continue

        # Never mark active teams as stalled (director or any worker working)
        if any(not _is_idle_like(m.get("state")) for m in members):
            continue

        # Never mark teams waiting on the owner (open brief, pending question, blocked dialog) or quota-limited
        if any(
            m.get("pending_question")
            or str(m.get("state") or "") == "blocked:dialog"
            or str(m.get("name") or "").lower() in open_brief_sessions
            for m in members
        ):
            continue
        if is_quota_limited_snippet(director.get("last_snippet")):
            continue
        if SNIPPET_STOPPED_RE.search(str(director.get("last_snippet") or "")):
            continue

        doc_stopped, doc_open, doc_reason = inspect_state_docs(team["state_globs"])
        if doc_stopped:
            continue

        dir_ts = _session_activity_ts(director, ts_now)
        waiting_workers: list[str] = []
        for w in workers:
            w_ts = _session_activity_ts(w, ts_now)
            if (w_ts > dir_ts + 30.0) or WORKER_WAITING_DIR_RE.search(str(w.get("last_snippet") or "")):
                # Ignore workers that explicitly say the project/team is stopped, parked, or cancelled
                if not SNIPPET_STOPPED_RE.search(str(w.get("last_snippet") or "")):
                    waiting_workers.append(str(w["name"]))

        open_reasons: list[str] = []
        if waiting_workers:
            open_reasons.append(f"worker{'s' if len(waiting_workers) != 1 else ''} idle on reply ({', '.join(waiting_workers[:3])})")
        if doc_open and doc_reason:
            open_reasons.append(doc_reason)

        if not open_reasons:
            continue

        team_last_ts = max(_session_activity_ts(m, ts_now) for m in members)
        idle_sec = max(0.0, ts_now - team_last_ts)
        if idle_sec < stall_idle_sec:
            continue

        idle_min = int(idle_sec // 60)
        reason_str = f"Team idle {idle_min}m · {'; '.join(open_reasons)}"
        stalled_teams.append(
            {
                "slug": team["slug"],
                "title": team["title"],
                "director": dname,
                "workers": [str(w["name"]) for w in workers],
                "waiting_workers": waiting_workers,
                "idle_min": idle_min,
                "reason": reason_str,
                "team_last_ts": int(team_last_ts),
            }
        )

        # Annotate director (and waiting workers) as stalled for Fleet Deck UI
        existing_d = session_flags.get(dname, {})
        session_flags[dname] = {
            **existing_d,
            "stalled": True,
            "stalled_reason": existing_d.get("stalled_reason") or reason_str,
            "stalled_idle_min": idle_min,
        }
        for wname in waiting_workers:
            existing_w = session_flags.get(wname, {})
            session_flags[wname] = {
                **existing_w,
                "stalled": True,
                "stalled_reason": existing_w.get("stalled_reason") or f"Waiting on {dname} ({idle_min}m)",
                "stalled_idle_min": idle_min,
            }

        hb_rec = hb_records.get(dname) if isinstance(hb_records.get(dname), dict) else {}
        last_for_ts = int(hb_rec.get("for_team_ts") or 0)
        last_sent_at = float(hb_rec.get("sent_at") or 0.0)
        if last_for_ts != int(team_last_ts) and (ts_now - last_sent_at) >= DIRECTOR_HEARTBEAT_COOLDOWN_SEC:
            heartbeats_due.append(
                {
                    "director": dname,
                    "slug": team["slug"],
                    "title": team["title"],
                    "reason": reason_str,
                    "team_last_ts": int(team_last_ts),
                    "since": _fmt_since(team_last_ts),
                }
            )

    # 3. Dead-holder lock detection (`landing.lock`-style locks)
    stale_locks = scan_stale_locks(
        sessions,
        now=ts_now,
        lock_globs=load_lock_globs() if lock_globs is None else lock_globs,
        dead_pid_age_sec=dead_pid_age_sec,
        idle_session_age_sec=idle_session_age_sec,
        pid_alive_fn=pid_alive_fn,
    )
    lock_records = wd_state.get("stale_locks") or {}
    stale_locks_due: list[dict[str, Any]] = []
    for lk in stale_locks:
        hs = lk.get("holder_session")
        lk_note = f"Stale lock {lk['label']} ({lk['reason']} since {lk['since']})"
        if hs:
            existing_h = session_flags.get(hs, {})
            session_flags[hs] = {
                **existing_h,
                "stalled": True,
                "stalled_reason": existing_h.get("stalled_reason") or lk_note,
                "stalled_idle_min": max(int(existing_h.get("stalled_idle_min") or 0), int(lk["age_min"])),
            }
        prev_lk = lock_records.get(lk["path"]) if isinstance(lock_records.get(lk["path"]), dict) else {}
        if int(prev_lk.get("mtime") or 0) != int(lk["mtime"]):
            stale_locks_due.append(lk)

    auth_briefs_due: list[dict[str, Any]] = []
    auth_briefs_recovered: list[str] = []
    for acct, affected in sorted(auth_blocked_by_account.items()):
        prev_b = auth_briefs.get(acct)
        # Never re-alert within 30 minutes of a previous alert for the same profile (prevents flapping spam!)
        if not isinstance(prev_b, dict) or (
            prev_b.get("cleared_at") and (ts_now - float(prev_b.get("alerted_at") or 0.0)) >= 1800.0
        ):
            if not isinstance(prev_b, dict) or prev_b.get("cleared_at"):
                auth_briefs_due.append({"account": acct, "sessions": sorted(affected)})
    for old_acct, rec_b in list(auth_briefs.items()):
        if isinstance(rec_b, dict) and not rec_b.get("cleared_at") and old_acct not in auth_blocked_by_account:
            auth_briefs_recovered.append(old_acct)

    return {
        "session_flags": session_flags,
        "stalled_teams": stalled_teams,
        "stale_locks": stale_locks,
        "stale_locks_due": stale_locks_due,
        "retry_due": retry_due,
        "escalate_due": escalate_due,
        "limit_stalls_due": limit_stalls_due,
        "limit_recovered": limit_recovered,
        "auth_stalls_due": auth_stalls_due,
        "auth_recovered": auth_recovered,
        "auth_briefs_due": auth_briefs_due,
        "auth_briefs_recovered": auth_briefs_recovered,
        "heartbeats_due": heartbeats_due,
        "recovered": recovered,
        "paused_session_names": sorted(paused_session_names),
    }


def annotate_sessions_with_watchdog(
    sessions: list[dict[str, Any]],
    briefs: list[dict[str, Any]],
    *,
    now: float | None = None,
    accounts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Attach read-only `stalled`, `stalled_reason`, `blocked_auth`, `limit`, and `api_error_status` fields onto session dicts."""
    ts_now = float(now if now is not None else time.time())
    wd_state = load_watchdog_state()
    ev = evaluate_watchdog(sessions, briefs, wd_state, now=ts_now, accounts=accounts)
    flags = ev["session_flags"]
    sup_low = role_name("supervisor").strip().lower()
    chief_heal_on = get_chief_self_heal() == "on"
    for s in sessions:
        name = str(s.get("name") or "")
        fl = flags.get(name) or {}
        acct_id = str(s.get("account") or "").strip()
        acc_logged_out = any(
            isinstance(a, dict) and str(a.get("id") or "").strip() == acct_id and a.get("logged_in") is False
            for a in (accounts or [])
        )
        if fl.get("functional_stranding") and not acc_logged_out:
            is_chief = name.strip().lower() == sup_low
            s["orphaned"] = True
            if not isinstance(s.get("orphan"), dict):
                s["orphan"] = {
                    "reason": "functional_stranding",
                    "reasons": ["functional_stranding"],
                    "access_lost": True,
                    "protected": bool(is_chief),
                    "can_restart": bool(s.get("can_restart", not is_chief)),
                    "held": False,
                    "hold_reason": "",
                    "healing": False,
                    "will_auto_relaunch": bool(is_chief and chief_heal_on),
                    "retry_at": None,
                    "gave_up": False,
                    "notice": "",
                    "since": ts_now,
                }
            if str(s.get("state") or "").strip().lower() == "blocked:auth":
                s["state"] = "idle"
            s["blocked_auth"] = False
            if str(s.get("blocked_dialog") or "").strip().lower() == "auth":
                s["blocked_dialog"] = None
            s["limit"] = fl.get("limit") or None
        elif s.get("orphaned") and not acc_logged_out:
            # Never overwrite `state` (keep `working`, `idle`, `stalled`, etc.); clear only orphan-induced auth block.
            if str(s.get("state") or "").strip().lower() == "blocked:auth":
                s["state"] = "idle"
            s["blocked_auth"] = False
            if str(s.get("blocked_dialog") or "").strip().lower() == "auth":
                s["blocked_dialog"] = None
            s["limit"] = fl.get("limit") or None
        elif fl.get("blocked_auth"):
            s["state"] = "blocked:auth"
            s["blocked_auth"] = True
            s["blocked_dialog"] = "auth"
            s["limit"] = None
        else:
            s["blocked_auth"] = False
            s["limit"] = fl.get("limit") or None
        s["stalled"] = bool(fl.get("stalled"))
        s["stalled_reason"] = fl.get("stalled_reason") or None
        s["stalled_idle_min"] = fl.get("stalled_idle_min")
        s["api_error_status"] = fl.get("api_error_status") or None
    return {
        "stalled_teams": ev["stalled_teams"],
        "stale_locks": ev["stale_locks"],
        "recent_actions": list(wd_state.get("recent_actions") or [])[-12:],
    }


def _notify_chief_of_staff(
    send_fn: Callable[..., dict[str, Any]],
    line: str,
    *,
    skip_if_target: str = "",
) -> None:
    sup = role_name("supervisor")
    if (skip_if_target or "").strip().lower() == sup.lower():
        return
    try:
        send_fn(sup, line, sender="fleet-watchdog", interrupt=False)
    except Exception:
        pass


def _last_claude_turn_quota_limited(sess: dict[str, Any]) -> bool | None:
    """Inspect a Claude session's `.jsonl` transcript tail to check if its very last assistant turn hit a quota limit.

    Returns:
      `True` if the last assistant turn itself is a quota/limit message;
      `False` if the transcript exists and the last assistant turn was normal work (proving any PTY hit banner is stale/replayed);
      `None` if no transcript file is available on disk (e.g. mocked/unit test sessions).
    """
    if str(sess.get("cli") or "").lower() != "claude":
        return None
    try:
        from .messaging import _claude_transcript_path

        tpath = _claude_transcript_path(sess)
    except Exception:
        return None
    if not tpath or not tpath.is_file():
        return None
    try:
        with tpath.open("rb") as f:
            sz = f.seek(0, os.SEEK_END)
            f.seek(max(0, sz - 131072))
            chunk = f.read(131072).decode("utf-8", errors="replace")
    except OSError:
        return None

    for ln in reversed(chunk.splitlines()):
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("type") != "assistant":
            continue
        msg = obj.get("message") or {}
        content = msg.get("content")
        parts: list[str] = []
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "text":
                    parts.append(str(blk.get("text") or ""))
        joined = " ".join(parts).strip()
        is_api_err = bool(obj.get("isApiErrorMessage")) or bool(obj.get("error"))
        if joined and (is_api_err and detect_quota_limit_stall(joined)):
            return True
        # Standalone short CLI limit banner (some Claude builds omit isApiErrorMessage on limit banner)
        if joined and len(joined) <= 220 and (parse_claude_scoped_limit_text(joined) or _QUOTA_CLI_BANNER_RE.match(joined)):
            return True
        return False
    return None


SCOPED_PEEK_TAIL_CHARS = 2500


def harvest_scoped_limits_from_sessions(
    sessions: list[dict[str, Any]],
    *,
    now: float,
    peek_fn: Callable[[str], list[str]] | None = None,
) -> list[dict[str, Any]]:
    """Scan all live Claude sessions' snippets & recent PTY footers for scoped-limit warnings and update account cache."""
    observations: list[dict[str, Any]] = []
    cached_by_acct_scope: dict[tuple[str, str], dict[str, Any] | None] = {}
    for s in sessions:
        if str(s.get("cli") or "").lower() != "claude":
            continue
        account = str(s.get("account") or "").strip()
        if not account:
            continue
        name = str(s.get("name") or "")
        st_low = str(s.get("state") or "").lower()
        snippet = str(s.get("last_snippet") or "")
        peek_tail = ""
        sock_path = s.get("sock_path")
        if peek_fn is not None:
            try:
                lines = peek_fn(name)
                if lines:
                    peek_tail = "\n".join(str(x) for x in lines[-16:])[-SCOPED_PEEK_TAIL_CHARS:]
            except Exception:
                pass
        elif sock_path:
            try:
                pk = _sock_call(sock_path, {"op": "peek", "lines": 16}, timeout=1.0)
                lines = pk.get("lines") if isinstance(pk, dict) else None
                if isinstance(lines, list) and lines:
                    peek_tail = "\n".join(str(x) for x in lines[-16:])[-SCOPED_PEEK_TAIL_CHARS:]
            except Exception:
                pass

        # Parse snippet and recent PTY tail separately so we know whether a 100% "hit" came only from PTY scrollback.
        by_scope: dict[str, tuple[dict[str, Any], bool]] = {}
        for obs in parse_claude_scoped_limit_text(snippet):
            by_scope[obs["name"].lower()] = (obs, True)
        for obs in parse_claude_scoped_limit_text(peek_tail):
            k = obs["name"].lower()
            prev = by_scope.get(k)
            if prev is None or float(obs["percent"]) > float(prev[0]["percent"]):
                by_scope[k] = (obs, False if prev is None else prev[1])

        obs_ts = _session_activity_ts(s, now)
        tr_quota_hit: bool | None = None
        tr_checked = False

        for obs, from_snippet in by_scope.values():
            # A 100% hard-stop ("You've hit your X limit") seen ONLY in PTY scrollback cannot be live
            # if the session is actively working or its transcript's latest assistant turn succeeded
            # (e.g. session was moved/resumed onto a fresh account and replayed the old account's banner).
            if obs.get("hit") and not from_snippet:
                if st_low in ("working", "busy"):
                    continue
                if not tr_checked:
                    tr_quota_hit = _last_claude_turn_quota_limited(s)
                    tr_checked = True
                if tr_quota_hit is False:
                    continue

            # Cross-check fresh API ground truth (`cachedUsageUtilization`): if fetched within 15m and
            # sharply lower (>=20 pts below footer claim), prefer `cachedUsage` and ignore the scrape.
            ck = (account, obs["name"].lower())
            if ck not in cached_by_acct_scope:
                cached_by_acct_scope[ck] = cached_scoped_limit_for_account(account, obs["name"])
            if _scoped_footer_disagrees_with_fresh_cache(float(obs["percent"]), obs_ts, cached_by_acct_scope[ck]):
                continue

            rec = record_scoped_limit_observation(
                account,
                obs["name"],
                obs["percent"],
                reset_text=obs.get("reset_text") or "",
                observed_at=obs_ts,
                session=name,
                source="session-footer",
            )
            observations.append(
                {
                    "account": account,
                    "session": name,
                    "scope": obs["name"],
                    "percent": float(obs["percent"]),
                    "reset_text": str(obs.get("reset_text") or rec.get("reset_text") or ""),
                    "hit": bool(obs.get("hit")),
                    "observed_at": obs_ts,
                }
            )
    return observations


def _maybe_reprobe_stale_claude_accounts(
    sessions: list[dict[str, Any]],
    wd_state: dict[str, Any],
    *,
    now: float,
    stale_sec: float = AUTO_PROBE_STALE_SEC,
    probe_fn: Callable[[str], dict[str, Any]] = probe_claude_account,
) -> list[str]:
    """Re-probe `/usage` when a Claude account's cached reading is >30m old while sessions on it are active."""
    active_accounts = {
        str(s.get("account") or "").strip()
        for s in sessions
        if str(s.get("cli") or "").lower() == "claude"
        and s.get("account")
        and (
            str(s.get("state") or "").lower() in ("working", "busy")
            or (now - _session_activity_ts(s, 0.0)) <= 600.0
        )
    }
    if not active_accounts:
        return []

    probed: list[str] = []
    auto_probes = wd_state.setdefault("auto_probes", {})
    for acc in load_accounts():
        aid = str(acc.get("id") or "")
        if acc.get("cli") != "claude" or not acc.get("enabled", True) or aid not in active_accounts:
            continue
        last_probe = float(auto_probes.get(aid) or 0.0)
        if (now - last_probe) < stale_sec:
            continue
        cfg = Path(acc["config_dir"])
        cj_path = (
            Path.home() / ".claude.json"
            if (acc.get("is_default") or cfg == Path.home() / ".claude")
            else (cfg / ".claude.json")
        )
        cj = read_json(cj_path, {}) or {}
        c_fetched = float(((cj.get("cachedUsageUtilization") or {}).get("fetchedAtMs")) or 0.0) / 1000.0
        if c_fetched > 0 and (now - c_fetched) < stale_sec:
            continue
        auto_probes[aid] = now
        try:
            probe_fn(aid)
            probed.append(aid)
        except Exception:
            pass
    return probed


LOGIN_RESEAT_MAX_ATTEMPTS = 2
LOGIN_RESEAT_RETRY_BACKOFF_SEC = 300.0
LOGIN_RESEAT_SEAT_COOLDOWN_SEC = 6 * 3600.0  # Ceiling: at most 1 auto-re-seat per seat per 6 h
LOGIN_RESEAT_FLEET_MAX_PER_HOUR = 3  # Ceiling: at most 3 auto-re-seats across the whole fleet per hour
LOGIN_RESEAT_FLEET_WINDOW_SEC = 3600.0
LOGIN_RESEAT_HISTORY_KEEP_SEC = 24 * 3600.0
_send_owner_webpush = send_owner_webpush


def _default_login_handoff(
    name: str,
    *,
    target_account: str,
    headless: bool = False,
    stop_bg: bool = False,
    force: bool = True,
    reason: str | None = None,
) -> dict[str, Any]:
    from .config import get_or_create_auth_token
    from .spawner import handoff_session

    return handoff_session(
        name,
        target_account=target_account,
        owner_token=get_or_create_auth_token(),
        headless=headless,
        stop_bg=stop_bg,
        force=force,
        reason=reason,
    )


def _fmt_utc_and_local(ts: float) -> tuple[str, str]:
    try:
        utc_s = time.strftime("%Y-%m-%d %H:%MZ", time.gmtime(float(ts)))
        loc_s = time.strftime("%a %H:%M %Z", time.localtime(float(ts)))
        return utc_s, loc_s
    except Exception:
        return "unknown", "unknown"


def _process_claude_login_expiry_and_auto_reseat(
    live_sessions: list[dict[str, Any]],
    eff_accounts: list[dict[str, Any]] | None,
    wd_state: dict[str, Any],
    *,
    now: float,
    paused_session_names: set[str],
    send_fn: Callable[..., dict[str, Any]],
    brief_fn: Callable[..., dict[str, Any]],
    webpush_fn: Callable[..., dict[str, Any]],
    handoff_fn: Callable[..., dict[str, Any]],
    enable_auto_reseat: bool = True,
) -> tuple[bool, list[dict[str, Any]]]:
    """Run Claude OAuth login-expiry warnings (48h / 12h / 2h) and auto-re-seat (signed-out or <=1h)."""
    if not eff_accounts:
        return False, []

    changed = False
    actions: list[dict[str, Any]] = []
    warn_map = wd_state.setdefault("login_expiry_warnings", {})
    reseat_map = wd_state.setdefault("login_auto_reseat", {})
    raw_hist = wd_state.get("login_auto_reseat_history")
    history: list[dict[str, Any]] = [
        h
        for h in (raw_hist if isinstance(raw_hist, list) else [])
        if isinstance(h, dict)
        and isinstance(h.get("ts"), (int, float))
        and str(h.get("seat") or "").strip()
        and (now - float(h["ts"])) <= LOGIN_RESEAT_HISTORY_KEEP_SEC
    ]
    if isinstance(raw_hist, list) and len(history) != len(raw_hist):
        changed = True
    wd_state["login_auto_reseat_history"] = history
    sup_low = role_name("supervisor").strip().lower()

    for a in eff_accounts:
        if not isinstance(a, dict):
            continue
        if str(a.get("cli") or "").strip().lower() != "claude":
            continue
        if a.get("enabled") is False:
            continue
        aid = str(a.get("id") or "").strip()
        if not aid:
            continue

        login_ended = str(a.get("login_ended") or "").strip()
        exp_raw = a.get("login_expires_at")
        exp_f = float(exp_raw) if isinstance(exp_raw, (int, float)) and float(exp_raw) > 0.0 else None
        rem = (exp_f - now) if exp_f is not None else None

        acct_live = [
            s
            for s in live_sessions
            if isinstance(s, dict)
            and str(s.get("cli") or "").strip().lower() == "claude"
            and str(s.get("account") or "").strip() == aid
            and str(s.get("state") or "").strip().lower() != "starting"
            and str(s.get("name") or "").strip()
        ]
        acct_seat_names = sorted(str(s["name"]).strip() for s in acct_live)

        # (1) Proactive 48h / 12h / 2h warnings (once per tier per login generation)
        if exp_f is not None and not login_ended:
            prev_w = warn_map.get(aid) if isinstance(warn_map.get(aid), dict) else {}
            prev_exp = prev_w.get("expires_at")
            if isinstance(prev_exp, (int, float)) and abs(float(prev_exp) - exp_f) > 3600.0:
                prev_w = {}
                warn_map.pop(aid, None)
                changed = True

            if rem is not None and rem > LOGIN_EXPIRY_WARN_TIERS[0][1]:
                if aid in warn_map:
                    warn_map.pop(aid, None)
                    changed = True
            elif rem is not None and 0.0 < rem <= LOGIN_EXPIRY_WARN_TIERS[0][1]:
                crossed = [t_name for (t_name, t_sec) in LOGIN_EXPIRY_WARN_TIERS if rem <= t_sec]
                most_urgent = crossed[-1]
                sent_tiers = set(prev_w.get("sent_tiers") or [])
                if most_urgent not in sent_tiers:
                    rem_txt = fmt_countdown(rem)
                    exp_utc, exp_local = _fmt_utc_and_local(exp_f)
                    seats_part = (
                        f"{len(acct_seat_names)} live seat(s): {', '.join(acct_seat_names[:10])}"
                        + (f" (+{len(acct_seat_names) - 10} more)" if len(acct_seat_names) > 10 else "")
                        if acct_seat_names
                        else "0 live seats"
                    )
                    policy_note = (
                        "New spawns paused now; auto-re-seat runs at <=1h."
                        if most_urgent == "2h"
                        else "New spawns pause at <=2h; auto-re-seat runs at <=1h."
                    )
                    chief_msg = (
                        f"Watchdog LOGIN-EXPIRY ({most_urgent}): {aid} login expires in {rem_txt} "
                        f"({exp_utc} / {exp_local}; {seats_part}). "
                        f"Run `fleet accounts login {aid}` on the Studio. {policy_note}"
                    )
                    _notify_chief_of_staff(send_fn, chief_msg)
                    push_payload = {
                        "id": f"claude-login-expiry-{aid}-{most_urgent}",
                        "kind": "login_expiry_warning",
                        "tab": "usage",
                        "title": f"{aid} login expires in {rem_txt}",
                        "body": f"Run `fleet accounts login {aid}` on the Studio before {exp_local} ({len(acct_seat_names)} live seat(s)).",
                        "tag": f"claude-login-expiry-{aid}",
                        "url": "/?tab=usage",
                    }
                    push_res = webpush_fn(
                        push_payload,
                        topic=f"claude-login-expiry-{aid}-{most_urgent}",
                        urgency="high",
                    )
                    try:
                        brief_fn(
                            session="fleet-watchdog",
                            title=f"Account {aid} login expires in {rem_txt}",
                            summary=(
                                f"Claude profile `{aid}` reaches its OAuth login time limit at **{exp_local}** "
                                f"({exp_utc}, in **{rem_txt}**).\n\n"
                                f"- **Live seats:** {', '.join(f'`{s}`' for s in acct_seat_names) if acct_seat_names else 'none'}\n"
                                f"- **Fix (on the Studio):** `fleet accounts login {aid}`\n"
                                f"- **Automatic protection:** {policy_note}\n"
                            ),
                            project="fleet-deck",
                            options=[f"Run fleet accounts login {aid}", "Ignore"],
                            kind=("blocker" if most_urgent == "2h" else "info"),
                            replace_previous=True,
                        )
                    except Exception:
                        pass
                    warn_map[aid] = {
                        "expires_at": exp_f,
                        "sent_tiers": sorted(sent_tiers | set(crossed)),
                        "last_tier": most_urgent,
                        "last_alerted_at": now,
                        "webpush_ok": bool((push_res or {}).get("ok")),
                        "webpush_reason": str((push_res or {}).get("reason") or ""),
                    }
                    act = {
                        "ts": now,
                        "kind": "login_expiry_warning",
                        "session": aid,
                        "tier": most_urgent,
                        "webpush_ok": bool((push_res or {}).get("ok")),
                        "detail": chief_msg[:140],
                    }
                    wd_state["recent_actions"].append(act)
                    actions.append(act)
                    changed = True

        # (2) Auto-re-seat for positively confirmed signed-out OR <=1h expiring Claude profiles
        if not enable_auto_reseat:
            continue

        is_confirmed_logged_out = (
            bool(login_ended)
            or (a.get("logged_in") is False and bool(a.get("auth_checked") or a.get("keychain_checked")))
            or (rem is not None and rem <= 0.0)
        )
        is_within_1h = rem is not None and 0.0 < rem <= LOGIN_EXPIRY_AUTO_RESEAT_SEC

        if not (is_confirmed_logged_out or is_within_1h):
            if aid in reseat_map and a.get("logged_in") is True and (rem is None or rem > LOGIN_EXPIRY_AUTO_RESEAT_SEC):
                reseat_map.pop(aid, None)
                changed = True
            continue

        if not acct_live:
            continue

        gen_key = (
            f"exp:{int(round(exp_f))}"
            if exp_f is not None
            else (f"ended:{login_ended}" if login_ended else "logged_out")
        )
        ep = reseat_map.get(aid) if isinstance(reseat_map.get(aid), dict) else {}
        if ep.get("gen_key") != gen_key:
            ep = {"gen_key": gen_key, "seats": {}, "no_target_alerted_at": 0.0, "supervisor_alerted_at": 0.0}

        eligible: list[dict[str, Any]] = []
        deferred_busy: list[str] = []
        skipped_protected: list[str] = []
        supervisor_seats: list[str] = []

        for s in acct_live:
            sname = str(s["name"]).strip()
            if s.get("managed") is False:
                skipped_protected.append(f"{sname} (unmanaged)")
                continue
            if str(s.get("role") or "").strip().lower() == "supervisor" or sname.lower() == sup_low:
                supervisor_seats.append(sname)
                skipped_protected.append(f"{sname} (supervisor protected)")
                continue
            if sname in paused_session_names:
                skipped_protected.append(f"{sname} (paused)")
                continue
            if has_chrome_ext_tag(s.get("needs_tags") or []):
                skipped_protected.append(f"{sname} (needs:chrome-ext)")
                continue
            st_low = str(s.get("state") or "idle").strip().lower()
            if not is_confirmed_logged_out and st_low in ("working", "busy"):
                deferred_busy.append(sname)
                continue
            eligible.append(s)

        trigger_label = (
            f"signed out ({login_ended})"
            if login_ended
            else ("signed out" if is_confirmed_logged_out else f"login expires in {fmt_countdown(rem)}")
        )
        handoff_reason = (
            f"was signed out ({login_ended})"
            if login_ended
            else ("was signed out" if is_confirmed_logged_out else f"had its login expiring in {fmt_countdown(rem)}")
        )

        # Protect supervisor/Remote Control human gate: alert urgently instead of silently replacing chief's thread
        if supervisor_seats and not ep.get("supervisor_alerted_at"):
            sup_msg = (
                f"Watchdog LOGIN-CRITICAL: supervisor seat {', '.join(supervisor_seats)} is on {aid} "
                f"({trigger_label}) and was NOT auto-re-seated (protected Remote Control thread). "
                f"Run `fleet accounts login {aid}` or move it manually."
            )
            _notify_chief_of_staff(send_fn, sup_msg)
            webpush_fn(
                {
                    "id": f"claude-login-supervisor-{aid}",
                    "kind": "login_supervisor_protected",
                    "tab": "usage",
                    "title": f"{aid} ({trigger_label}) affects {', '.join(supervisor_seats)}",
                    "body": f"Run `fleet accounts login {aid}` on the Studio; supervisor seat was not auto-replaced.",
                    "tag": f"claude-login-supervisor-{aid}",
                    "url": "/?tab=usage",
                },
                topic=f"claude-login-supervisor-{aid}",
                urgency="high",
            )
            try:
                brief_fn(
                    session="fleet-watchdog",
                    title=f"Supervisor on {aid} needs re-login ({trigger_label})",
                    summary=(
                        f"Protected supervisor seat {', '.join(f'`{x}`' for x in supervisor_seats)} is running on `{aid}` "
                        f"({trigger_label}). Fleet did not replace its Remote Control thread automatically.\n\n"
                        f"- **Fix (on the Studio):** `fleet accounts login {aid}`\n"
                    ),
                    project="fleet-deck",
                    options=[f"Run fleet accounts login {aid}", "Ignore"],
                    kind="blocker",
                    replace_previous=True,
                )
            except Exception:
                pass
            ep["supervisor_alerted_at"] = now
            reseat_map[aid] = ep
            act = {"ts": now, "kind": "login_supervisor_protected", "session": aid, "detail": sup_msg[:140]}
            wd_state["recent_actions"].append(act)
            actions.append(act)
            changed = True

        if not eligible:
            continue

        target_acc = pick_recovery_account({"cli": "claude", "account": aid}, eff_accounts, now=now)
        if not target_acc:
            last_no_tgt = float(ep.get("no_target_alerted_at") or 0.0)
            if not last_no_tgt or (now - last_no_tgt) >= 1800.0:
                elig_names = [str(s["name"]) for s in eligible]
                no_tgt_msg = (
                    f"Watchdog AUTO-RESEAT BLOCKED: cannot move {len(elig_names)} seat(s) off {aid} "
                    f"({trigger_label}: {', '.join(elig_names[:10])}) — no healthy signed-in Claude account "
                    f"with headroom (>2h login, <95% usage). Run `fleet accounts login {aid}`."
                )
                _notify_chief_of_staff(send_fn, no_tgt_msg)
                webpush_fn(
                    {
                        "id": f"claude-login-notarget-{aid}",
                        "kind": "login_auto_reseat_no_target",
                        "tab": "usage",
                        "title": f"No healthy Claude account for {aid} seats",
                        "body": f"{len(elig_names)} seat(s) stuck on {aid} ({trigger_label}). Run `fleet accounts login {aid}`.",
                        "tag": f"claude-login-notarget-{aid}",
                        "url": "/?tab=usage",
                    },
                    topic=f"claude-login-notarget-{aid}",
                    urgency="high",
                )
                ep["no_target_alerted_at"] = now
                reseat_map[aid] = ep
                act = {"ts": now, "kind": "login_auto_reseat_no_target", "session": aid, "detail": no_tgt_msg[:140]}
                wd_state["recent_actions"].append(act)
                actions.append(act)
                changed = True
            continue

        tgt_id = str(target_acc["id"])
        seat_recs = ep.setdefault("seats", {})
        seat_cap_alerted = ep.setdefault("seat_cap_alerted", {})
        fleet_cap_alerted = ep.setdefault("fleet_cap_alerted", {})
        moved: list[dict[str, str]] = []
        failed: list[dict[str, str]] = []
        capped_seat: list[tuple[str, float]] = []
        capped_fleet: list[str] = []
        fleet_cap_window_key: float | None = None

        for s in sorted(eligible, key=lambda x: str(x["name"]).strip().lower()):
            sname = str(s["name"]).strip()
            srec = seat_recs.get(sname) if isinstance(seat_recs.get(sname), dict) else {}
            if srec.get("status") == "moved":
                continue
            attempts = int(srec.get("attempts") or 0)
            next_retry = float(srec.get("next_retry_at") or 0.0)
            if attempts >= LOGIN_RESEAT_MAX_ATTEMPTS or now < next_retry:
                continue

            # Ceiling 1: at most 1 auto-re-seat per seat per 6 hours.
            seat_recent = [
                float(h["ts"])
                for h in history
                if str(h.get("seat") or "").strip().lower() == sname.lower()
                and 0.0 <= (now - float(h["ts"])) < LOGIN_RESEAT_SEAT_COOLDOWN_SEC
            ]
            if seat_recent:
                capped_seat.append((sname, max(seat_recent)))
                continue

            # Ceiling 2: at most 3 auto-re-seats across the whole fleet per hour.
            fleet_recent = [
                float(h["ts"])
                for h in history
                if 0.0 <= (now - float(h["ts"])) < LOGIN_RESEAT_FLEET_WINDOW_SEC
            ]
            if len(fleet_recent) >= LOGIN_RESEAT_FLEET_MAX_PER_HOUR:
                capped_fleet.append(sname)
                fleet_cap_window_key = round(max(fleet_recent), 1)
                continue

            headless = not bool(s.get("tty"))
            try:
                res = handoff_fn(
                    sname,
                    target_account=tgt_id,
                    headless=headless,
                    stop_bg=False,
                    force=True,
                    reason=handoff_reason,
                )
                if isinstance(res, dict) and res.get("ok", True):
                    sp = res.get("spawn") if isinstance(res.get("spawn"), dict) else {}
                    m_lbl = str(sp.get("model") or s.get("model") or "").strip()
                    e_lbl = str(sp.get("effort") or s.get("effort") or "").strip()
                    h_name = str(res.get("handoff_name") or "")
                    p_name = str(res.get("parked_name") or "")
                    seat_recs[sname] = {
                        "status": "moved",
                        "to_account": tgt_id,
                        "at": now,
                        "attempts": attempts + 1,
                        "parked_name": p_name,
                        "handoff_name": h_name,
                        "model": m_lbl,
                        "effort": e_lbl,
                    }
                    history.append(
                        {
                            "ts": now,
                            "seat": sname,
                            "from": aid,
                            "to": tgt_id,
                            "why": trigger_label,
                        }
                    )
                    me = "/".join(x for x in (m_lbl, e_lbl) if x)
                    me_part = f", {me}" if me else ""
                    move_line = (
                        f"Watchdog AUTO-RESEAT: {sname} moved {aid} -> {tgt_id} "
                        f"({trigger_label}; fresh seat with handoff{me_part})."
                    )
                    _notify_chief_of_staff(send_fn, move_line)
                    moved.append(
                        {
                            "name": sname,
                            "to_account": tgt_id,
                            "model": m_lbl,
                            "effort": e_lbl,
                            "handoff_name": h_name,
                            "parked_name": p_name,
                        }
                    )
                else:
                    err_s = str((res or {}).get("error") or "handoff returned ok=False")[:140]
                    seat_recs[sname] = {
                        "status": "failed",
                        "attempts": attempts + 1,
                        "last_error": err_s,
                        "next_retry_at": now + LOGIN_RESEAT_RETRY_BACKOFF_SEC,
                        "at": now,
                    }
                    failed.append({"name": sname, "error": err_s})
            except Exception as exc:
                err_s = str(exc)[:140]
                seat_recs[sname] = {
                    "status": "failed",
                    "attempts": attempts + 1,
                    "last_error": err_s,
                    "next_retry_at": now + LOGIN_RESEAT_RETRY_BACKOFF_SEC,
                    "at": now,
                }
                failed.append({"name": sname, "error": err_s})
            changed = True

        # Notify chief + owner push when either auto-re-seat ceiling blocks a move (deduped per cooldown/window).
        new_capped_seat = [
            (sn, ts_prev)
            for (sn, ts_prev) in capped_seat
            if round(float(seat_cap_alerted.get(sn) or 0.0), 1) != round(ts_prev, 1)
        ]
        if new_capped_seat:
            seat_list = ", ".join(sn for sn, _ in new_capped_seat)
            cap_msg = (
                f"Watchdog AUTO-RESEAT CAPPED ({aid}, {trigger_label}): per-seat ceiling (max 1 per seat per 6h) "
                f"blocked move for {seat_list}; no move taken. Run `fleet accounts login {aid}` or move manually."
            )
            _notify_chief_of_staff(send_fn, cap_msg)
            webpush_fn(
                {
                    "id": f"claude-login-cap-seat-{aid}",
                    "kind": "login_auto_reseat_capped",
                    "tab": "usage",
                    "title": f"Auto-re-seat paused on {aid} (seat cap)",
                    "body": f"Max 1 move per seat per 6h reached for {seat_list} ({trigger_label}).",
                    "tag": f"claude-login-cap-seat-{aid}",
                    "url": "/?tab=usage",
                },
                topic=f"claude-login-cap-seat-{aid}",
                urgency="high",
            )
            for sn, ts_prev in new_capped_seat:
                seat_cap_alerted[sn] = round(ts_prev, 1)
            act = {
                "ts": now,
                "kind": "login_auto_reseat_capped",
                "cap": "per_seat_6h",
                "session": aid,
                "seats": [sn for sn, _ in new_capped_seat],
                "detail": cap_msg[:160],
            }
            wd_state["recent_actions"].append(act)
            actions.append(act)
            changed = True

        if capped_fleet and fleet_cap_window_key is not None:
            new_capped_fleet = [
                sn
                for sn in capped_fleet
                if round(float(fleet_cap_alerted.get(sn) or 0.0), 1) != fleet_cap_window_key
            ]
            if new_capped_fleet:
                seat_list = ", ".join(new_capped_fleet)
                cap_msg = (
                    f"Watchdog AUTO-RESEAT CAPPED ({aid}, {trigger_label}): fleet ceiling "
                    f"(max {LOGIN_RESEAT_FLEET_MAX_PER_HOUR} per hour) reached; {len(new_capped_fleet)} seat(s) "
                    f"not moved ({seat_list}). Run `fleet accounts login {aid}` or move manually."
                )
                _notify_chief_of_staff(send_fn, cap_msg)
                webpush_fn(
                    {
                        "id": f"claude-login-cap-fleet-{aid}",
                        "kind": "login_auto_reseat_capped",
                        "tab": "usage",
                        "title": f"Auto-re-seat paused on {aid} (3/hr fleet cap)",
                        "body": f"{len(new_capped_fleet)} seat(s) left on {aid} ({seat_list}). Run `fleet accounts login {aid}`.",
                        "tag": f"claude-login-cap-fleet-{aid}",
                        "url": "/?tab=usage",
                    },
                    topic=f"claude-login-cap-fleet-{aid}",
                    urgency="high",
                )
                for sn in new_capped_fleet:
                    fleet_cap_alerted[sn] = fleet_cap_window_key
                act = {
                    "ts": now,
                    "kind": "login_auto_reseat_capped",
                    "cap": "fleet_per_hour",
                    "session": aid,
                    "seats": list(new_capped_fleet),
                    "detail": cap_msg[:160],
                }
                wd_state["recent_actions"].append(act)
                actions.append(act)
                changed = True

        reseat_map[aid] = ep
        if moved or failed:
            parts: list[str] = []
            if moved:
                m_items = []
                for m in moved:
                    me = "/".join(x for x in (m["model"], m["effort"]) if x)
                    suffix = f" ({me})" if me else ""
                    m_items.append(f"{m['name']}{suffix}")
                parts.append(f"moved {len(moved)} to {tgt_id} with handoff: {', '.join(m_items)}")
            if failed:
                f_items = ", ".join(f"{item['name']} ({item['error'][:60]})" for item in failed)
                parts.append(f"failed {len(failed)}: {f_items}")
                fail_msg = (
                    f"Watchdog AUTO-RESEAT FAILED ({aid}, {trigger_label}): {f_items}. "
                    f"Run `fleet accounts login {aid}` to restore {aid}."
                )
                _notify_chief_of_staff(send_fn, fail_msg)
            if deferred_busy:
                parts.append(f"deferred busy: {', '.join(deferred_busy)}")
            if skipped_protected:
                parts.append(f"skipped: {', '.join(skipped_protected)}")
            summary_msg = (
                f"Watchdog AUTO-RESEAT ({aid}, {trigger_label}): {'; '.join(parts)}. "
                f"Run `fleet accounts login {aid}` to restore {aid}."
            )
            webpush_fn(
                {
                    "id": f"claude-login-reseat-{aid}",
                    "kind": "login_auto_reseat",
                    "tab": "usage",
                    "title": (
                        f"Auto-re-seated {len(moved)} seat(s) off {aid} -> {tgt_id}"
                        if moved
                        else f"Auto-re-seat failed on {aid}"
                    ),
                    "body": f"{aid} ({trigger_label}). Run `fleet accounts login {aid}` to restore it.",
                    "tag": f"claude-login-reseat-{aid}",
                    "url": "/?tab=usage",
                },
                topic=f"claude-login-reseat-{aid}",
                urgency="high",
            )
            act = {
                "ts": now,
                "kind": "login_auto_reseat",
                "session": aid,
                "to_account": tgt_id,
                "moved": [m["name"] for m in moved],
                "failed": [f["name"] for f in failed],
                "detail": summary_msg[:160],
            }
            wd_state["recent_actions"].append(act)
            actions.append(act)
            changed = True

    return changed, actions


def run_watchdog_tick(
    *,
    now: float | None = None,
    sessions: list[dict[str, Any]] | None = None,
    briefs: list[dict[str, Any]] | None = None,
    team_specs: list[dict[str, Any]] | None = None,
    lock_globs: tuple[str, ...] | list[str] | None = None,
    retry_delay_sec: float = API_ERROR_RETRY_DELAY_SEC,
    stall_idle_sec: float = DIRECTOR_STALL_IDLE_SEC,
    dead_pid_age_sec: float = STALE_LOCK_DEAD_PID_SEC,
    idle_session_age_sec: float = STALE_LOCK_IDLE_SESSION_SEC,
    pid_alive_fn: Callable[[int], bool] = _pid_is_alive,
    peek_fn: Callable[[str], list[str]] | None = None,
    enable_auto_probe: bool = True,
    probe_fn: Callable[[str], dict[str, Any]] = probe_claude_account,
    send_fn: Callable[..., dict[str, Any]] = send_message,
    brief_fn: Callable[..., dict[str, Any]] = post_brief,
    webpush_fn: Callable[..., dict[str, Any]] = _send_owner_webpush,
    handoff_fn: Callable[..., dict[str, Any]] = _default_login_handoff,
    enable_login_auto_reseat: bool = True,
    usage_manager_path: Path | None = None,
    accounts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one Fleet Watchdog tick: auto-retry API errors, escalate repeats, heartbeat stalled teams, flag dead locks."""
    ts_now = float(now if now is not None else time.time())
    live_sessions = sessions if sessions is not None else list_sessions()
    live_briefs = briefs if briefs is not None else list_briefs(status="open")
    parked_list: list[dict[str, Any]] = []
    eff_accounts = accounts
    if sessions is None:
        if eff_accounts is None:
            eff_accounts = _load_cached_usage_accounts()
        try:
            from .spawner import list_parked_sessions

            parked_list = list_parked_sessions(live_sessions=live_sessions)
        except Exception:
            parked_list = []
    try:
        from .orphans import annotate_sessions_with_orphans

        annotate_sessions_with_orphans(live_sessions, accounts=eff_accounts)
    except Exception:
        pass
    wd_state = load_watchdog_state()
    ev = evaluate_watchdog(
        live_sessions,
        live_briefs,
        wd_state,
        now=ts_now,
        team_specs=team_specs,
        lock_globs=lock_globs,
        retry_delay_sec=retry_delay_sec,
        stall_idle_sec=stall_idle_sec,
        dead_pid_age_sec=dead_pid_age_sec,
        idle_session_age_sec=idle_session_age_sec,
        pid_alive_fn=pid_alive_fn,
        peek_fn=peek_fn,
        usage_manager_path=usage_manager_path,
        parked_sessions=parked_list,
        accounts=eff_accounts,
    )

    changed = False
    actions_taken: list[dict[str, Any]] = []

    for rname in ev["recovered"]:
        if wd_state["api_retries"].pop(rname, None) is not None:
            changed = True

    for lname in ev.get("limit_recovered") or []:
        if wd_state.setdefault("limit_stalls", {}).pop(lname, None) is not None:
            changed = True

    for aname in ev.get("auth_recovered") or []:
        if wd_state.setdefault("auth_stalls", {}).pop(aname, None) is not None:
            changed = True

    for aacct in ev.get("auth_briefs_recovered") or []:
        rec_b = wd_state.setdefault("auth_briefs", {}).get(aacct)
        if isinstance(rec_b, dict) and not rec_b.get("cleared_at"):
            rec_b["cleared_at"] = ts_now
            wd_state["auth_briefs"][aacct] = rec_b
            changed = True

    # (a-1) Auth-blocked sessions ("Not logged in · Please run /login"):
    # Group into ONE summary line per episode to fleet-usage + chief-of-staff, plus ONE brief per profile,
    # and ONE cleared line when an auth-blocked profile recovers (never one message per session!).
    for item in ev.get("auth_stalls_due") or []:
        wd_state.setdefault("auth_stalls", {})[item["name"]] = {
            "account": item["account"],
            "reason": item["reason"],
            "alerted_at": ts_now,
        }
        changed = True

    new_brief_accounts = ev.get("auth_briefs_due") or []
    if new_brief_accounts:
        acct_list = "/".join(b["account"] for b in new_brief_accounts)
        all_names = [s for b in new_brief_accounts for s in b["sessions"]]
        preview = ", ".join(all_names[:12]) + (f" (+{len(all_names) - 12} more)" if len(all_names) > 12 else "")
        grouped_msg = (
            f"Watchdog AUTH-BLOCKED (blocked:auth): {len(all_names)} session(s) on {acct_list} "
            f"since {_fmt_since(ts_now)} — {preview}."
        )
        try:
            send_fn(role_name("usage"), grouped_msg, sender="fleet-watchdog", interrupt=False)
        except Exception:
            pass
        _notify_chief_of_staff(send_fn, grouped_msg)
        act = {"ts": ts_now, "kind": "auth_blocked", "session": acct_list, "detail": grouped_msg[:140]}
        wd_state["recent_actions"].append(act)
        actions_taken.append(act)
        changed = True

    for bitem in new_brief_accounts:
        acct = bitem["account"]
        affected = bitem["sessions"]
        try:
            brief_fn(
                session="fleet-watchdog",
                title=f"Account {acct} is logged out — run /login",
                summary=(
                    f"**{len(affected)} session(s)** on profile `{acct}` are blocked with `Not logged in · Please run /login`:\n\n"
                    f"- **Affected:** {', '.join(f'`{s}`' for s in affected)}\n"
                    f"- **Fix (on this Mac in iTerm):** `fleet accounts login {acct}` (or `/login` inside one tab on `{acct}`)\n"
                ),
                project="fleet-deck",
                options=[f"Run fleet accounts login {acct}", "Move sessions off this account", "Ignore"],
                kind="blocker",
                replace_previous=False,
            )
            wd_state.setdefault("auth_briefs", {})[acct] = {
                "alerted_at": ts_now,
                "sessions": affected,
            }
            act = {"ts": ts_now, "kind": "auth_blocked_brief", "session": acct, "detail": f"{len(affected)} sessions on {acct} logged out"}
            wd_state["recent_actions"].append(act)
            actions_taken.append(act)
            changed = True
        except Exception:
            continue

    if ev.get("auth_briefs_recovered"):
        cleared_accts = "/".join(sorted(ev["auth_briefs_recovered"]))
        cleared_msg = f"Watchdog AUTH-CLEARED: {cleared_accts} sessions recovered (0 blocked:auth)."
        try:
            send_fn(role_name("usage"), cleared_msg, sender="fleet-watchdog", interrupt=False)
        except Exception:
            pass
        _notify_chief_of_staff(send_fn, cleared_msg)
        act = {"ts": ts_now, "kind": "auth_cleared", "session": cleared_accts, "detail": cleared_msg[:140]}
        wd_state["recent_actions"].append(act)
        actions_taken.append(act)
        changed = True

    # (a0) Immediate alert on any quota/limit-stalled session -> fleet-usage + chief-of-staff (deduped per episode)
    for item in ev.get("limit_stalls_due") or []:
        name = item["name"]
        acct_model = f"{item['account']}/{item['model']}" if item.get("model") else item["account"]
        msg = (
            f"Watchdog QUOTA-LIMITED: {name} ({acct_model}) — {item['limit']} (since {item['since']})."
        )
        try:
            usage_sess = role_name("usage")
            if name.lower() != usage_sess.lower():
                send_fn(usage_sess, msg, sender="fleet-watchdog", interrupt=False)
        except Exception:
            pass
        _notify_chief_of_staff(send_fn, msg, skip_if_target=name)
        wd_state.setdefault("limit_stalls", {})[name] = {
            "account": item["account"],
            "error_ts": item["error_ts"],
            "since": item.get("since_ts", item["error_ts"]),
            "kind": item.get("kind"),
            "resets_at": item.get("resets_at"),
            "reset_text": item.get("reset_text"),
            "limit": item["limit"],
            "alerted_at": ts_now,
        }
        act = {"ts": ts_now, "kind": "quota_limit_stall", "session": name, "detail": msg[:120]}
        wd_state["recent_actions"].append(act)
        actions_taken.append(act)
        changed = True

    # Prune cleared locks from state so a future lock at the same path alerts fresh
    live_lock_paths = {lk["path"] for lk in ev["stale_locks"]}
    for old_path in list(wd_state.get("stale_locks", {}).keys()):
        if old_path not in live_lock_paths and not Path(old_path).exists():
            wd_state["stale_locks"].pop(old_path, None)
            changed = True

    # (a) Auto-retry transient API errors ONCE with "continue"
    for item in ev["retry_due"]:
        name = item["name"]
        try:
            send_fn(name, "continue", sender="fleet-watchdog", interrupt=False)
            wd_state["api_retries"][name] = {
                "count": 1,
                "retried_at": ts_now,
                "error_ts": item["error_ts"],
                "error": item["error"],
                "brief_posted_for_ts": 0.0,
            }
            act = {"ts": ts_now, "kind": "api_retry", "session": name, "detail": f"Sent 'continue' after {item['error'][:80]}"}
            wd_state["recent_actions"].append(act)
            actions_taken.append(act)
            changed = True
        except Exception:
            continue

    # (a2) Escalate to a Fleet Brief + chief-of-staff line if API error persists after auto-retry
    for item in ev["escalate_due"]:
        name = item["name"]
        since_str = _fmt_since(item["error_ts"])
        try:
            brief_fn(
                session=name,
                title=f"API error persisted after auto-retry: {name}",
                summary=(
                    f"`{name}` stopped on a transient API error (`{item['error']}`), "
                    "received one automatic `continue` from Fleet Watchdog, and hit an API error again. "
                    "No further automatic retries will be sent."
                ),
                options=["Send continue", "Switch account", "Ignore"],
                kind="blocker",
            )
            _notify_chief_of_staff(
                send_fn,
                f"Watchdog: {name} stalled — API error persisted after auto-retry ({item['error'][:90]}) (since {since_str}).",
                skip_if_target=name,
            )
            rec = wd_state["api_retries"].get(name) or {}
            rec["brief_posted_for_ts"] = item["error_ts"]
            rec["brief_posted_at"] = ts_now
            wd_state["api_retries"][name] = rec
            act = {"ts": ts_now, "kind": "api_escalate_brief", "session": name, "detail": item["error"][:90]}
            wd_state["recent_actions"].append(act)
            actions_taken.append(act)
            changed = True
        except Exception:
            continue

    # (b) Director heartbeat + chief-of-staff line ONLY for stalled teams with open work
    for hb in ev["heartbeats_due"]:
        dname = hb["director"]
        try:
            send_fn(
                dname,
                "resume: check your workers and open items",
                sender="fleet-watchdog",
                interrupt=False,
            )
            _notify_chief_of_staff(
                send_fn,
                f"Watchdog: {hb['title']} ({dname}) stalled — {hb['reason']} (since {hb['since']}); sent director resume.",
                skip_if_target=dname,
            )
            wd_state["heartbeats"][dname] = {
                "for_team_ts": hb["team_last_ts"],
                "sent_at": ts_now,
                "reason": hb["reason"],
            }
            act = {"ts": ts_now, "kind": "director_heartbeat", "session": dname, "detail": hb["reason"][:100]}
            wd_state["recent_actions"].append(act)
            actions_taken.append(act)
            changed = True
        except Exception:
            continue

    # (c) Stale lock alert (dead PID or idle holder with no bg gate) -> Brief + chief-of-staff one line
    for lk in ev["stale_locks_due"]:
        label = lk["label"]
        holder = lk["holder"]
        reason = lk["reason"]
        since_str = lk["since"]
        try:
            brief_fn(
                session=lk.get("holder_session") or "fleet-watchdog",
                title=f"Stale lock held: {label}",
                summary=(
                    f"Lock `{lk['path']}` has been held by `{holder}` since {since_str} ({lk['age_min']}m), "
                    f"but {reason}. Check whether a gate/landing died and remove the lock when safe."
                ),
                options=["Clear lock", "Inspect first", "Ignore"],
                kind="blocker",
            )
            _notify_chief_of_staff(
                send_fn,
                f"Watchdog: stale lock {label} — {reason} (since {since_str}, {lk['age_min']}m); held by {holder}.",
            )
            wd_state["stale_locks"][lk["path"]] = {
                "mtime": lk["mtime"],
                "alerted_at": ts_now,
                "holder": holder,
                "reason": reason,
            }
            act = {"ts": ts_now, "kind": "stale_lock", "session": holder, "detail": f"{label}: {reason}"}
            wd_state["recent_actions"].append(act)
            actions_taken.append(act)
            changed = True
        except Exception:
            continue

    # (d) Harvest scoped-limit footers across ALL Claude sessions + raise early QUOTA-LIMITED at >=95%
    scoped_obs = harvest_scoped_limits_from_sessions(live_sessions, now=ts_now, peek_fn=peek_fn)
    quota_alerts = wd_state.setdefault("quota_alerts", {})
    for obs in scoped_obs:
        pct = float(obs["percent"])
        if pct < SCOPED_EARLY_WARN_PCT:
            continue
        tier = "hit" if pct >= 100.0 else "warn95"
        akey = f"{obs['account']}:{obs['scope'].lower()}:{tier}"
        reset_key = " ".join(str(obs.get("reset_text") or "").split())
        reset_norm = reset_key.lower()
        prev_q = quota_alerts.get(akey) if isinstance(quota_alerts.get(akey), dict) else {}
        prev_alerted = float(prev_q.get("alerted_at") or 0.0)
        prev_reset_norm = " ".join(str(prev_q.get("reset_text") or "").split()).lower()
        if prev_alerted > 0.0:
            age = ts_now - prev_alerted
            if age < QUOTA_ALERT_MIN_COOLDOWN_SEC:
                continue
            if prev_reset_norm == reset_norm and age < 14400.0:
                continue
        pct_str = f"{int(pct)}%" if pct.is_integer() else f"{pct}%"
        reset_part = f" · resets {reset_key}" if reset_key else ""
        msg = (
            f"Watchdog QUOTA-LIMITED: {obs['account']} {obs['scope']} at {pct_str}{reset_part} "
            f"(seen on {obs['session']})."
        )
        try:
            send_fn(role_name("usage"), msg, sender="fleet-watchdog", interrupt=False)
        except Exception:
            pass
        _notify_chief_of_staff(send_fn, msg)
        quota_alerts[akey] = {"reset_text": reset_key, "percent": pct, "alerted_at": ts_now, "session": obs["session"]}
        act = {"ts": ts_now, "kind": "quota_limited_early", "session": obs["account"], "detail": msg[:120]}
        wd_state["recent_actions"].append(act)
        actions_taken.append(act)
        changed = True

    # (e) Account identity check (duplicate accounts across one CLI, or unexpected account vs expected_email):
    # Send ONE fleet line per incident to chief-of-staff (zero email addresses), and clear when resolved.
    if eff_accounts is not None:
        id_eval = evaluate_account_identities(eff_accounts)
        active_id_alerts = {al["id"]: al for al in (id_eval.get("alerts") or []) if al.get("id")}
        prev_id_alerts = wd_state.setdefault("account_identity_alerts", {})
        for old_inc_id in list(prev_id_alerts.keys()):
            if old_inc_id not in active_id_alerts:
                prev_id_alerts.pop(old_inc_id, None)
                changed = True
        for inc_id, al in active_id_alerts.items():
            if inc_id in prev_id_alerts:
                continue
            line = f"Account identity alert: {al['message']}."
            _notify_chief_of_staff(send_fn, line)
            prev_id_alerts[inc_id] = {
                "kind": al.get("kind"),
                "accounts": list(al.get("accounts") or []),
                "message": al.get("message"),
                "alerted_at": ts_now,
            }
            act = {"ts": ts_now, "kind": "account_identity", "session": str(al.get("account") or ""), "detail": al["message"]}
            wd_state["recent_actions"].append(act)
            actions_taken.append(act)
            changed = True

    # (e2) Claude OAuth login-expiry countdown warnings (48h / 12h / 2h) + auto-re-seat (signed-out or <=1h)
    if eff_accounts is not None:
        login_changed, login_actions = _process_claude_login_expiry_and_auto_reseat(
            live_sessions,
            eff_accounts,
            wd_state,
            now=ts_now,
            paused_session_names=set(ev.get("paused_session_names") or []),
            send_fn=send_fn,
            brief_fn=brief_fn,
            webpush_fn=webpush_fn,
            handoff_fn=handoff_fn,
            enable_auto_reseat=enable_login_auto_reseat,
        )
        if login_changed:
            changed = True
        if login_actions:
            actions_taken.extend(login_actions)

    # (f) Auto-reprobe `/usage` when an active Claude account's cachedUsage is >30m old
    probed_accounts: list[str] = []
    if enable_auto_probe:
        probed_accounts = _maybe_reprobe_stale_claude_accounts(
            live_sessions,
            wd_state,
            now=ts_now,
            probe_fn=probe_fn,
        )
        if probed_accounts:
            changed = True

    if changed:
        save_watchdog_state(wd_state)

    return {
        "ok": True,
        "actions": actions_taken,
        "stalled_teams": ev["stalled_teams"],
        "stale_locks": ev["stale_locks"],
        "scoped_observations": scoped_obs,
        "probed_accounts": probed_accounts,
    }
