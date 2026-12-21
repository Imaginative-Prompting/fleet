"""Unified live usage & reset tracker across Claude 1-4, Codex, Antigravity, plus system health."""
from __future__ import annotations

import fcntl
import glob
import json
import os
import pty
import re
import select
import signal
import sqlite3
import struct
import subprocess
import sys
import termios
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import (
    AGY_BIN,
    LOGIN_EXPIRY_WARN_TIERS,
    agy_dir_for_account,
    agy_file_token_login_status,
    agy_subprocess_env,
    agy_uses_file_tokens,
    real_home,
    CLAUDE_BIN,
    CODEX_BIN,
    GPU_PY,
    TAILSCALE_BIN,
    codex_home_for_account,
    codex_subprocess_env,
    ensure_dirs,
    get_account,
    is_default_codex_home,
    get_browser_account,
    get_browser_account_changed_at,
    get_state_dir,
    get_tailscale_owner_login,
    load_accounts,
    load_settings,
    read_claude_keychain_login_meta,
    read_json,
    save_tailscale_owner_login,
    write_json_atomic,
)
from .pty_host import strip_ansi
from .profiles import mask_email

KIND_WEIGHTS = {
    "input_tokens": 1.0,
    "cache_creation_input_tokens": 1.25,
    "cache_read_input_tokens": 0.1,
    "output_tokens": 5.0,
}
MODEL_WEIGHTS = {"opus": 1.0, "fable": 1.0, "sonnet": 0.6, "haiku": 0.2}


def fmt_countdown(seconds: float | None) -> str:
    """Format seconds remaining until reset as compact human text."""
    if seconds is None:
        return "—"
    sec = max(0, int(seconds))
    if sec == 0:
        return "now"
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d > 0:
        return f"{d}d {h}h"
    if h > 0:
        return f"{h}h {m:02d}m"
    return f"{m}m"


def _usage_dir() -> Path:
    return get_state_dir() / "usage"


SCOPED_USED_RE = re.compile(
    r"you['’]?ve\s+used\s+(\d{1,3}(?:\.\d+)?)\s*%\s+of\s+your\s+(?:weekly\s+)?([A-Za-z][A-Za-z0-9 _.-]{1,24}?)\s+limit(?:\s*[·•\-—]\s*resets?\s+([^\n(\"'`]{2,45}))?",
    re.IGNORECASE,
)
SCOPED_HIT_RE = re.compile(
    r"you['’]?ve\s+hit\s+your\s+(?:weekly\s+)?([A-Za-z][A-Za-z0-9 _.-]{1,24}?)\s+limit(?:\s*[·•\-—]\s*resets?\s+([^\n(\"'`]{2,45}))?",
    re.IGNORECASE,
)
SCOPED_CONTEXT_EXCLUDE_RE = re.compile(
    r"(watchdog|quota-limited|\[message\s+from|from\s+fleet|from\s+chief-of-staff|"
    r"seen\s+on\s+|another\s+claude\s+session|peer\s+message|"
    r"claude-\d+\s*/|quoting|false[\s-]positive|limit\s+text|message\s+text)",
    re.IGNORECASE,
)
SCOPED_FRESH_CACHE_WINDOW_SEC = 900.0  # 15 minutes
SCOPED_FRESH_CACHE_MAX_JUMP_PCT = 20.0


def _scoped_match_is_quoted_or_message(text: str, start: int, end: int) -> bool:
    """Return True when a regex hit sits inside quoted text, a Watchdog/Fleet message, or prose."""
    line_start = max(text.rfind("\n", 0, start), text.rfind("\r", 0, start)) + 1
    prefix = text[max(line_start, start - 140) : start]
    line_end_n = text.find("\n", end)
    line_end_r = text.find("\r", end)
    line_ends = [i for i in (line_end_n, line_end_r) if i != -1]
    line_end = min(line_ends) if line_ends else len(text)
    suffix = text[end : min(line_end, end + 48)]

    p_strip = prefix.rstrip()
    if p_strip:
        if p_strip[-1] in "\"'`“‘([{:—–":
            return True
        if p_strip.endswith((" -", " ->", " =>")):
            return True
    if suffix:
        s_strip = suffix.lstrip(" .)")
        if s_strip and s_strip[0] in "\"'`”’":
            return True
    if SCOPED_CONTEXT_EXCLUDE_RE.search(prefix):
        return True
    return False


def _scoped_footer_disagrees_with_fresh_cache(
    obs_pct: float,
    obs_ts: float,
    cached_sc: dict[str, Any] | None,
) -> bool:
    """Prefer fresh `cachedUsage` API truth over a `session-footer` scrape claiming an implausible jump."""
    if not isinstance(cached_sc, dict):
        return False
    if str(cached_sc.get("source") or "") != "cachedUsage":
        return False
    try:
        c_ts = float(cached_sc.get("updated_at") or 0.0)
        c_pct = float(cached_sc.get("percent"))
    except (TypeError, ValueError):
        return False
    if c_ts <= 0.0:
        return False
    if obs_ts < c_ts:
        return True
    age_after_cache = obs_ts - c_ts
    if age_after_cache <= SCOPED_FRESH_CACHE_WINDOW_SEC and (float(obs_pct) - c_pct) >= SCOPED_FRESH_CACHE_MAX_JUMP_PCT:
        return True
    return False


def cached_scoped_limit_for_account(account_id: str, scope_name: str) -> dict[str, Any] | None:
    """Return the latest `cachedUsageUtilization` entry for `(account_id, scope_name)`, if present on disk."""
    aid = (account_id or "").strip()
    skey = (scope_name or "").strip().lower()
    if not aid or not skey:
        return None
    acc = next((a for a in load_accounts() if str(a.get("id") or "") == aid and a.get("cli") == "claude"), None)
    if not acc:
        return None
    cfg = Path(acc["config_dir"])
    cj_path = (
        Path.home() / ".claude.json"
        if (acc.get("is_default") or cfg == Path.home() / ".claude")
        else (cfg / ".claude.json")
    )
    cj = read_json(cj_path, {}) or {}
    cached_util = cj.get("cachedUsageUtilization") or {}
    c_fetched = float(cached_util.get("fetchedAtMs") or 0) / 1000.0
    cu = cached_util.get("utilization") or {}
    if c_fetched <= 0.0:
        return None
    for lim in cu.get("limits") or []:
        if not isinstance(lim, dict) or lim.get("kind") != "weekly_scoped" or lim.get("percent") is None:
            continue
        mname = (((lim.get("scope") or {}).get("model") or {}).get("display_name")) or "model"
        if mname.lower() == skey:
            return {
                "name": mname,
                "percent": float(lim["percent"]),
                "resets_at": lim.get("resets_at"),
                "updated_at": c_fetched,
                "source": "cachedUsage",
            }
    return None


def _clean_scoped_reset_text(raw: str | None) -> str:
    """Trim trailing TUI chrome / adjacent columns from a scraped reset phrase (e.g. '10pm   chief-of-staff...')."""
    s = str(raw or "").strip()
    if not s:
        return ""
    s = re.split(r"\s{2,}|[·•|/]", s, maxsplit=1)[0].strip()
    return s.rstrip(".,;) \"'`")


def parse_claude_scoped_limit_text(text: str | None) -> list[dict[str, Any]]:
    """Extract genuine scoped limit banners (e.g. 'used 99% of your Fable limit' / 'hit your Fable limit'), ignoring quoted/message prose."""
    s = str(text or "")
    if not s:
        return []
    by_scope: dict[str, dict[str, Any]] = {}
    for m in SCOPED_USED_RE.finditer(s):
        if _scoped_match_is_quoted_or_message(s, m.start(), m.end()):
            continue
        pct = min(100.0, max(0.0, float(m.group(1))))
        scope = m.group(2).strip()
        if scope.lower() in ("usage", "session", "account", "daily", "5-hour", "5h", "weekly"):
            continue
        reset = _clean_scoped_reset_text(m.group(3))
        k = scope.lower()
        prev = by_scope.get(k)
        if prev is None or pct >= float(prev["percent"]):
            by_scope[k] = {
                "name": scope,
                "percent": pct,
                "reset_text": reset,
                "hit": pct >= 100.0,
            }
    for m in SCOPED_HIT_RE.finditer(s):
        if _scoped_match_is_quoted_or_message(s, m.start(), m.end()):
            continue
        scope = m.group(1).strip()
        if scope.lower() in ("usage", "session", "account", "daily", "5-hour", "5h", "weekly"):
            continue
        reset = _clean_scoped_reset_text(m.group(2))
        k = scope.lower()
        by_scope[k] = {
            "name": scope,
            "percent": 100.0,
            "reset_text": reset,
            "hit": True,
        }
    return list(by_scope.values())


def record_scoped_limit_observation(
    account_id: str,
    scope_name: str,
    percent: float,
    *,
    reset_text: str = "",
    observed_at: float | None = None,
    session: str = "",
    source: str = "session-footer",
) -> dict[str, Any]:
    """Persist the newest scoped-limit reading observed on any session for `account_id`."""
    ensure_dirs()
    aid = (account_id or "").strip()
    sname = (scope_name or "").strip()
    if not aid or not sname:
        return {}
    ts = float(observed_at if observed_at is not None else time.time())
    path = _usage_dir() / f"{aid}-scoped.json"
    data = read_json(path, {})
    if not isinstance(data, dict):
        data = {}
    scopes = data.get("scopes") if isinstance(data.get("scopes"), dict) else {}
    key = sname.lower()
    prev = scopes.get(key) if isinstance(scopes.get(key), dict) else None
    pct = round(min(100.0, max(0.0, float(percent))), 1)
    # Keep the newest observation (or higher % when timestamps are within 60s of each other)
    if prev is not None:
        prev_ts = float(prev.get("updated_at") or 0.0)
        prev_pct = float(prev.get("percent") or 0.0)
        if ts < prev_ts - 60.0:
            return prev
        if abs(ts - prev_ts) <= 60.0 and pct < prev_pct:
            return prev
    entry = {
        "name": sname,
        "percent": pct,
        "reset_text": (reset_text or (prev or {}).get("reset_text") or "").strip(),
        "updated_at": ts,
        "session": session,
        "source": source,
    }
    scopes[key] = entry
    data["account"] = aid
    data["updated_at"] = max(ts, float(data.get("updated_at") or 0.0))
    data["scopes"] = scopes
    try:
        write_json_atomic(path, data, mode=0o600)
    except OSError:
        pass
    # Invalidate summary cache so `fleet usage --json` & Fleet Deck pick up the new % immediately
    cache_path = _usage_dir() / f"{aid}-summary-cache.json"
    if cache_path.exists():
        try:
            cache_path.unlink()
        except OSError:
            pass
    return entry


def _msg_weight(msg: dict[str, Any]) -> float:
    u = msg.get("usage") or {}
    m = (msg.get("model") or "").lower()
    mw = next((v for k, v in MODEL_WEIGHTS.items() if k in m), 1.0)
    return mw * sum(KIND_WEIGHTS[k] * (u.get(k) or 0) for k in KIND_WEIGHTS)


def _scan_claude_projects(
    projects_dir: Path, est_path: Path, window_start: float, account_uuid: str | None
) -> dict[str, Any]:
    st = read_json(est_path, {})
    if not isinstance(st, dict):
        st = {}
    if st.get("window_start") != window_start or st.get("account") != account_uuid:
        scale = st["cal_pct"] / st["cal_cost"] if st.get("cal_cost") else st.get("scale")
        st = {
            "window_start": window_start,
            "scale": scale,
            "account": account_uuid,
            "files": {},
            "ids": [],
            "events": [],
        }

    files = st.setdefault("files", {})
    seen = set(st.setdefault("ids", []))
    events = st.setdefault("events", [])
    if projects_dir.is_dir():
        for root, _, filenames in os.walk(projects_dir):
            for fn in filenames:
                if not fn.endswith(".jsonl"):
                    continue
                path = os.path.join(root, fn)
                try:
                    stat_res = os.stat(path)
                    if stat_res.st_mtime < window_start:
                        continue
                    size = stat_res.st_size
                except OSError:
                    continue
                off = files.get(path, 0)
                if off > size:
                    off = 0
                if off == size:
                    continue
                try:
                    with open(path, "rb") as f:
                        # Bound initial read on cold start so huge multi-day transcripts never stall /api/state
                        if off == 0 and size > 2_000_000:
                            f.seek(size - 2_000_000)
                            f.readline()
                            off = f.tell()
                        else:
                            f.seek(off)
                        data = f.read(2_000_000)
                except OSError:
                    continue
                cut = data.rfind(b"\n") + 1
                for line in data[:cut].splitlines():
                    if b'"usage"' not in line or b'"assistant"' not in line:
                        continue
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    msg = d.get("message") or {}
                    mid = msg.get("id") or d.get("requestId")
                    if not mid or mid in seen or not msg.get("usage"):
                        continue
                    ts = d.get("timestamp")
                    if not ts:
                        continue
                    try:
                        t = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
                    except ValueError:
                        continue
                    if t < window_start:
                        continue
                    seen.add(mid)
                    events.append([t, _msg_weight(msg)])
                files[path] = off + cut

    if len(seen) > 15000:
        seen = set(list(seen)[-10000:])
    st["ids"] = list(seen)
    return st


_LAUNCHD_MANAGER_NAME: str | None = None


def _launchd_manager_name() -> str:
    """Return macOS launchd session domain (e.g. 'Aqua' or 'Background'); '' on non-macOS/error."""
    global _LAUNCHD_MANAGER_NAME
    if _LAUNCHD_MANAGER_NAME is not None:
        return _LAUNCHD_MANAGER_NAME
    if sys.platform != "darwin":
        _LAUNCHD_MANAGER_NAME = ""
        return ""
    try:
        r = subprocess.run(["/bin/launchctl", "managername"], capture_output=True, text=True, timeout=1.5)
        _LAUNCHD_MANAGER_NAME = (r.stdout or "").strip() if r.returncode == 0 else ""
    except Exception:
        _LAUNCHD_MANAGER_NAME = ""
    return _LAUNCHD_MANAGER_NAME


def _is_non_aqua_macos_session() -> bool:
    """True when running in a macOS non-GUI launchd domain (e.g. Background) where Keychain `-w` is blocked."""
    mgr = _launchd_manager_name()
    return bool(mgr) and mgr.lower() != "aqua"


def _format_login_expiry(
    login_expires_at: float | None,
    login_ended: str | None,
    *,
    now: float,
) -> tuple[float | None, str | None]:
    in_sec: float | None = None
    if isinstance(login_expires_at, (int, float)) and float(login_expires_at) > 0.0:
        in_sec = round(float(login_expires_at) - now, 1)
    if login_ended:
        return in_sec, f"expired ({login_ended})"
    if in_sec is None:
        return None, None
    if in_sec <= 0.0:
        return in_sec, "expired"
    return in_sec, fmt_countdown(in_sec)


def _auth_cache_check(acc: dict[str, Any], force_refresh: bool = False) -> dict[str, Any]:
    ensure_dirs()
    aid = acc["id"]
    cache_path = _usage_dir() / f"auth-{aid}.json"
    now = time.time()
    cached = read_json(cache_path)
    if not force_refresh and isinstance(cached, dict) and now - cached.get("checked_at", 0) < 300:
        # Invalidate pre-fix Claude caches that trusted copied .claude.json without running `claude auth status`.
        # Keychain metadata is cached for the full >=5 min auth cache window (never re-read per state compute or SSE tick).
        if acc.get("cli") != "claude" or cached.get("auth_checked") or _usage_probes_disabled():
            return cached

    info: dict[str, Any] = {
        "checked_at": now,
        "logged_in": False,
        "email": None,
        "account_uuid": None,
        "plan": None,
        "auth_checked": False,
        "keychain_checked": False,
        "login_expires_at": None,
        "login_ended": None,
        "has_tokens": None,
    }
    cli = acc.get("cli")
    if cli == "claude":
        cfg = Path(acc["config_dir"])
        cj_path = (
            Path.home() / ".claude.json"
            if (acc.get("is_default") or cfg == Path.home() / ".claude")
            else (cfg / ".claude.json")
        )
        cj = read_json(cj_path, {}) or {}
        oa = cj.get("oauthAccount") or {}
        email_hint = oa.get("emailAddress")
        kc = read_claude_keychain_login_meta(acc, now=now, force_refresh=force_refresh)
        if kc.get("keychain_checked"):
            info["keychain_checked"] = True
            info["keychain_checked_at"] = now
            info["login_expires_at"] = kc.get("login_expires_at")
            info["login_ended"] = kc.get("login_ended")
            info["has_tokens"] = kc.get("has_tokens")
        # Never treat a copied `.claude.json` `oauthAccount` as proof of Keychain login on this Mac:
        # always verify with real `claude auth status` under this profile's CLAUDE_CONFIG_DIR.
        if not _usage_probes_disabled() and os.path.exists(CLAUDE_BIN):
            env = dict(os.environ)
            if cfg != Path.home() / ".claude":
                env["CLAUDE_CONFIG_DIR"] = str(cfg)
            else:
                env.pop("CLAUDE_CONFIG_DIR", None)
            try:
                r = subprocess.run(
                    [CLAUDE_BIN, "auth", "status"],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=10,
                )
                txt = r.stdout.strip()
                s, e = txt.find("{"), txt.rfind("}")
                if s != -1 and e > s:
                    d = json.loads(txt[s : e + 1])
                    info["logged_in"] = bool(d.get("loggedIn"))
                    info["email"] = d.get("email") or (email_hint if info["logged_in"] else None)
                    acct_uuid = (
                        d.get("accountUuid")
                        or d.get("account_uuid")
                        or d.get("userId")
                        or d.get("user_id")
                    )
                    if not acct_uuid and info["logged_in"] and oa.get("accountUuid"):
                        oa_em = str(email_hint or "").strip().lower()
                        st_em = str(info["email"] or "").strip().lower()
                        if not st_em or not oa_em or oa_em == st_em:
                            acct_uuid = oa.get("accountUuid")
                    info["account_uuid"] = str(acct_uuid).strip() if acct_uuid else None
                    info["plan"] = d.get("planTier") or d.get("subscriptionType")
                    info["auth_checked"] = True
            except Exception:
                pass
            if kc.get("keychain_checked") and (kc.get("login_ended") or kc.get("has_tokens") is False):
                info["logged_in"] = False
            # Preserve a previously verified login when this probe timed out / errored, OR when a
            # non-Aqua (Background) subprocess got a Keychain-denied false negative (errSecInteractionNotAllowed).
            prev_verified = isinstance(cached, dict) and bool(cached.get("logged_in")) and bool(cached.get("auth_checked"))
            kc_confirms_ended = bool(kc.get("keychain_checked") and (kc.get("login_ended") or kc.get("has_tokens") is False))
            if prev_verified and not kc_confirms_ended and (
                not info["auth_checked"] or (not info["logged_in"] and _is_non_aqua_macos_session())
            ):
                preserved = dict(cached)
                if email_hint and not preserved.get("email_hint"):
                    preserved["email_hint"] = email_hint
                if kc.get("keychain_checked"):
                    preserved["keychain_checked"] = True
                    preserved["keychain_checked_at"] = now
                    preserved["login_expires_at"] = kc.get("login_expires_at")
                    preserved["login_ended"] = kc.get("login_ended")
                    preserved["has_tokens"] = kc.get("has_tokens")
                return preserved
        elif _usage_probes_disabled() and email_hint:
            # When live CLI probes are explicitly disabled (e.g. pre-cutover Studio), surface hint only.
            info["email"] = email_hint
            info["logged_in"] = False
        if email_hint and not info.get("email_hint"):
            info["email_hint"] = email_hint
        if not info.get("plan") and info["logged_in"] and cj.get("claudeMaxTier"):
            info["plan"] = cj.get("claudeMaxTier")
    elif cli == "codex":
        if not _usage_probes_disabled() and os.path.exists(CODEX_BIN) and codex_home_for_account(acc).is_dir():
            try:
                r = subprocess.run(
                    [CODEX_BIN, "login", "status"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    env=codex_subprocess_env(acc),
                )
                info["logged_in"] = r.returncode == 0 and "logged in" in (r.stdout + r.stderr).lower()
            except Exception:
                pass
    elif cli == "agy" and agy_uses_file_tokens(acc):
        # Extra agy account: its token is a file in its own home, so `agy login --status` is authoritative
        # and safe under launchd (no Keychain read that could false-negative).
        if not _usage_probes_disabled():
            st = agy_file_token_login_status(acc, timeout_sec=8.0)
            if st.get("logged_in") is None and isinstance(cached, dict) and cached.get("logged_in"):
                return dict(cached)  # probe couldn't run: keep the last verified answer
            info["logged_in"] = bool(st.get("logged_in"))
            info["email"] = st.get("email")
            info["plan"] = "20x" if info["logged_in"] else None
    elif cli == "agy":
        agy_dir = agy_dir_for_account(acc)
        candidates = [agy_dir / "cli.log"]
        log_dir = agy_dir / "log"
        if log_dir.is_dir():
            candidates.extend(reversed(sorted(log_dir.glob("cli-*.log"))[-3:]))
        for p in candidates:
            if not p.is_file():
                continue
            try:
                found_email = None
                with p.open("rb") as fh:
                    for raw_ln in fh:
                        if b"applyAuthResult:" not in raw_ln:
                            continue
                        m = re.findall(r"applyAuthResult:\s*email=([^,\s]+)", raw_ln.decode("utf-8", errors="replace"))
                        if m:
                            found_email = m[-1]
                if found_email:
                    info["email"] = found_email
                    info["logged_in"] = True
                    info["plan"] = "20x"
                    break
            except OSError:
                continue
        # Verify AGY is actually signed in on THIS host (never trust copied logs from another Mac):
        # `agy remote-control status` checks auth non-interactively and never opens a browser OAuth tab.
        if not _usage_probes_disabled() and os.path.exists(AGY_BIN):
            try:
                r = subprocess.run(
                    [AGY_BIN, "remote-control", "status"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    env=agy_subprocess_env(acc),
                )
                combined = (r.stdout + "\n" + r.stderr).lower()
                if (
                    "not signed in" in combined
                    or "not logged in" in combined
                    or "sign in" in combined
                    or (r.returncode != 0 and "not running" not in combined)
                ):
                    info["logged_in"] = False
            except Exception:
                pass

    write_json_atomic(cache_path, info, mode=0o600)
    return info


def _claude_usage(acc: dict[str, Any], force_refresh: bool = False) -> dict[str, Any]:
    aid = acc["id"]
    ensure_dirs()
    now = time.time()
    cache_path = _usage_dir() / f"{aid}-summary-cache.json"
    cached_summary = read_json(cache_path)
    if not force_refresh and isinstance(cached_summary, dict) and now - cached_summary.get("cached_at", 0) < 20:
        out = dict(cached_summary)
        for pfx in ("five_hour", "seven_day"):
            ra = out.get(f"{pfx}_resets_at")
            sec = (float(ra) - now) if (ra and float(ra) > now) else None
            out[f"{pfx}_reset_in_sec"] = sec
            out[f"{pfx}_reset_text"] = fmt_countdown(sec)
        lexp_sec, lexp_txt = _format_login_expiry(out.get("login_expires_at"), out.get("login_ended"), now=now)
        out["login_expires_in_sec"] = lexp_sec
        out["login_expires_text"] = lexp_txt
        return out

    cfg = Path(acc["config_dir"])
    cj_path = (
        Path.home() / ".claude.json"
        if (acc.get("is_default") or cfg == Path.home() / ".claude")
        else (cfg / ".claude.json")
    )
    cj = read_json(cj_path, {}) or {}
    auth = _auth_cache_check(acc, force_refresh=force_refresh)

    hook_rec = read_json(_usage_dir() / f"{aid}.json", {}) or {}
    cached_util = cj.get("cachedUsageUtilization") or {}
    cu = cached_util.get("utilization") or {}
    c_fetched = float(cached_util.get("fetchedAtMs") or 0) / 1000.0
    c_five = cu.get("five_hour") or {}
    c_seven = cu.get("seven_day") or {}
    c_five_reset = None
    if c_five.get("resets_at"):
        try:
            c_five_reset = datetime.fromisoformat(str(c_five["resets_at"]).replace("Z", "+00:00")).timestamp()
        except ValueError:
            c_five_reset = None
    c_seven_reset = None
    if c_seven.get("resets_at"):
        try:
            c_seven_reset = datetime.fromisoformat(str(c_seven["resets_at"]).replace("Z", "+00:00")).timestamp()
        except ValueError:
            c_seven_reset = None

    # Extract weekly_all and scoped weekly limits (e.g. Fable 87%) if reported in utilization.limits
    scoped_by_key: dict[str, dict[str, Any]] = {}
    limits_weekly_pct: float | None = None
    limits_weekly_reset: float | None = None
    for lim in cu.get("limits") or []:
        if not isinstance(lim, dict):
            continue
        kind = lim.get("kind")
        if kind == "weekly_all" and lim.get("percent") is not None:
            limits_weekly_pct = float(lim["percent"])
            if lim.get("resets_at"):
                try:
                    limits_weekly_reset = datetime.fromisoformat(str(lim["resets_at"]).replace("Z", "+00:00")).timestamp()
                except ValueError:
                    pass
        elif kind == "weekly_scoped" and lim.get("percent") is not None:
            mname = (((lim.get("scope") or {}).get("model") or {}).get("display_name")) or "model"
            l_reset_text = "—"
            if lim.get("resets_at"):
                try:
                    l_ts = datetime.fromisoformat(str(lim["resets_at"]).replace("Z", "+00:00")).timestamp()
                    if l_ts > now:
                        l_reset_text = fmt_countdown(l_ts - now)
                except ValueError:
                    pass
            scoped_by_key[mname.lower()] = {
                "name": mname,
                "percent": lim["percent"],
                "reset_text": l_reset_text,
                "updated_at": c_fetched,
                "source": "cachedUsage",
            }

    # Merge newer scoped-limit readings from statusline (`hook_rec.scoped_limits`) and live session footers (`<aid>-scoped.json`)
    for obs in hook_rec.get("scoped_limits") or []:
        if not isinstance(obs, dict) or obs.get("percent") is None:
            continue
        mname = str(obs.get("name") or "").strip()
        if not mname:
            continue
        skey = mname.lower()
        obs_ts = float(obs.get("updated_at") or hook_rec.get("updated_at") or 0.0)
        cur_sc = scoped_by_key.get(skey)
        cur_ts = float(cur_sc.get("updated_at") or 0.0) if cur_sc else 0.0
        if cur_sc is None or obs_ts >= cur_ts:
            rtxt = str(obs.get("reset_text") or "")
            if (not rtxt or rtxt == "—") and obs.get("resets_at"):
                try:
                    rts = float(obs["resets_at"])
                    if rts > now:
                        rtxt = fmt_countdown(rts - now)
                except (TypeError, ValueError):
                    pass
            scoped_by_key[skey] = {
                "name": mname,
                "percent": float(obs["percent"]),
                "reset_text": rtxt or (cur_sc or {}).get("reset_text") or "—",
                "updated_at": obs_ts,
                "source": str(obs.get("source") or "statusline"),
            }

    scoped_rec = read_json(_usage_dir() / f"{aid}-scoped.json", {}) or {}
    scoped_obs = scoped_rec.get("scopes") if isinstance(scoped_rec.get("scopes"), dict) else {}
    for skey, obs in scoped_obs.items():
        if not isinstance(obs, dict) or obs.get("percent") is None:
            continue
        obs_ts = float(obs.get("updated_at") or 0.0)
        obs_pct = float(obs["percent"])
        obs_src = str(obs.get("source") or "session-footer")
        cur_sc = scoped_by_key.get(skey)
        cur_ts = float(cur_sc.get("updated_at") or 0.0) if cur_sc else 0.0
        if obs_src == "session-footer" and _scoped_footer_disagrees_with_fresh_cache(obs_pct, obs_ts, cur_sc):
            continue
        if cur_sc is None or obs_ts >= cur_ts:
            scoped_by_key[skey] = {
                "name": str(obs.get("name") or (cur_sc or {}).get("name") or skey),
                "percent": obs_pct,
                "reset_text": str(obs.get("reset_text") or (cur_sc or {}).get("reset_text") or "—"),
                "updated_at": obs_ts,
                "source": obs_src,
            }

    scoped_limits: list[dict[str, Any]] = []
    scoped_notes: list[str] = []
    scoped_updated_at = c_fetched
    for item in scoped_by_key.values():
        scoped_updated_at = max(scoped_updated_at, float(item.get("updated_at") or 0.0))
        pct_val = item["percent"]
        pct_str = f"{int(pct_val)}%" if float(pct_val).is_integer() else f"{pct_val}%"
        scoped_notes.append(f"{item['name']}: {pct_str}")
        scoped_limits.append(
            {
                "name": item["name"],
                "percent": pct_val,
                "reset_text": item.get("reset_text") or "—",
                "updated_at": item.get("updated_at") or None,
                "source": item.get("source") or "cachedUsage",
            }
        )

    hook_updated = float(hook_rec.get("updated_at") or 0)
    has_hook = (
        hook_rec.get("five_hour_pct") is not None
        or hook_rec.get("seven_day_pct") is not None
        or hook_rec.get("limit_hit")
    )
    five_pct: float | None = None
    five_resets_at: float | None = None
    seven_pct: float | None = None
    seven_resets_at: float | None = None
    source = "none"

    c_five_pct = float(c_five["utilization"]) if c_five.get("utilization") is not None else None
    c_seven_pct = (
        float(c_seven["utilization"])
        if c_seven.get("utilization") is not None
        else limits_weekly_pct
    )
    c_seven_r = c_seven_reset if c_seven_reset is not None else limits_weekly_reset

    if has_hook and hook_updated >= c_fetched:
        five_pct = float(hook_rec["five_hour_pct"]) if hook_rec.get("five_hour_pct") is not None else None
        five_resets_at = float(hook_rec["five_hour_resets_at"]) if hook_rec.get("five_hour_resets_at") else None
        seven_pct = float(hook_rec["seven_day_pct"]) if hook_rec.get("seven_day_pct") is not None else None
        seven_resets_at = float(hook_rec["seven_day_resets_at"]) if hook_rec.get("seven_day_resets_at") else None
        source = str(hook_rec.get("source") or "statusline")
        # Guard against an idle session's stale statusline regressing a fresher cachedUsage reading in the same active window.
        if (
            c_five_pct is not None
            and five_pct is not None
            and c_five_reset is not None
            and five_resets_at is not None
            and c_five_reset > now
            and abs(five_resets_at - c_five_reset) <= 120.0
            and five_pct < c_five_pct
        ):
            five_pct = c_five_pct
            five_resets_at = c_five_reset
        if (
            c_seven_pct is not None
            and seven_pct is not None
            and c_seven_r is not None
            and seven_resets_at is not None
            and c_seven_r > now
            and abs(seven_resets_at - c_seven_r) <= 120.0
            and seven_pct < c_seven_pct
        ):
            seven_pct = c_seven_pct
            seven_resets_at = c_seven_r
    elif (
        c_five_pct is not None
        or c_seven_pct is not None
        or scoped_limits
    ):
        five_pct = c_five_pct
        five_resets_at = c_five_reset
        seven_pct = c_seven_pct
        seven_resets_at = c_seven_r
        source = "cachedUsage"

    stale_window = False
    if five_resets_at and five_resets_at <= now:
        stale_window = True
        while five_resets_at <= now:
            five_resets_at += 5 * 3600

    est_pct: float | None = None
    window_start = (five_resets_at - 5 * 3600) if five_resets_at else (now - 5 * 3600)
    est_file = _usage_dir() / f"{aid}-est.json"
    acct_uuid = (cj.get("oauthAccount") or {}).get("accountUuid") or cached_util.get("accountUuid")
    st = _scan_claude_projects(cfg / "projects", est_file, window_start, acct_uuid)

    cal_time = max(hook_updated, c_fetched)
    if not stale_window and five_pct and cal_time > window_start:
        cost_then = sum(c for t, c in st["events"] if t <= cal_time)
        if cost_then > 0 and cal_time >= st.get("cal_at", 0):
            st["cal_at"], st["cal_pct"], st["cal_cost"] = cal_time, five_pct, cost_then
    scale = (st["cal_pct"] / st["cal_cost"]) if st.get("cal_cost") else st.get("scale")
    if scale and st["events"]:
        est_pct = min(100.0, max(0.0, scale * sum(c for t, c in st["events"] if t <= now)))
    elif stale_window and not st["events"]:
        est_pct = 0.0
    try:
        write_json_atomic(est_file, st, mode=0o600)
    except OSError:
        pass

    display_five: float | None = (
        est_pct
        if (stale_window and est_pct is not None)
        else (
            max(five_pct, est_pct)
            if (five_pct is not None and est_pct is not None and now - cal_time > 180)
            else five_pct
        )
    )
    # Only estimate 5h from calibrated token velocity when the window already expired; never synthesize 0% for unprobed profiles!
    if source == "none":
        display_five = None

    reset_in = (five_resets_at - now) if (five_resets_at and five_resets_at > now) else None
    seven_reset_in = (seven_resets_at - now) if (seven_resets_at and seven_resets_at > now) else None
    unprobed = bool(auth.get("logged_in") and display_five is None and seven_pct is None)

    five_reset_text = fmt_countdown(reset_in)
    seven_reset_text = fmt_countdown(seven_reset_in)
    rounded_five = round(display_five, 1) if display_five is not None else None
    rounded_seven = round(seven_pct, 1) if seven_pct is not None else None
    primary_pct = rounded_five if rounded_five is not None else rounded_seven
    primary_window = "5h" if rounded_five is not None else ("7d" if rounded_seven is not None else None)
    primary_reset_text = five_reset_text if rounded_five is not None else (seven_reset_text if rounded_seven is not None else "—")

    login_expires_at = auth.get("login_expires_at")
    login_ended = auth.get("login_ended")
    login_expires_in_sec, login_expires_text = _format_login_expiry(login_expires_at, login_ended, now=now)
    eff_logged_in = bool(auth.get("logged_in")) and not bool(login_ended)
    if auth.get("keychain_checked") and auth.get("has_tokens") is False:
        eff_logged_in = False

    note_parts: list[str] = []
    if not eff_logged_in:
        if login_ended == "time_limit":
            note_parts.append(f"Login reached its time limit — run `fleet accounts login {aid}`")
        else:
            note_parts.append(f"Run `fleet accounts login {aid}` to sign in")
    else:
        max_warn_sec = LOGIN_EXPIRY_WARN_TIERS[0][1]
        if login_expires_in_sec is not None and 0.0 < login_expires_in_sec <= max_warn_sec and login_expires_text:
            note_parts.append(f"Login expires in {login_expires_text} — run `fleet accounts login {aid}`")
        if unprobed:
            note_parts.append("Tap Probe Live Usage (or open `/usage`) for live %")
    if hook_rec.get("note"):
        note_parts.append(str(hook_rec["note"]))
    if scoped_notes:
        note_parts.extend(scoped_notes)
    note = " · ".join(note_parts) if note_parts else None

    resolved_uuid = auth.get("account_uuid")
    if not resolved_uuid and eff_logged_in and acct_uuid:
        oa_em = str((cj.get("oauthAccount") or {}).get("emailAddress") or "").strip().lower()
        st_em = str(auth.get("email") or "").strip().lower()
        if not st_em or not oa_em or oa_em == st_em:
            resolved_uuid = str(acct_uuid).strip()

    res = {
        "id": aid,
        "label": acc.get("label", aid),
        "cli": "claude",
        "enabled": bool(acc.get("enabled", True)),
        "logged_in": eff_logged_in,
        "auth_checked": bool(auth.get("auth_checked")),
        "keychain_checked": bool(auth.get("keychain_checked")),
        "login_expires_at": login_expires_at,
        "login_expires_in_sec": login_expires_in_sec,
        "login_expires_text": login_expires_text,
        "login_ended": login_ended,
        "email": auth.get("email"),
        "account_uuid": resolved_uuid or None,
        "expected_email": acc.get("expected_email"),
        "plan": auth.get("plan") or ("max" if eff_logged_in else None),
        "five_hour_pct": rounded_five,
        "five_hour_resets_at": five_resets_at,
        "five_hour_reset_in_sec": reset_in,
        "five_hour_reset_text": five_reset_text,
        "seven_day_pct": rounded_seven,
        "seven_day_resets_at": seven_resets_at,
        "seven_day_reset_in_sec": seven_reset_in,
        "seven_day_reset_text": seven_reset_text,
        "primary_pct": primary_pct,
        "primary_window": primary_window,
        "primary_reset_text": primary_reset_text,
        "scoped_limits": scoped_limits,
        "scoped_updated_at": scoped_updated_at or None,
        "cached_usage_fetched_at": c_fetched or None,
        "unprobed": unprobed,
        "source": source,
        "updated_at": max(hook_updated, c_fetched, scoped_updated_at) or now,
        "cached_at": now,
        "note": note,
    }
    try:
        write_json_atomic(cache_path, res, mode=0o600)
    except OSError:
        pass
    return res


def _query_codex_app_server(
    timeout_sec: float = 3.5,
    acc: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Read one Codex account's identity + rate limits from a private `codex app-server --stdio`.

    Runs under that account's CODEX_HOME (never the shared launchd daemon), so each account reports
    its own login, plan, windows and credits.
    """
    if not os.path.exists(CODEX_BIN):
        return None, None
    proc = None
    try:
        proc = subprocess.Popen(
            [CODEX_BIN, "app-server", "--stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env=codex_subprocess_env(acc),
        )
        assert proc.stdin and proc.stdout
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "fleet", "version": "0.1.0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "account/read", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "account/rateLimits/read", "params": {}},
        ]
        for r in reqs:
            proc.stdin.write(json.dumps(r) + "\n")
        proc.stdin.flush()

        acct_res = None
        rl_res = None
        deadline = time.time() + timeout_sec
        while time.time() < deadline and (acct_res is None or rl_res is None):
            rem = max(0.05, min(0.25, deadline - time.time()))
            rlist, _, _ = select.select([proc.stdout], [], [], rem)
            if not rlist:
                continue
            line = proc.stdout.readline()
            if not line:
                break
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == 2:
                acct_res = msg.get("result")
                if acct_res is None and isinstance(msg.get("error"), dict):
                    acct_res = {"_error": msg["error"]}
            elif msg.get("id") == 3:
                rl_res = msg.get("result")
                if rl_res is None and isinstance(msg.get("error"), dict):
                    rl_res = {"_error": msg["error"]}
        return acct_res, rl_res
    except Exception:
        return None, None
    finally:
        if proc is not None:
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                proc.terminate()
                proc.wait(timeout=1)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass


# Codex >= 0.17x indexes every rollout under CODEX_HOME/sessions into `state_<N>.sqlite` the first
# time a home starts, holding a `backfill_state` lease while it runs. A short-lived usage probe that is
# killed mid-backfill leaves that lease "running", and every Codex start on the home then waits 30s and
# fails ("timed out waiting for state db backfill") until the lease expires. So a home whose backfill
# isn't complete is never probed with the 3.5s app-server; one background warm-up finishes it instead.
CODEX_WARMUP_MAX_SEC = 900.0
CODEX_WARMUP_RETRY_SEC = 120.0
_CODEX_WARMUPS: dict[str, dict[str, Any]] = {}
_CODEX_WARMUP_LOCK = threading.Lock()


def codex_state_db_backfill_status(home: Path) -> str | None:
    """Return a Codex home's state-DB backfill status ('complete', 'running', 'pending', 'missing'), or None if unknown."""
    try:
        dbs: list[tuple[int, Path]] = []
        for p in Path(home).glob("state_*.sqlite"):
            m = re.fullmatch(r"state_(\d+)\.sqlite", p.name)
            if m:
                dbs.append((int(m.group(1)), p))
    except OSError:
        return None
    if not dbs:
        return "missing"
    db = max(dbs)[1]
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=1.0)
        try:
            row = con.execute("SELECT status FROM backfill_state WHERE id = 1").fetchone()
        finally:
            con.close()
    except sqlite3.Error:
        return None
    if not row:
        return "pending"
    return str(row[0] or "").strip().lower() or None


def _codex_warmup_worker(key: str, acc: dict[str, Any], home: Path) -> None:
    proc = None
    outcome = "unknown"
    try:
        proc = subprocess.Popen(
            [CODEX_BIN, "app-server", "--stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=codex_subprocess_env(acc),
            start_new_session=True,
        )
        deadline = time.time() + CODEX_WARMUP_MAX_SEC
        while time.time() < deadline:
            time.sleep(2.0)
            st = codex_state_db_backfill_status(home)
            if st == "complete":
                outcome = "complete"
                break
            if proc.poll() is not None:
                outcome = f"exited:{proc.returncode}:{st}"
                break
        else:
            outcome = "timeout"
    except Exception as exc:
        outcome = f"error:{exc}"
    finally:
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()  # EOF lets app-server shut down cleanly
                proc.wait(timeout=15)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
        with _CODEX_WARMUP_LOCK:
            _CODEX_WARMUPS[key] = {"running": False, "finished_at": time.time(), "outcome": outcome}


def _codex_state_db_ready(acc: dict[str, Any]) -> tuple[bool, str | None]:
    """Return (ready, status). Not ready starts (once) a background warm-up that completes the backfill."""
    home = codex_home_for_account(acc)
    if not home.is_dir():
        return True, None
    st = codex_state_db_backfill_status(home)
    if st is None or st == "complete":
        return True, st
    key = os.path.realpath(str(home))
    now = time.time()
    with _CODEX_WARMUP_LOCK:
        w = _CODEX_WARMUPS.get(key) or {}
        if w.get("running"):
            return False, st
        finished_at = float(w.get("finished_at") or 0.0)
        if finished_at and st == "missing" and now - finished_at < 600:
            # A warm-up ran and this Codex build still keeps no state DB: nothing to protect, probe normally.
            return True, st
        if finished_at and now - finished_at < CODEX_WARMUP_RETRY_SEC:
            return False, st
        if not os.path.exists(CODEX_BIN):
            return True, st
        _CODEX_WARMUPS[key] = {"running": True, "started_at": now}
    threading.Thread(
        target=_codex_warmup_worker,
        args=(key, dict(acc), home),
        name=f"codex-warmup-{acc.get('id')}",
        daemon=True,
    ).start()
    return False, st


def _codex_cache_path(account_id: str) -> Path:
    # `codex` keeps its historical `codex-cache.json`; other Codex accounts get `<id>-cache.json`.
    return _usage_dir() / f"{account_id}-cache.json"


def _codex_usage(acc: dict[str, Any], force_refresh: bool = False) -> dict[str, Any]:
    ensure_dirs()
    cache_path = _codex_cache_path(str(acc["id"]))
    now = time.time()
    cached = read_json(cache_path)
    # Only trust a cache row written for THIS account (pre-multi-account writers shared codex-cache.json).
    if (
        not force_refresh
        and isinstance(cached, dict)
        and cached.get("id") == acc["id"]
        and now - cached.get("updated_at", 0) < 30
    ):
        out = dict(cached)
        for pfx in ("five_hour", "seven_day"):
            ra = out.get(f"{pfx}_resets_at")
            sec = (ra - now) if (ra and ra > now) else None
            out[f"{pfx}_reset_in_sec"] = sec
            if sec is not None:
                out[f"{pfx}_reset_text"] = fmt_countdown(sec)
        return out

    state_db_warming = False
    if _usage_probes_disabled():
        acct_res, rl_res = None, None
    else:
        ready, _st = _codex_state_db_ready(acc)
        if ready:
            acct_res, rl_res = _query_codex_app_server(acc=acc)
        else:
            state_db_warming = True
            acct_res, rl_res = None, None
    rl_err_msg = ""
    if isinstance(rl_res, dict) and isinstance(rl_res.get("_error"), dict):
        rl_err_msg = str(rl_res["_error"].get("message") or "")
    has_rl = isinstance(rl_res, dict) and "_error" not in rl_res

    acct_requires_auth = bool(
        isinstance(acct_res, dict)
        and acct_res.get("requiresOpenaiAuth")
        and not isinstance(acct_res.get("account"), dict)
    )
    err_low = rl_err_msg.lower()
    rl_auth_error = bool(
        rl_err_msg
        and any(
            tok in err_low
            for tok in (
                "token_expired",
                "401 unauthorized",
                "refresh token",
                "sign in again",
                "authentication token is expired",
            )
        )
    )
    auth_expired = acct_requires_auth or rl_auth_error

    email = None
    account_uuid = None
    plan = None
    logged_in = False
    if isinstance(acct_res, dict) and isinstance(acct_res.get("account"), dict):
        a = acct_res["account"]
        email = a.get("email")
        raw_uid = a.get("accountId") or a.get("account_id") or a.get("id") or a.get("userId")
        account_uuid = str(raw_uid).strip() if raw_uid else None
        plan = a.get("planType")
        logged_in = True
    elif auth_expired:
        logged_in = False
    else:
        logged_in = bool(_auth_cache_check(acc, force_refresh=force_refresh).get("logged_in"))

    five_pct = None
    five_resets_at = None
    seven_pct = None
    seven_resets_at = None
    credits_bal = None

    if has_rl:
        buckets = rl_res.get("rateLimitsByLimitId") or {}
        snap = buckets.get("codex") or rl_res.get("rateLimits") or {}
        plan = snap.get("planType") or plan
        cr = snap.get("credits") or {}
        if cr.get("balance") is not None:
            try:
                credits_bal = round(float(cr["balance"]), 2)
            except (ValueError, TypeError):
                pass
        for key in ("primary", "secondary"):
            w = snap.get(key)
            if not isinstance(w, dict):
                continue
            mins = w.get("windowDurationMins") or 0
            pct = w.get("usedPercent")
            ra = w.get("resetsAt")
            if mins and mins <= 360:
                five_pct = float(pct) if pct is not None else None
                five_resets_at = float(ra) if ra else None
            else:
                seven_pct = float(pct) if pct is not None else None
                seven_resets_at = float(ra) if ra else None

    five_in = (five_resets_at - now) if (five_resets_at and five_resets_at > now) else None
    seven_in = (seven_resets_at - now) if (seven_resets_at and seven_resets_at > now) else None
    auth_error = "token_expired" if auth_expired else None
    note = None
    if auth_expired:
        if is_default_codex_home(codex_home_for_account(acc)):
            note = "Codex auth expired/revoked — run `codex logout && codex login` to sign in again"
        else:
            note = f"Codex auth expired/revoked — run `fleet accounts login {acc['id']}` to sign in again"
    elif state_db_warming:
        note = "Codex is indexing this account's sessions (first start); usage appears when it finishes"
    elif plan == "pro" and five_pct is None and seven_pct is not None:
        note = f"Pro (no 5h cap; credits {credits_bal})" if credits_bal is not None else "Pro (weekly window)"

    rounded_five = round(five_pct, 1) if five_pct is not None else None
    rounded_seven = round(seven_pct, 1) if seven_pct is not None else None
    five_reset_text = fmt_countdown(five_in) if five_in else ("No 5h cap" if plan == "pro" else "—")
    seven_reset_text = fmt_countdown(seven_in)
    primary_pct = rounded_five if rounded_five is not None else rounded_seven
    primary_window = "5h" if rounded_five is not None else ("7d" if rounded_seven is not None else None)
    primary_reset_text = five_reset_text if rounded_five is not None else (seven_reset_text if rounded_seven is not None else "—")

    out = {
        "id": acc["id"],
        "label": acc.get("label", acc["id"]),
        "cli": "codex",
        "enabled": bool(acc.get("enabled", True)),
        "logged_in": logged_in,
        "auth_error": auth_error,
        "email": email,
        "account_uuid": account_uuid,
        "expected_email": acc.get("expected_email"),
        "plan": plan,
        "five_hour_pct": rounded_five,
        "five_hour_resets_at": five_resets_at,
        "five_hour_reset_in_sec": five_in,
        "five_hour_reset_text": five_reset_text,
        "seven_day_pct": rounded_seven,
        "seven_day_resets_at": seven_resets_at,
        "seven_day_reset_in_sec": seven_in,
        "seven_day_reset_text": seven_reset_text,
        "primary_pct": primary_pct,
        "primary_window": primary_window,
        "primary_reset_text": primary_reset_text,
        "scoped_limits": [],
        "unprobed": False,
        "credits_balance": credits_bal,
        "source": "app-server" if has_rl else ("auth-expired" if auth_expired else ("warming" if state_db_warming else "fallback")),
        "updated_at": now,
        "note": note,
    }
    write_json_atomic(cache_path, out, mode=0o600)
    return out


def _parse_iso_ts(raw: str | None) -> float | None:
    """Parse an ISO-8601 timestamp (including trailing `Z`) into epoch seconds."""
    if not raw:
        return None
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _shorten_agy_group(name: str) -> str:
    low = (name or "").lower()
    if "claude" in low and "gpt" in low:
        return "Claude & GPT"
    if "gemini" in low:
        return "Gemini"
    return (name or "Models").replace(" models", "").replace(" Models", "").strip() or "Models"


def _parse_agy_usage_json(raw_stdout: str, now: float | None = None) -> dict[str, Any] | None:
    """Parse `agy -p '/usage' --output-format json` into used-% windows and scoped limits."""
    txt = (raw_stdout or "").strip()
    start, end = txt.find("{"), txt.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        payload = json.loads(txt[start : end + 1])
    except ValueError:
        return None
    data = ((payload.get("command") or {}).get("data")) or {}
    groups = data.get("groups")
    if not isinstance(groups, list) or not groups:
        return None

    ts_now = now if now is not None else time.time()
    primary_idx = next(
        (i for i, g in enumerate(groups) if isinstance(g, dict) and "gemini" in str(g.get("name") or "").lower()),
        0,
    )

    five_pct: float | None = None
    five_resets_at: float | None = None
    seven_pct: float | None = None
    seven_resets_at: float | None = None
    five_label = "Gemini 5h"
    seven_label = "Gemini Weekly"
    scoped_limits: list[dict[str, Any]] = []
    found_any = False

    for idx, grp in enumerate(groups):
        if not isinstance(grp, dict):
            continue
        gname = str(grp.get("name") or "Models")
        gshort = _shorten_agy_group(gname)
        for b in grp.get("buckets") or []:
            if not isinstance(b, dict):
                continue
            rem = b.get("remaining_fraction")
            if rem is None:
                continue
            try:
                used_pct = round(max(0.0, min(100.0, (1.0 - float(rem)) * 100.0)), 1)
            except (TypeError, ValueError):
                continue
            found_any = True
            win = str(b.get("window") or "").lower()
            reset_ts = _parse_iso_ts(b.get("reset_time"))
            reset_in = (reset_ts - ts_now) if (reset_ts and reset_ts > ts_now) else None
            if idx == primary_idx and win == "5h" and five_pct is None:
                five_pct = used_pct
                five_resets_at = reset_ts
                five_label = f"{gshort} 5h"
            elif idx == primary_idx and win in ("weekly", "7d", "week") and seven_pct is None:
                seven_pct = used_pct
                seven_resets_at = reset_ts
                seven_label = f"{gshort} Weekly"
            else:
                win_label = "5h" if win == "5h" else ("Weekly" if "week" in win else (win or "Limit"))
                scoped_limits.append(
                    {
                        "name": f"{gshort} · {win_label}",
                        "percent": used_pct,
                        "resets_at": reset_ts,
                        "reset_text": fmt_countdown(reset_in),
                    }
                )

    if not found_any:
        return None
    return {
        "five_hour_pct": five_pct,
        "five_hour_resets_at": five_resets_at,
        "five_hour_label": five_label,
        "seven_day_pct": seven_pct,
        "seven_day_resets_at": seven_resets_at,
        "seven_day_label": seven_label,
        "scoped_limits": scoped_limits,
        "updated_at": ts_now,
    }


def _query_agy_usage(timeout_sec: float = 10.0, acc: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """Query structured quota percentages from `agy -p /usage --output-format json`."""
    if not os.path.exists(AGY_BIN):
        return None
    env = dict(os.environ)
    for k in (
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
        env.pop(k, None)
    env = agy_subprocess_env(acc, base=env)
    try:
        r = subprocess.run(
            [AGY_BIN, "-p", "/usage", "--output-format", "json"],
            capture_output=True,
            text=True,
            cwd="/tmp",
            env=env,
            timeout=timeout_sec,
        )
        if r.returncode != 0 and not r.stdout.strip():
            return None
        return _parse_agy_usage_json(r.stdout)
    except Exception:
        return None


def _count_agy_recent_conversations(now: float, acc: dict[str, Any] | None = None) -> tuple[int, int]:
    recent_5h = 0
    recent_7d = 0
    roots = [agy_dir_for_account(acc) / "conversations"]
    if not agy_uses_file_tokens(acc):
        roots.append(real_home() / ".gemini" / "antigravity" / "conversations")  # the Antigravity app's own
    for root in roots:
        if not root.is_dir():
            continue
        try:
            for p in root.iterdir():
                try:
                    age = now - p.stat().st_mtime
                except OSError:
                    continue
                if age <= 5 * 3600:
                    recent_5h += 1
                if age <= 7 * 86400:
                    recent_7d += 1
        except OSError:
            pass
    return recent_5h, recent_7d


def _refresh_agy_countdowns(out: dict[str, Any], now: float) -> dict[str, Any]:
    """Recompute human countdown strings cleanly from cached reset timestamps."""
    for pfx in ("five_hour", "seven_day"):
        ra = out.get(f"{pfx}_resets_at")
        sec = (float(ra) - now) if (ra and float(ra) > now) else None
        out[f"{pfx}_reset_in_sec"] = sec
        out[f"{pfx}_reset_text"] = fmt_countdown(sec)
    refreshed_scoped = []
    for item in out.get("scoped_limits") or []:
        if not isinstance(item, dict):
            continue
        copy_item = dict(item)
        ra = copy_item.get("resets_at")
        sec = (float(ra) - now) if (ra and float(ra) > now) else None
        copy_item["reset_text"] = fmt_countdown(sec)
        refreshed_scoped.append(copy_item)
    out["scoped_limits"] = refreshed_scoped
    p5 = out.get("five_hour_pct")
    p7 = out.get("seven_day_pct")
    out["primary_pct"] = p5 if p5 is not None else p7
    out["primary_window"] = "5h" if p5 is not None else ("7d" if p7 is not None else None)
    out["primary_reset_text"] = (
        out.get("five_hour_reset_text", "—")
        if p5 is not None
        else (out.get("seven_day_reset_text", "—") if p7 is not None else "—")
    )
    return out


def _usage_probes_disabled() -> bool:
    """True when live CLI usage probes are explicitly disabled via env or settings.json."""
    if os.environ.get("FLEET_DISABLE_USAGE_PROBES") == "1" or os.environ.get("FLEET_ISOLATED") == "1":
        return True
    try:
        return bool(load_settings().get("disable_usage_probes", False))
    except Exception:
        return False


def _agy_usage(acc: dict[str, Any], force_refresh: bool = False) -> dict[str, Any]:
    ensure_dirs()
    now = time.time()
    # `agy` keeps its historical `agy-cache.json` / `agy.json`; other agy accounts get `<id>-cache.json` / `<id>.json`.
    cache_path = _usage_dir() / f"{acc['id']}-cache.json"
    cached = read_json(cache_path)
    if isinstance(cached, dict) and cached.get("id") not in (None, acc["id"]):
        cached = None
    if (
        not force_refresh
        and isinstance(cached, dict)
        and now - float(cached.get("updated_at") or 0) < (60 if (cached.get("five_hour_pct") is not None or cached.get("seven_day_pct") is not None) else 120)
    ):
        return _refresh_agy_countdowns(dict(cached), now)

    auth = _auth_cache_check(acc, force_refresh=force_refresh)
    rec = read_json(_usage_dir() / f"{acc['id']}.json", {}) or {}
    recent_5h, recent_7d = _count_agy_recent_conversations(now, acc)

    # NEVER run `agy -p /usage` when signed out or probes disabled: `agy -p` opens a Safari OAuth tab!
    if _usage_probes_disabled() or not auth.get("logged_in"):
        live = None
    else:
        live = _query_agy_usage(acc=acc)
    source = "agy-cli"
    if live is None and isinstance(cached, dict) and (cached.get("five_hour_pct") is not None or cached.get("seven_day_pct") is not None):
        out = dict(cached)
        out["logged_in"] = bool(auth.get("logged_in"))
        out["activity_5h"] = recent_5h
        out["activity_7d"] = recent_7d
        out["source"] = "agy-cache-stale"
        out["updated_at"] = now
        try:
            write_json_atomic(cache_path, out, mode=0o600)
        except OSError:
            pass
        return _refresh_agy_countdowns(out, now)

    if live is not None:
        five_pct = live.get("five_hour_pct")
        five_resets_at = live.get("five_hour_resets_at")
        five_label = live.get("five_hour_label") or "Gemini 5h"
        seven_pct = live.get("seven_day_pct")
        seven_resets_at = live.get("seven_day_resets_at")
        seven_label = live.get("seven_day_label") or "Gemini Weekly"
        scoped_limits = live.get("scoped_limits") or []
    else:
        # Never trust stale regex-scraped five_hour_pct from agy.json; show unprobed rather than fake 0%
        five_pct = None
        five_resets_at = None
        five_label = "Gemini 5h"
        seven_pct = None
        seven_resets_at = None
        seven_label = "Gemini Weekly"
        scoped_limits = []
        source = "local-activity"

    credits = rec.get("ai_credits")
    five_in = (float(five_resets_at) - now) if (five_resets_at and float(five_resets_at) > now) else None
    seven_in = (float(seven_resets_at) - now) if (seven_resets_at and float(seven_resets_at) > now) else None

    note_parts = []
    if credits is not None:
        note_parts.append(f"AI Credits: {credits}")
    note_parts.append(f"{recent_5h} convs/5h · {recent_7d} convs/7d")
    if _usage_probes_disabled():
        note_parts.append("Usage probes disabled")
    elif not auth.get("logged_in"):
        if agy_uses_file_tokens(acc):
            note_parts.append(f"Run `fleet accounts login {acc['id']}` to sign in")
        else:
            note_parts.append("Run `agy` to sign in before live /usage probes")
    elif five_pct is None and seven_pct is None:
        note_parts.append("Tap Probe /usage for live %")

    rounded_five = round(float(five_pct), 1) if five_pct is not None else None
    rounded_seven = round(float(seven_pct), 1) if seven_pct is not None else None
    five_reset_text = fmt_countdown(five_in)
    seven_reset_text = fmt_countdown(seven_in)
    primary_pct = rounded_five if rounded_five is not None else rounded_seven
    primary_window = "5h" if rounded_five is not None else ("7d" if rounded_seven is not None else None)
    primary_reset_text = (
        five_reset_text if rounded_five is not None else (seven_reset_text if rounded_seven is not None else "—")
    )

    out = {
        "id": acc["id"],
        "label": acc.get("label") or acc["id"],
        "cli": "agy",
        "enabled": bool(acc.get("enabled", True)),
        "logged_in": bool(auth.get("logged_in")) or live is not None,
        "email": auth.get("email"),
        "expected_email": acc.get("expected_email"),
        "plan": auth.get("plan") or ("20x" if (auth.get("logged_in") or live is not None) else None),
        "five_hour_pct": rounded_five,
        "five_hour_resets_at": five_resets_at,
        "five_hour_reset_in_sec": five_in,
        "five_hour_reset_text": five_reset_text,
        "five_hour_label": five_label,
        "seven_day_pct": rounded_seven,
        "seven_day_resets_at": seven_resets_at,
        "seven_day_reset_in_sec": seven_in,
        "seven_day_reset_text": seven_reset_text,
        "seven_day_label": seven_label,
        "primary_pct": primary_pct,
        "primary_window": primary_window,
        "primary_reset_text": primary_reset_text,
        "scoped_limits": scoped_limits,
        "unprobed": five_pct is None and seven_pct is None,
        "ai_credits": credits,
        "activity_5h": recent_5h,
        "activity_7d": recent_7d,
        "source": source,
        "updated_at": now,
        "note": " · ".join(note_parts),
    }
    try:
        write_json_atomic(cache_path, out, mode=0o600)
    except OSError:
        pass
    return out


def _parse_gpu_status(raw: str | None) -> dict[str, Any]:
    """Parse `gpu.py status` human output into a compact, mobile-friendly structure."""
    txt = (raw or "").strip()
    out: dict[str, Any] = {
        "available": bool(txt and txt.lower() != "unavailable"),
        "updated": None,
        "order": [],
        "hold": None,
        "holder": None,
        "running": [],
        "warnings": [],
        "modal": {"on": False, "max": 0, "running": [], "waiting": []},
        "parallel": {"max": 0, "running": [], "waiting": []},
        "queue": [],
    }
    if not out["available"]:
        return out

    lines = txt.splitlines()
    section: str | None = None
    for line in lines:
        s = line.strip()
        if not s:
            continue
        if s.startswith("GPU queue"):
            m = re.match(r"GPU queue(?:\s*\([^)]*\))?,\s*(\d{1,2}:\d{2}:\d{2})", s)
            if m:
                out["updated"] = m.group(1)
            om = re.search(r"\(order:\s*([^;\n)]+)", s)
            if om:
                ord_str = om.group(1).strip()
                if ord_str and ord_str.lower() != "unset":
                    out["order"] = [p.strip() for p in ord_str.split(">") if p.strip()]
            section = None
            continue

        if s.startswith("ON HOLD"):
            section = None
            hm = re.match(r"ON HOLD since (.+?):\s+(.+?)(?:\s*\(nothing new starts.*)?$", s)
            out["hold"] = {
                "since": hm.group(1).strip() if hm else "",
                "reason": hm.group(2).strip() if hm else s,
            }
            continue

        if s.startswith("HOLDS"):
            if "nobody" in s.lower():
                out["holder"] = None
                section = None
            else:
                hm = re.match(
                    r"HOLDS\s+(\S+?):(\S+)\s+\(([^)]+)\)\s+for\s+(.+?)(?:,\s*est\s+([^\n]+))?$",
                    s,
                )
                if hm:
                    out["holder"] = {
                        "who": hm.group(1),
                        "label": hm.group(2),
                        "kind": hm.group(3),
                        "elapsed": hm.group(4).strip(),
                        "est": hm.group(5).strip() if hm.group(5) else None,
                    }
                else:
                    out["holder"] = {"who": "", "label": s[5:].strip(), "kind": "", "elapsed": "", "est": None}
                section = "holder"
            continue

        if s.startswith("OUTSIDE THE QUEUE") or s.startswith("BACKGROUND CHROME"):
            out["warnings"].append(s)
            section = None
            continue

        if s.startswith("RUNNING"):
            section = "running"
            continue

        if s.startswith("OVERFLOW "):
            section = None
            continue

        if s.startswith("MODAL "):
            mm = re.match(r"MODAL\s+(on|off)\s+\(max\s+(\d+)\s+at a time\)", s)
            if mm:
                out["modal"]["on"] = mm.group(1) == "on"
                out["modal"]["max"] = int(mm.group(2))
            section = "modal"
            continue

        if s.startswith("PARALLEL LANE"):
            pm = re.match(r"PARALLEL LANE.*max\s+(\d+)\s+at a time", s)
            if pm:
                out["parallel"]["max"] = int(pm.group(1))
            section = "parallel_run"
            continue

        if s.startswith("PARALLEL LINE"):
            section = "parallel_wait"
            continue

        if s == "queue empty":
            section = None
            continue

        qm = re.match(
            r"(\d+)\.\s+(\S+?):(\S+)\s+\(([^,)]+)(?:,\s*est\s+([^)]+))?\)\s+waiting\s+(.+)$",
            s,
        )
        if qm:
            section = None
            out["queue"].append(
                {
                    "pos": int(qm.group(1)),
                    "who": qm.group(2),
                    "label": qm.group(3),
                    "kind": qm.group(4).strip(),
                    "est": qm.group(5).strip() if qm.group(5) else None,
                    "waiting": qm.group(6).strip(),
                }
            )
            continue

        # Indented child rows inside Running, Modal or Parallel sections
        if section == "running":
            rm = re.match(r"^([^\s:]+):(.+?)(?:\s+\(([^)]+)\)\s+for\s+(.+))?$", s)
            if rm:
                out["running"].append(
                    {
                        "who": rm.group(1).strip(),
                        "label": rm.group(2).strip(),
                        "kind": (rm.group(3) or "").strip(),
                        "detail": s,
                    }
                )
            else:
                out["running"].append({"who": "", "label": s, "kind": "", "detail": s})
        elif section == "modal":
            if s.startswith("waiting for a slot:"):
                sub = s.split(":", 1)[1].strip()
                out["modal"]["waiting"].append(sub)
            else:
                out["modal"]["running"].append(s)
        elif section == "parallel_run":
            out["parallel"]["running"].append(s)
        elif section == "parallel_wait":
            out["parallel"]["waiting"].append(re.sub(r"^\d+\.\s*", "", s))
        elif section == "holder":
            # Command line detail right beneath HOLDS
            if isinstance(out["holder"], dict) and not out["holder"].get("cmd"):
                out["holder"]["cmd"] = s
            section = None

    return out


def collect_system_health() -> dict[str, Any]:
    """Return disk space, caffeinate status, Tailscale IP, and GPU queue summary."""
    ensure_dirs()
    st = os.statvfs("/")
    free_gb = round((st.f_bavail * st.f_frsize) / (1024**3), 1)
    total_gb = round((st.f_blocks * st.f_frsize) / (1024**3), 1)

    if os.environ.get("FLEET_ISOLATED") == "1":
        return {
            "disk_free_gb": free_gb,
            "disk_total_gb": total_gb,
            "caffeinate_running": False,
            "tailscale_ip": None,
            "tailscale_dns": None,
            "tailscale_owner_login": None,
            "tailscale_https_capable": False,
            "tailscale_https_active": False,
            "gpu_status": "isolated",
            "gpu": _parse_gpu_status(None),
        }

    caffeinate_on = False
    try:
        r = subprocess.run(["pgrep", "-x", "caffeinate"], capture_output=True, timeout=1.5)
        caffeinate_on = r.returncode == 0
    except Exception:
        pass

    ts_cache_path = _usage_dir() / "sys-cache.json"
    now = time.time()
    ts_cache = read_json(ts_cache_path, {}) or {}
    from .nodes import is_tailscale_ipv4

    raw_cached_ip = str(ts_cache.get("tailscale_ip") or "").strip()
    tailscale_ip = raw_cached_ip if is_tailscale_ipv4(raw_cached_ip) else None
    tailscale_dns = ts_cache.get("tailscale_dns") if tailscale_ip else None
    tailscale_owner_login = ts_cache.get("tailscale_owner_login")
    tailscale_https_capable = bool(ts_cache.get("tailscale_https_capable", False)) if tailscale_ip else False
    tailscale_https_active = bool(ts_cache.get("tailscale_https_active", False)) if tailscale_ip else False
    gpu_text = ts_cache.get("gpu_text")

    if not tailscale_ip or not tailscale_dns or not tailscale_owner_login or now - ts_cache.get("ts_at", 0) > 60:
        if os.path.exists(TAILSCALE_BIN):
            ts_cli_env = {**os.environ, "TAILSCALE_BE_CLI": "1"}
            st_j: dict[str, Any] | None = None
            try:
                from .security import tailscale_localapi_get

                la_st = tailscale_localapi_get("/localapi/v0/status", timeout=1.5)
                if isinstance(la_st, dict):
                    st_j = la_st
            except Exception:
                st_j = None

            if st_j is None:
                try:
                    r = subprocess.run(
                        [TAILSCALE_BIN, "status", "--json"],
                        capture_output=True,
                        text=True,
                        timeout=2.0,
                        env=ts_cli_env,
                    )
                    if r.returncode == 0 and r.stdout.strip():
                        parsed = json.loads(r.stdout)
                        if isinstance(parsed, dict):
                            st_j = parsed
                except Exception:
                    st_j = None

            if isinstance(st_j, dict):
                backend_state = str(st_j.get("BackendState") or "").strip()
                if backend_state and backend_state != "Running":
                    tailscale_ip = None
                    tailscale_dns = None
                    tailscale_https_capable = False
                else:
                    self_node = st_j.get("Self") or {}
                    ips = [str(ip).strip() for ip in (self_node.get("TailscaleIPs") or []) if is_tailscale_ipv4(str(ip))]
                    tailscale_ip = ips[0] if ips else None
                    dns_raw = str(self_node.get("DNSName") or "").strip().rstrip(".")
                    if dns_raw and tailscale_ip:
                        tailscale_dns = dns_raw
                    uid = str(self_node.get("UserID") or "")
                    uinfo = (st_j.get("User") or {}).get(uid) or {}
                    login_raw = str(uinfo.get("LoginName") or "").strip().lower()
                    if login_raw:
                        tailscale_owner_login = login_raw
                        save_tailscale_owner_login(login_raw)
                    cert_domains = st_j.get("CertDomains") or []
                    tailscale_https_capable = bool(cert_domains) if tailscale_ip else False
            elif not tailscale_ip:
                try:
                    r = subprocess.run(
                        [TAILSCALE_BIN, "ip", "-4"],
                        capture_output=True,
                        text=True,
                        timeout=2.0,
                        env=ts_cli_env,
                    )
                    if r.returncode == 0 and r.stdout.strip():
                        cand = r.stdout.strip().splitlines()[0].strip()
                        if is_tailscale_ipv4(cand):
                            tailscale_ip = cand
                except Exception:
                    pass
        ts_cache["tailscale_ip"] = tailscale_ip
        ts_cache["tailscale_dns"] = tailscale_dns
        ts_cache["tailscale_owner_login"] = tailscale_owner_login
        ts_cache["tailscale_https_capable"] = tailscale_https_capable
        ts_cache["ts_at"] = now if tailscale_ip else 0

    if now - ts_cache.get("serve_at", 0) > 15:
        probed_https: bool | None = None
        if tailscale_dns:
            try:
                from .security import tailscale_localapi_get

                scfg = tailscale_localapi_get("/localapi/v0/serve-config", timeout=1.5)
                if isinstance(scfg, dict):
                    web_cfg = scfg.get("Web") or {}
                    probed_https = any(str(k).startswith(f"{tailscale_dns}:") for k in web_cfg.keys())
            except Exception:
                probed_https = None
            if probed_https is None and os.path.exists(TAILSCALE_BIN):
                try:
                    rs = subprocess.run(
                        [TAILSCALE_BIN, "serve", "status", "--json"],
                        capture_output=True,
                        text=True,
                        timeout=4.0,
                        env={**os.environ, "TAILSCALE_BE_CLI": "1"},
                    )
                    if rs.returncode == 0 and rs.stdout.strip():
                        sj = json.loads(rs.stdout) or {}
                        web_cfg = sj.get("Web") or {}
                        probed_https = any(
                            str(k).startswith(f"{tailscale_dns}:") for k in web_cfg.keys()
                        )
                except Exception:
                    probed_https = None
        # Never wipe a previously verified `True` down to `False` when Tailscale CLI/LocalAPI times out under load.
        if probed_https is not None:
            tailscale_https_active = probed_https
            ts_cache["tailscale_https_active"] = tailscale_https_active
        ts_cache["serve_at"] = now

    if now - ts_cache.get("gpu_at", 0) > 15:
        if GPU_PY.exists():
            try:
                r = subprocess.run(["python3", str(GPU_PY), "status"], capture_output=True, text=True, timeout=3)
                if r.returncode == 0:
                    gpu_text = r.stdout.strip()
            except Exception:
                pass
        ts_cache["gpu_text"] = gpu_text
        ts_cache["gpu_at"] = now

    write_json_atomic(ts_cache_path, ts_cache, mode=0o600)

    return {
        "disk_free_gb": free_gb,
        "disk_total_gb": total_gb,
        "caffeinate_running": caffeinate_on,
        "tailscale_ip": tailscale_ip,
        "tailscale_dns": tailscale_dns,
        "tailscale_owner_login": tailscale_owner_login,
        "tailscale_https_capable": tailscale_https_capable,
        "tailscale_https_active": tailscale_https_active,
        "gpu_status": gpu_text or "unavailable",
        "gpu": _parse_gpu_status(gpu_text),
    }


def _norm_email(value: Any) -> str | None:
    s = str(value or "").strip().lower()
    return s if (s and "@" in s) else None


def _norm_uuid(value: Any) -> str | None:
    s = str(value or "").strip().lower()
    return s or None


def evaluate_account_identities(accounts: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect duplicate accounts across enabled slots of one CLI and mismatches vs expected_email.

    Pure function (zero subprocess/network calls). Never embeds raw emails in alert messages.
    """
    enabled_authed: list[dict[str, Any]] = [
        a
        for a in (accounts or [])
        if isinstance(a, dict)
        and a.get("id")
        and a.get("enabled", True) is not False
        and bool(a.get("logged_in"))
    ]

    # Group by CLI so cross-CLI sharing (e.g. claude-2 and codex using the same email) never alerts.
    by_cli: dict[str, list[dict[str, Any]]] = {}
    for a in enabled_authed:
        cli = str(a.get("cli") or "").strip().lower() or "unknown"
        by_cli.setdefault(cli, []).append(a)

    alerts: list[dict[str, Any]] = []
    groups: list[dict[str, Any]] = []
    slot_pool: dict[str, dict[str, Any]] = {}
    slot_alerts: dict[str, list[dict[str, Any]]] = {}

    for cli, members in by_cli.items():
        n = len(members)
        parent = list(range(n))

        def _find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def _union(i: int, j: int) -> None:
            ri, rj = _find(i), _find(j)
            if ri != rj:
                if ri < rj:
                    parent[rj] = ri
                else:
                    parent[ri] = rj

        emails = [_norm_email(m.get("email")) for m in members]
        uuids = [_norm_uuid(m.get("account_uuid") or m.get("accountUuid")) for m in members]

        for i in range(n):
            for j in range(i + 1, n):
                if (emails[i] and emails[j] and emails[i] == emails[j]) or (
                    uuids[i] and uuids[j] and uuids[i] == uuids[j]
                ):
                    _union(i, j)

        comp_indices: dict[int, list[int]] = {}
        for i in range(n):
            comp_indices.setdefault(_find(i), []).append(i)

        for idxs in comp_indices.values():
            comp_members = [members[i] for i in idxs]
            slot_ids = [str(m["id"]) for m in comp_members]
            # Pick canonical slot: prefer the slot whose email matches its expected_email, else first configured.
            canonical = slot_ids[0]
            for m in comp_members:
                em_m = _norm_email(m.get("email"))
                exp_m = _norm_email(m.get("expected_email"))
                if em_m and exp_m and em_m == exp_m:
                    canonical = str(m["id"])
                    break

            is_dup = len(slot_ids) >= 2
            comp_email = next((emails[i] for i in idxs if emails[i]), None)
            grp = {
                "cli": cli,
                "pool_id": canonical,
                "canonical": canonical,
                "accounts": list(slot_ids),
                "duplicate": is_dup,
                "email_masked": mask_email(comp_email) if comp_email else None,
            }
            groups.append(grp)
            for sid in slot_ids:
                slot_pool[sid] = {
                    "pool_id": canonical,
                    "pool_members": list(slot_ids),
                    "shared_pool_with": [other for other in slot_ids if other != sid],
                    "pool_canonical": sid == canonical,
                    "pool_secondary": is_dup and sid != canonical,
                }

            if is_dup:
                others_text = ", ".join(slot_ids[1:])
                msg = f"{slot_ids[0]} is signed into the same account as {others_text}"
                al = {
                    "id": f"duplicate:{cli}:{','.join(sorted(slot_ids))}",
                    "kind": "duplicate_account",
                    "cli": cli,
                    "account": slot_ids[0],
                    "accounts": list(slot_ids),
                    "message": msg,
                    "email_masked": mask_email(comp_email) if comp_email else None,
                }
                alerts.append(al)
                for sid in slot_ids:
                    slot_alerts.setdefault(sid, []).append(al)

    # Check expected_email mismatches on every enabled, logged-in slot.
    for a in enabled_authed:
        sid = str(a["id"])
        cli = str(a.get("cli") or "").strip().lower() or "unknown"
        expected = _norm_email(a.get("expected_email"))
        actual = _norm_email(a.get("email"))
        if expected and actual and actual != expected:
            msg = f"{sid} is signed into a different account than expected"
            al = {
                "id": f"mismatch:{cli}:{sid}",
                "kind": "unexpected_account",
                "cli": cli,
                "account": sid,
                "accounts": [sid],
                "message": msg,
                "email_masked": mask_email(actual),
                "expected_email_masked": mask_email(expected),
            }
            alerts.append(al)
            slot_alerts.setdefault(sid, []).append(al)

    return {
        "alerts": alerts,
        "groups": groups,
        "slot_pool": slot_pool,
        "slot_alerts": slot_alerts,
    }


def _merge_pool_meters(members: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine meters across slots backed by the same account into one shared reading."""
    five_vals: list[tuple[float, dict[str, Any]]] = []
    seven_vals: list[tuple[float, dict[str, Any]]] = []
    scoped_merged: dict[str, dict[str, Any]] = {}
    any_rate_limited = False
    any_probed = False

    for m in members:
        if m.get("rate_limited"):
            any_rate_limited = True
        p5 = m.get("five_hour_pct")
        if isinstance(p5, (int, float)):
            five_vals.append((float(p5), m))
            any_probed = True
        p7 = m.get("seven_day_pct")
        if isinstance(p7, (int, float)):
            seven_vals.append((float(p7), m))
            any_probed = True
        for sc in m.get("scoped_limits") or []:
            if not isinstance(sc, dict):
                continue
            sname = str(sc.get("name") or "").strip()
            spct = sc.get("percent")
            if not sname or not isinstance(spct, (int, float)):
                continue
            key = sname.lower()
            prev = scoped_merged.get(key)
            if prev is None or float(spct) > float(prev["percent"]):
                scoped_merged[key] = dict(sc)

    five_pct = None
    five_resets_at = None
    five_reset_in = None
    five_reset_text = "—"
    if five_vals:
        best_p5, src5 = max(five_vals, key=lambda pair: (pair[0], float(pair[1].get("updated_at") or 0.0)))
        five_pct = round(best_p5, 1)
        five_resets_at = src5.get("five_hour_resets_at")
        five_reset_in = src5.get("five_hour_reset_in_sec")
        five_reset_text = src5.get("five_hour_reset_text") or "—"

    seven_pct = None
    seven_resets_at = None
    seven_reset_in = None
    seven_reset_text = "—"
    if seven_vals:
        best_p7, src7 = max(seven_vals, key=lambda pair: (pair[0], float(pair[1].get("updated_at") or 0.0)))
        seven_pct = round(best_p7, 1)
        seven_resets_at = src7.get("seven_day_resets_at")
        seven_reset_in = src7.get("seven_day_reset_in_sec")
        seven_reset_text = src7.get("seven_day_reset_text") or "—"

    primary_pct = five_pct if five_pct is not None else seven_pct
    primary_window = "5h" if five_pct is not None else ("7d" if seven_pct is not None else None)
    primary_reset_text = (
        five_reset_text if five_pct is not None else (seven_reset_text if seven_pct is not None else "—")
    )

    return {
        "five_hour_pct": five_pct,
        "five_hour_resets_at": five_resets_at,
        "five_hour_reset_in_sec": five_reset_in,
        "five_hour_reset_text": five_reset_text,
        "seven_day_pct": seven_pct,
        "seven_day_resets_at": seven_resets_at,
        "seven_day_reset_in_sec": seven_reset_in,
        "seven_day_reset_text": seven_reset_text,
        "primary_pct": primary_pct,
        "primary_window": primary_window,
        "primary_reset_text": primary_reset_text,
        "scoped_limits": list(scoped_merged.values()),
        "rate_limited": any_rate_limited,
        "unprobed": not any_probed,
    }


def apply_account_identity_checks(
    accounts: list[dict[str, Any]],
    *,
    configured_accounts: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Annotate account usage rows with identity alerts and ONE-pool merged meters.

    Returns `(annotated_accounts, identity_alerts, distinct_pools)`.
    Never mutates caller dicts in place and never embeds emails in alerts or pools.
    """
    cfg_by_id = {
        str(c["id"]): c
        for c in (configured_accounts or [])
        if isinstance(c, dict) and c.get("id")
    }
    out: list[dict[str, Any]] = []
    for raw in accounts or []:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        sid = str(item.get("id") or "")
        cfg = cfg_by_id.get(sid)
        if cfg is not None:
            item["enabled"] = bool(cfg.get("enabled", True))
            if cfg.get("expected_email"):
                item["expected_email"] = cfg["expected_email"]
            else:
                item.pop("expected_email", None)
        out.append(item)

    ev = evaluate_account_identities(out)
    slot_pool = ev["slot_pool"]
    slot_alerts = ev["slot_alerts"]
    by_id = {str(a.get("id") or ""): a for a in out}

    # Merge meters across every duplicate pool so no shadow slot shows stale low usage.
    pools: list[dict[str, Any]] = []
    seen_pool_ids: set[str] = set()
    for grp in ev["groups"]:
        member_rows = [by_id[sid] for sid in grp["accounts"] if sid in by_id]
        if not member_rows:
            continue
        if grp["duplicate"]:
            merged = _merge_pool_meters(member_rows)
            for row in member_rows:
                row["five_hour_pct"] = merged["five_hour_pct"]
                row["five_hour_resets_at"] = merged["five_hour_resets_at"]
                row["five_hour_reset_in_sec"] = merged["five_hour_reset_in_sec"]
                row["five_hour_reset_text"] = merged["five_hour_reset_text"]
                row["seven_day_pct"] = merged["seven_day_pct"]
                row["seven_day_resets_at"] = merged["seven_day_resets_at"]
                row["seven_day_reset_in_sec"] = merged["seven_day_reset_in_sec"]
                row["seven_day_reset_text"] = merged["seven_day_reset_text"]
                row["primary_pct"] = merged["primary_pct"]
                row["primary_window"] = merged["primary_window"]
                row["primary_reset_text"] = merged["primary_reset_text"]
                row["scoped_limits"] = list(merged["scoped_limits"])
                if merged["rate_limited"]:
                    row["rate_limited"] = True
                row["unprobed"] = merged["unprobed"]
            pool_meters = merged
        else:
            r0 = member_rows[0]
            pool_meters = {
                "five_hour_pct": r0.get("five_hour_pct"),
                "five_hour_reset_text": r0.get("five_hour_reset_text") or "—",
                "seven_day_pct": r0.get("seven_day_pct"),
                "seven_day_reset_text": r0.get("seven_day_reset_text") or "—",
                "primary_pct": r0.get("primary_pct"),
                "primary_window": r0.get("primary_window"),
                "primary_reset_text": r0.get("primary_reset_text") or "—",
                "rate_limited": bool(r0.get("rate_limited")),
            }

        pid = grp["pool_id"]
        if pid not in seen_pool_ids:
            seen_pool_ids.add(pid)
            pools.append(
                {
                    "pool_id": pid,
                    "cli": grp["cli"],
                    "canonical": grp["canonical"],
                    "accounts": list(grp["accounts"]),
                    "duplicate": bool(grp["duplicate"]),
                    "logged_in": True,
                    "five_hour_pct": pool_meters["five_hour_pct"],
                    "five_hour_reset_text": pool_meters["five_hour_reset_text"],
                    "seven_day_pct": pool_meters["seven_day_pct"],
                    "seven_day_reset_text": pool_meters["seven_day_reset_text"],
                    "primary_pct": pool_meters["primary_pct"],
                    "primary_window": pool_meters["primary_window"],
                    "primary_reset_text": pool_meters["primary_reset_text"],
                    "rate_limited": bool(pool_meters["rate_limited"]),
                }
            )

    for row in out:
        sid = str(row.get("id") or "")
        pinfo = slot_pool.get(sid)
        if pinfo:
            row["pool_id"] = pinfo["pool_id"]
            row["pool_members"] = list(pinfo["pool_members"])
            row["shared_pool_with"] = list(pinfo["shared_pool_with"])
            row["pool_canonical"] = bool(pinfo["pool_canonical"])
            row["pool_secondary"] = bool(pinfo["pool_secondary"])
        else:
            row["pool_id"] = sid
            row["pool_members"] = [sid] if sid else []
            row["shared_pool_with"] = []
            row["pool_canonical"] = True
            row["pool_secondary"] = False

        s_alerts = slot_alerts.get(sid) or []
        if s_alerts:
            alert_text = "; ".join(str(a["message"]) for a in s_alerts)
            row["identity_alert"] = alert_text
            cur_note = str(row.get("note") or "").strip()
            if alert_text not in cur_note:
                row["note"] = f"{alert_text} · {cur_note}" if cur_note else alert_text
        else:
            row["identity_alert"] = None

    # Strip terminal-only masked email fields from alerts returned for state payloads.
    public_alerts = [
        {
            "id": a["id"],
            "kind": a["kind"],
            "cli": a["cli"],
            "account": a["account"],
            "accounts": list(a["accounts"]),
            "message": a["message"],
        }
        for a in ev["alerts"]
    ]
    return out, public_alerts, pools


def pick_account_for_placement(
    cli: str = "claude",
    *,
    preferred: str | None = None,
    avoid_accounts: set[str] | list[str] | tuple[str, ...] | None = None,
    usage_data: dict[str, Any] | None = None,
) -> str | None:
    """Pick the best enabled, logged-in account for placement, treating duplicate slots as ONE pool."""
    data = usage_data if usage_data is not None else collect_all_usage(force_refresh=False)
    raw_accounts = data.get("accounts") if isinstance(data, dict) else []
    merged_accounts, _, _ = apply_account_identity_checks(raw_accounts or [])

    want_cli = str(cli or "claude").strip().lower()
    avoid_set = {str(x).strip() for x in (avoid_accounts or []) if str(x).strip()}
    # Expand avoid_set to entire shared pools so avoiding claude-1 also excludes claude-4!
    avoided_pool_ids: set[str] = set()
    for a in merged_accounts:
        sid = str(a.get("id") or "")
        if sid in avoid_set:
            avoided_pool_ids.add(str(a.get("pool_id") or sid))

    # Deduplicate eligible accounts into ONE candidate per distinct pool (using canonical slot).
    pools_by_id: dict[str, dict[str, Any]] = {}
    pool_members_map: dict[str, set[str]] = {}
    for a in merged_accounts:
        if (
            str(a.get("cli") or "").strip().lower() != want_cli
            or a.get("enabled", True) is False
            or a.get("logged_in") is False
        ):
            continue
        sid = str(a.get("id") or "").strip()
        if not sid:
            continue
        pid = str(a.get("pool_id") or sid)
        if pid in avoided_pool_ids or sid in avoid_set:
            continue
        pool_members_map.setdefault(pid, set()).add(sid)
        if pid not in pools_by_id or a.get("pool_canonical"):
            pools_by_id[pid] = a

    if not pools_by_id:
        return None

    def _util_score(acc: dict[str, Any]) -> tuple[int, float, float, str]:
        u5 = acc.get("five_hour_pct")
        u7 = acc.get("seven_day_pct")
        p5 = float(u5) if isinstance(u5, (int, float)) else 50.0
        p7 = float(u7) if isinstance(u7, (int, float)) else 50.0
        blocked = 1 if (acc.get("rate_limited") or p5 >= 95.0 or p7 >= 95.0) else 0
        return (blocked, max(p5, p7), p7, str(acc.get("id") or ""))

    pref = str(preferred or "").strip()
    if pref:
        for pid, rep in pools_by_id.items():
            if pref in pool_members_map.get(pid, set()):
                blocked, peak, _, _ = _util_score(rep)
                if not blocked and peak < 80.0:
                    # Prefer canonical representative if pref is a secondary duplicate slot
                    return str(rep.get("id") or pref)
                break

    best = min(pools_by_id.values(), key=_util_score)
    return str(best.get("id") or "") or None


def collect_all_usage(force_refresh: bool = False) -> dict[str, Any]:
    """Return usage across all enabled & disabled accounts plus system health."""
    accts = load_accounts()
    browser_acc = get_browser_account()
    browser_changed_at = get_browser_account_changed_at()

    def _one(acc: dict[str, Any]) -> dict[str, Any] | None:
        cli = acc.get("cli")
        if cli == "claude":
            return _claude_usage(acc, force_refresh=force_refresh)
        if cli == "codex":
            return _codex_usage(acc, force_refresh=force_refresh)
        if cli == "agy":
            return _agy_usage(acc, force_refresh=force_refresh)
        return None

    with ThreadPoolExecutor(max_workers=7) as pool:
        sys_fut = pool.submit(collect_system_health)
        acct_futs = [pool.submit(_one, acc) for acc in accts]
        accounts_out = [res for f in acct_futs if (res := f.result()) is not None]
        system = sys_fut.result()

    for a in accounts_out:
        a["is_browser_account"] = bool(browser_acc and a.get("id") == browser_acc)

    accounts_out, identity_alerts, account_pools = apply_account_identity_checks(
        accounts_out, configured_accounts=accts
    )

    return {
        "updated_at": time.time(),
        "browser_account": browser_acc,
        "browser_account_changed_at": browser_changed_at,
        "accounts": accounts_out,
        "account_identity_alerts": identity_alerts,
        "account_pools": account_pools,
        "system": system,
    }


def usage_from_daemon(timeout_sec: float = 2.5) -> dict[str, Any] | None:
    """Return live fleetd's usage snapshot (what Fleet Deck shows), or None when fleetd is unreachable."""
    if os.environ.get("FLEET_NO_DAEMON"):
        return None
    import urllib.request

    from .config import DEFAULT_PORT, get_or_create_auth_token

    port = int(os.environ.get("FLEET_PORT", str(DEFAULT_PORT)))
    try:
        tok = get_or_create_auth_token()
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/state?scope=internal",
            headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            d = json.loads(resp.read().decode("utf-8"))
        if isinstance(d, dict) and isinstance(d.get("accounts"), list) and d["accounts"] and isinstance(d.get("system"), dict):
            return {
                "updated_at": d.get("updated_at"),
                "browser_account": d.get("browser_account"),
                "browser_account_changed_at": d.get("browser_account_changed_at"),
                "accounts": d["accounts"],
                "account_identity_alerts": d.get("account_identity_alerts") or [],
                "account_pools": d.get("account_pools") or [],
                "system": d["system"],
            }
    except Exception:
        return None
    return None


def collect_all_usage_via_daemon_or_local(force_refresh: bool = False) -> dict[str, Any]:
    """Usage as fleetd reports it, so every client (CLI, MCP in any session) agrees; local fallback."""
    if not force_refresh:
        data = usage_from_daemon()
        if data is not None:
            return data
    return collect_all_usage(force_refresh=force_refresh)


def _parse_claude_usage_screen(clean_text: str) -> dict[str, Any]:
    """Parse fallback utilization or limit banners rendered by Claude TUI `/usage`."""
    out: dict[str, Any] = {}
    lines = clean_text.splitlines()
    for i, ln in enumerate(lines):
        low = ln.lower()
        chunk = " ".join(lines[i : i + 4])
        if "current session" in low:
            m = re.search(r"(\d{1,3}(?:\.\d+)?)\s*%\s*used", chunk, re.IGNORECASE)
            if m:
                out["five_hour_pct"] = float(m.group(1))
        elif "current week (all models)" in low or "current week" in low:
            m = re.search(r"(\d{1,3}(?:\.\d+)?)\s*%\s*used", chunk, re.IGNORECASE)
            if m and "seven_day_pct" not in out:
                out["seven_day_pct"] = float(m.group(1))
        elif "hit your limit" in low or "usage limit reached" in low or "limit reached" in low:
            out["limit_hit"] = True
            out["note"] = ln.strip()[:140]
            if "seven_day_pct" not in out and "five_hour_pct" not in out:
                out["seven_day_pct"] = 100.0
    return out


def probe_claude_account(account_id: str, timeout_sec: float = 20.0) -> dict[str, Any]:
    """Spawn a brief headless `/usage` PTY probe to refresh official utilization in `.claude.json`."""
    ensure_dirs()
    acc = get_account(account_id)
    if not acc or acc.get("cli") != "claude":
        raise ValueError(f"Unknown Claude account: {account_id}")
    if not os.path.exists(CLAUDE_BIN):
        raise RuntimeError(f"Claude binary not found: {CLAUDE_BIN}")

    cfg = Path(acc["config_dir"])
    cj_path = (
        Path.home() / ".claude.json"
        if (acc.get("is_default") or cfg == Path.home() / ".claude")
        else (cfg / ".claude.json")
    )
    prev_cj = read_json(cj_path, {}) or {}
    prev_fetched = float(((prev_cj.get("cachedUsageUtilization") or {}).get("fetchedAtMs")) or 0)

    env = dict(os.environ)
    for k in (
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
        env.pop(k, None)
    if cfg != Path.home() / ".claude":
        env["CLAUDE_CONFIG_DIR"] = str(cfg)
    else:
        env.pop("CLAUDE_CONFIG_DIR", None)
    env["TERM"] = "xterm-256color"

    master_fd, slave_fd = pty.openpty()
    try:
        fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 45, 120, 0, 0))
    except OSError:
        pass

    proc = subprocess.Popen(
        [CLAUDE_BIN, "--dangerously-skip-permissions"],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        cwd="/tmp",
        env=env,
        start_new_session=True,
        close_fds=True,
    )
    os.close(slave_fd)

    captured = ""
    sent_usage = False
    confirmed_usage = False
    started_at = time.time()
    deadline = started_at + timeout_sec
    updated_from_disk = False
    parsed_fallback: dict[str, Any] = {}

    try:
        while time.time() < deadline:
            rlist, _, _ = select.select([master_fd], [], [], 0.3)
            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 16384)
                except OSError:
                    data = b""
                if not data:
                    break
                captured += strip_ansi(data.decode("utf-8", errors="replace"))
                if len(captured) > 40000:
                    captured = captured[-30000:]

                # Answer folder trust dialog defensively if it ever appears
                if "trust the files" in captured.lower() and not sent_usage:
                    try:
                        os.write(master_fd, b"\r")
                    except OSError:
                        pass

            now = time.time()
            if not sent_usage and (("❯" in captured) or ("Claude Code" in captured and now - started_at > 1.8) or (now - started_at > 4.0)):
                try:
                    os.write(master_fd, b"/usage")
                    time.sleep(0.18)
                    os.write(master_fd, b"\r")
                    sent_usage = True
                    sent_at = time.time()
                except OSError:
                    break
            elif sent_usage and not confirmed_usage and time.time() - sent_at > 1.6:
                cur_cj = read_json(cj_path, {}) or {}
                cur_fetched = float(((cur_cj.get("cachedUsageUtilization") or {}).get("fetchedAtMs")) or 0)
                if cur_fetched <= prev_fetched and "current session" not in captured.lower() and "current week" not in captured.lower():
                    try:
                        os.write(master_fd, b"\r")
                    except OSError:
                        pass
                confirmed_usage = True

            cur_cj = read_json(cj_path, {}) or {}
            cur_fetched = float(((cur_cj.get("cachedUsageUtilization") or {}).get("fetchedAtMs")) or 0)
            if cur_fetched > prev_fetched:
                updated_from_disk = True
                break

            parsed = _parse_claude_usage_screen(captured)
            if parsed and time.time() - started_at > 4.0:
                parsed_fallback = parsed
                # Wait briefly to see if cachedUsageUtilization also hits disk
                if sent_usage and time.time() - sent_at > 2.5:
                    break

            if proc.poll() is not None:
                break

        try:
            os.write(master_fd, b"\x1b")
        except OSError:
            pass
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=2)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass

    if not updated_from_disk and parsed_fallback:
        hook_path = _usage_dir() / f"{account_id}.json"
        prev_h = read_json(hook_path, {}) or {}
        if not isinstance(prev_h, dict):
            prev_h = {}
        prev_h.update(parsed_fallback)
        prev_h["profile"] = account_id
        prev_h["source"] = "pty-probe"
        prev_h["updated_at"] = time.time()
        write_json_atomic(hook_path, prev_h, mode=0o600)

    cache_path = _usage_dir() / f"{account_id}-summary-cache.json"
    if cache_path.exists():
        try:
            cache_path.unlink()
        except OSError:
            pass
    return _claude_usage(acc, force_refresh=True)


def probe_all_accounts(target_account: str | None = None) -> dict[str, Any]:
    """Actively probe Claude account usage via headless `/usage` PTY and refresh Codex/AGY usage."""
    accts = load_accounts()
    targets = [
        a
        for a in accts
        if a.get("cli") == "claude"
        and a.get("enabled", True)
        and (target_account is None or a.get("id") == target_account)
    ]
    probe_errors: dict[str, str] = {}

    def _run_probe(a: dict[str, Any]) -> tuple[str, str | None]:
        aid = str(a["id"])
        try:
            probe_claude_account(aid, timeout_sec=20.0)
            return aid, None
        except Exception as e:
            return aid, str(e)

    if targets:
        with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
            for aid, err in pool.map(_run_probe, targets):
                if err:
                    probe_errors[aid] = err

    res = collect_all_usage(force_refresh=True)
    if probe_errors:
        res["probe_errors"] = probe_errors
    return res
