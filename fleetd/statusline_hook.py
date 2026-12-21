#!/usr/bin/env python3
"""Claude Code statusLine hook: captures live 5h/7d rate_limits per profile and formats terminal line."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _usage_dir() -> Path:
    base = Path(os.environ.get("FLEET_STATE_DIR", str(Path.home() / ".ip-fleet")))
    return base / "usage"


def _fmt_duration(seconds: float) -> str:
    sec = max(0, int(seconds))
    h, rem = divmod(sec, 3600)
    m = rem // 60
    if h >= 24:
        d, h = divmod(h, 24)
        return f"{d}d{h}h"
    if h > 0:
        return f"{h}h{m:02d}m"
    return f"{m}m"


def _git_branch(cwd: str) -> str:
    if not cwd:
        return ""
    for git_bin in ("/opt/homebrew/bin/git", "/usr/bin/git"):
        if not os.path.exists(git_bin):
            continue
        try:
            r = subprocess.run(
                [git_bin, "-C", cwd, "branch", "--show-current"],
                capture_output=True,
                text=True,
                timeout=1.0,
            )
            if r.returncode == 0:
                return r.stdout.strip()
        except Exception:
            pass
    return ""


def _write_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _extract_scoped_limits(rate_limits: dict, now: float) -> list[dict]:
    """Extract any model-scoped rate limits (e.g. Fable/Opus/Sonnet) sent in Claude's statusLine JSON."""
    if not isinstance(rate_limits, dict):
        return []
    by_key: dict[str, dict] = {}

    def _add(name: str, pct_val, resets_at) -> None:
        if pct_val is None:
            return
        try:
            pct = round(min(100.0, max(0.0, float(pct_val))), 1)
        except (TypeError, ValueError):
            return
        clean = str(name or "").strip()
        if not clean:
            return
        reset_ts = None
        if resets_at:
            try:
                reset_ts = float(resets_at)
            except (TypeError, ValueError):
                try:
                    from datetime import datetime
                    reset_ts = datetime.fromisoformat(str(resets_at).replace("Z", "+00:00")).timestamp()
                except ValueError:
                    reset_ts = None
        reset_text = _fmt_duration(reset_ts - now) if (reset_ts and reset_ts > now) else "—"
        by_key[clean.lower()] = {
            "name": clean,
            "percent": pct,
            "resets_at": reset_ts,
            "reset_text": reset_text,
            "updated_at": now,
            "source": "statusline",
        }

    # Shape 1: rate_limits.limits = [{"kind": "weekly_scoped", "percent": 99, "scope": {"model": {"display_name": "Fable"}}, ...}]
    for lim in rate_limits.get("limits") or []:
        if not isinstance(lim, dict):
            continue
        if str(lim.get("kind") or "") == "weekly_scoped" or lim.get("scope"):
            scope = lim.get("scope") or {}
            mname = (
                ((scope.get("model") or {}).get("display_name") if isinstance(scope, dict) else None)
                or (scope.get("name") if isinstance(scope, dict) else None)
                or lim.get("name")
                or "model"
            )
            pct = lim.get("used_percentage")
            if pct is None:
                pct = lim.get("percent")
            if pct is None:
                pct = lim.get("utilization")
            _add(str(mname), pct, lim.get("resets_at"))

    # Shape 2: extra dict entries in rate_limits (e.g. seven_day_fable, seven_day_opus, fable, scoped_limits)
    for k, v in rate_limits.items():
        kl = str(k).lower()
        if kl in ("five_hour", "seven_day", "limits"):
            continue
        if isinstance(v, dict):
            pct = v.get("used_percentage")
            if pct is None:
                pct = v.get("percent")
            if pct is None:
                pct = v.get("utilization")
            if pct is not None:
                label = v.get("display_name") or v.get("name") or kl
                for prefix in ("seven_day_", "weekly_", "five_hour_", "scoped_"):
                    if isinstance(label, str) and label.lower().startswith(prefix):
                        label = label[len(prefix) :]
                label = str(label).replace("_", " ").strip().title()
                _add(label, pct, v.get("resets_at"))
        elif isinstance(v, list):
            for item in v:
                if not isinstance(item, dict):
                    continue
                pct = item.get("used_percentage")
                if pct is None:
                    pct = item.get("percent")
                if pct is None:
                    pct = item.get("utilization")
                label = item.get("name") or item.get("display_name") or ((item.get("scope") or {}).get("model") or {}).get("display_name")
                if label and pct is not None:
                    _add(str(label), pct, item.get("resets_at"))

    return list(by_key.values())


def _same_active_window(prev_reset, new_reset, now: float, tol: float = 120.0) -> bool:
    """True when both readings refer to the same still-active rate-limit reset window."""
    if prev_reset is None or new_reset is None:
        return False
    try:
        pr = float(prev_reset)
        nr = float(new_reset)
    except (TypeError, ValueError):
        return False
    return pr > now and abs(nr - pr) <= tol


def process_statusline(raw: str, profile: str, now: float | None = None) -> tuple[dict, str]:
    """Parse statusLine JSON, update usage file, and return (record, formatted_line)."""
    now = now if now is not None else time.time()
    try:
        data = json.loads(raw) if raw.strip() else {}
    except ValueError:
        data = {}

    model_info = data.get("model") or {}
    model_name = model_info.get("display_name") or model_info.get("id") or "Claude"
    ws = data.get("workspace") or {}
    cwd = ws.get("current_dir") or data.get("cwd") or ""
    ctx = data.get("context_window") or {}
    ctx_pct = ctx.get("used_percentage")

    rate_limits = data.get("rate_limits") or {}
    five = rate_limits.get("five_hour") or {}
    seven = rate_limits.get("seven_day") or {}
    scoped_limits = _extract_scoped_limits(rate_limits, now)

    usage_path = _usage_dir() / f"{profile}.json"
    prev: dict = {}
    try:
        prev = json.loads(usage_path.read_text(encoding="utf-8"))
    except Exception:
        prev = {}

    five_pct = five.get("used_percentage")
    five_reset = five.get("resets_at")
    seven_pct = seven.get("used_percentage")
    seven_reset = seven.get("resets_at")

    regressed_five = False
    regressed_seven = False

    if five_pct is None and prev.get("five_hour_resets_at") and float(prev["five_hour_resets_at"]) > now:
        five_pct = prev.get("five_hour_pct")
        five_reset = prev.get("five_hour_resets_at")
    elif (
        five_pct is not None
        and prev.get("five_hour_pct") is not None
        and not prev.get("limit_hit")
        and _same_active_window(prev.get("five_hour_resets_at"), five_reset, now)
        and float(five_pct) < float(prev["five_hour_pct"])
    ):
        # Reject stale in-memory rate_limits from an idle session woken after hours of silence.
        five_pct = prev.get("five_hour_pct")
        five_reset = prev.get("five_hour_resets_at")
        regressed_five = True

    if seven_pct is None and prev.get("seven_day_resets_at") and float(prev["seven_day_resets_at"]) > now:
        seven_pct = prev.get("seven_day_pct")
        seven_reset = prev.get("seven_day_resets_at")
    elif (
        seven_pct is not None
        and prev.get("seven_day_pct") is not None
        and not prev.get("limit_hit")
        and _same_active_window(prev.get("seven_day_resets_at"), seven_reset, now)
        and float(seven_pct) < float(prev["seven_day_pct"])
    ):
        seven_pct = prev.get("seven_day_pct")
        seven_reset = prev.get("seven_day_resets_at")
        regressed_seven = True

    prev_scoped_by_key = {
        str(s.get("name") or "").lower(): s
        for s in (prev.get("scoped_limits") or [])
        if isinstance(s, dict) and s.get("name")
    }
    if not scoped_limits and prev_scoped_by_key:
        scoped_limits = [
            s for s in prev_scoped_by_key.values()
            if not s.get("resets_at") or float(s["resets_at"]) > now
        ]
    elif scoped_limits and prev_scoped_by_key:
        merged_scoped: list[dict] = []
        for item in scoped_limits:
            k = str(item.get("name") or "").lower()
            pitem = prev_scoped_by_key.get(k)
            if (
                pitem
                and pitem.get("percent") is not None
                and _same_active_window(pitem.get("resets_at"), item.get("resets_at"), now)
                and float(item["percent"]) < float(pitem["percent"])
            ):
                merged_scoped.append(pitem)
            else:
                merged_scoped.append(item)
        scoped_limits = merged_scoped

    stale_only = (regressed_seven or regressed_five) and not (
        (five.get("used_percentage") is not None and not regressed_five)
        or (seven.get("used_percentage") is not None and not regressed_seven)
    )

    if stale_only and prev:
        record = dict(prev)
    else:
        record = {
            "profile": profile,
            "model": model_name,
            "cwd": cwd,
            "session_id": data.get("session_id") or prev.get("session_id"),
            "context_used_pct": ctx_pct,
            "five_hour_pct": five_pct,
            "five_hour_resets_at": five_reset,
            "seven_day_pct": seven_pct,
            "seven_day_resets_at": seven_reset,
            "scoped_limits": scoped_limits,
            "rate_limits_keys": sorted(str(k) for k in rate_limits.keys()) if isinstance(rate_limits, dict) else [],
            "updated_at": now,
        }
        try:
            _write_atomic(usage_path, record)
        except Exception:
            pass
    if scoped_limits:
        # Also sync newest statusline scoped limits into `<profile>-scoped.json` and invalidate summary cache
        try:
            sc_path = _usage_dir() / f"{profile}-scoped.json"
            sc_prev = {}
            try:
                sc_prev = json.loads(sc_path.read_text(encoding="utf-8"))
            except Exception:
                sc_prev = {}
            scopes = sc_prev.get("scopes") if isinstance(sc_prev.get("scopes"), dict) else {}
            for item in scoped_limits:
                k = str(item.get("name") or "").lower()
                if not k:
                    continue
                scopes[k] = {
                    "name": item["name"],
                    "percent": item["percent"],
                    "reset_text": item.get("reset_text") or "—",
                    "updated_at": float(item.get("updated_at") or now),
                    "session": str(data.get("session_id") or ""),
                    "source": "statusline",
                }
            _write_atomic(sc_path, {"account": profile, "updated_at": now, "scopes": scopes})
            cache_path = _usage_dir() / f"{profile}-summary-cache.json"
            if cache_path.exists():
                cache_path.unlink()
        except Exception:
            pass

    dim = "\033[2m"
    rst = "\033[0m"
    parts = [f"{profile} {dim}·{rst} {model_name}" if profile != "claude-1" else model_name]
    if cwd:
        parts.append(os.path.basename(cwd.rstrip("/")) or cwd)
    branch = _git_branch(cwd)
    if branch:
        parts.append(branch)
    if ctx_pct is not None:
        parts.append(f"ctx {float(ctx_pct):.0f}%")
    if five_pct is not None:
        s = f"5h {float(five_pct):.0f}%"
        if five_reset:
            s += f" ↻{_fmt_duration(float(five_reset) - now)}"
        parts.append(s)
    if seven_pct is not None:
        parts.append(f"7d {float(seven_pct):.0f}%")
    return record, f" {dim}·{rst} ".join(parts)


def main() -> int:
    profile = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("FLEET_ACCOUNT", "claude-1")
    raw = sys.stdin.read()
    _, line = process_statusline(raw, profile)
    sys.stdout.write(line)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
