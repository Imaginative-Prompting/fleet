"""Short-lived, human-operated view of one Agent Browser target. No browser lifecycle operations."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import os
import re
import secrets
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .agent_browser import (
    AGENT_BROWSER_PORT,
    _cdp_send_commands,
    append_agent_browser_audit,
    get_active_cdp_tabs,
)
from .config import get_state_dir, read_json, send_owner_webpush, write_json_atomic
from .messaging import send_message

TAP_PORT = int(os.environ.get("FLEET_TAP_PORT", "7401"))
HTTPS_PORT = 8479
TTL = 180
REMINDER_BEFORE_EXPIRY_SEC = 60
MAX_FRAME_AGE = 5
MAX_TYPE_FRAME_AGE = 30
MAX_TYPE_LEN = 200
MAX_AX_CHILD_FRAMES = 16
TARGET = re.compile(r"[0-9a-fA-F]{32}")

_TYPE_KEYS: dict[str, dict[str, Any]] = {
    "Backspace": {"key": "Backspace", "code": "Backspace", "windowsVirtualKeyCode": 8, "nativeVirtualKeyCode": 8},
    "Enter": {
        "key": "Enter",
        "code": "Enter",
        "windowsVirtualKeyCode": 13,
        "nativeVirtualKeyCode": 13,
        "text": "\r",
        "unmodifiedText": "\r",
    },
    "Tab": {"key": "Tab", "code": "Tab", "windowsVirtualKeyCode": 9, "nativeVirtualKeyCode": 9},
}


class TapError(Exception):
    def __init__(self, status: int, message: str, *, reason: str | None = None):
        self.status = status
        self.reason = reason
        super().__init__(message)


def _page_maps(session: str) -> Path:
    key = hashlib.sha256(session.encode()).hexdigest()
    return get_state_dir() / "agent-browser" / "page-ids" / key


def remember_pages(session: str, pages: list[dict], port: int) -> None:
    """MCP numbers are process-local. Join only unique exact URLs, never persist URLs or titles."""
    by_url: dict[str, list[str]] = {}
    for tab in get_active_cdp_tabs(port):
        by_url.setdefault(tab["url"], []).append(tab["id"])
    ids = {}
    for page in pages:
        hits = by_url.get(page.get("url"), [])
        if len(hits) == 1 and type(page.get("id")) is int:
            ids[str(page["id"])] = hits[0]
    folder = _page_maps(session)
    for old in folder.glob("*.json"):
        if time.time() - old.stat().st_mtime >= 300:
            old.unlink(missing_ok=True)
    write_json_atomic(folder / f"{os.getpid()}.json", ids, mode=0o600)


def _resolve_target(selector: str, session: str) -> str:
    # Never guess a tab by position. The list reorders as other sessions open or focus tabs.
    if selector.isdecimal() and not TARGET.fullmatch(selector):
        maps = [p for p in _page_maps(session).glob("*.json") if time.time() - p.stat().st_mtime < 300]
        target = read_json(maps[0], {}).get(selector) if len(maps) == 1 else None
        if not isinstance(target, str) or not TARGET.fullmatch(target):
            raise TapError(409, "Run list_pages in this session or use a unique URL substring or full CDP page ID.")
        selector = target
    tabs = get_active_cdp_tabs()
    if TARGET.fullmatch(selector):
        hits = [t for t in tabs if t["id"].lower() == selector.lower()]
    else:
        hits = [t for t in tabs if selector in t["url"]]
    if not hits:
        raise TapError(404, "No matching Agent Browser tab.")
    if len(hits) != 1:
        raise TapError(409, "Multiple tabs match. Use a unique URL substring or full CDP page ID.")
    target = hits[0]["id"]
    if not TARGET.fullmatch(target) or not hits[0]["url"].startswith(("https://", "http://")):
        raise TapError(400, "Only web pages can be shared.")
    return target


def _commands(target: str, commands: list[dict]) -> list[dict]:
    ws = f"ws://127.0.0.1:{AGENT_BROWSER_PORT}/devtools/page/{target}"
    first_method = commands[0]["method"]
    batched = first_method in ("Input.dispatchMouseEvent", "Input.dispatchKeyEvent")
    is_input = first_method.startswith("Input.")
    replies = _cdp_send_commands(ws, commands, timeout=4 if is_input else 3, batch=batched)
    if len(replies) != len(commands) or any(not r or "result" not in r for r in replies):
        raise TapError(503, "Tab unavailable. Check that it is still open.")
    return [r["result"] for r in replies]


@dataclass(frozen=True)
class View:
    loader: str
    width: float
    height: float
    left: float
    top: float


def _view(tree: dict, layout: dict) -> View:
    frame = tree["frameTree"]["frame"]
    if not frame["url"].startswith(("http://", "https://")):
        raise TapError(410, "This tab is no longer a web page.")
    v = layout["cssVisualViewport"]
    return View(frame["loaderId"], v["clientWidth"], v["clientHeight"], v["pageX"], v["pageY"])


_CHECK = [{"method": "Page.getFrameTree"}, {"method": "Page.getLayoutMetrics"}]


def _capture(target: str) -> tuple[View, str]:
    tree, metrics, shot, after, layout = _commands(target, [
        *_CHECK,
        {"method": "Page.captureScreenshot", "params": {
            "format": "jpeg", "quality": 82, "captureBeyondViewport": False,
        }},
        *_CHECK,
    ])
    view = _view(tree, metrics)
    if view != _view(after, layout):
        raise TapError(409, "The view changed. Refreshing…")
    return view, shot["data"]


def _dispatch(target: str, view: View, x: float, y: float, deadline: float) -> None:
    if view != _view(*_commands(target, _CHECK)) or time.time() >= deadline:
        raise TapError(409, "The view changed. Tap again on the new frame.")
    # CDP takes viewport-relative CSS pixels. The JPEG may be 2x or 3x on Retina.
    point = {"x": x * view.width, "y": y * view.height}
    _commands(target, [
        {"method": "Input.dispatchMouseEvent", "params": {**point, "type": kind, **props}}
        for kind, props in (
            ("mouseMoved", {}),
            ("mousePressed", {"button": "left", "buttons": 1, "clickCount": 1}),
            ("mouseReleased", {"button": "left", "buttons": 0, "clickCount": 1}),
        )
    ])


def _ax_nodes_focus_status(nodes: list[dict[str, Any]]) -> tuple[str, bool]:
    """Classify pure-CDP Accessibility tree focus without any JS eval.

    Returns `(status, has_iframe)` where `status` is one of:
      - `"editable"`: an editable non-readonly/non-disabled text field or an iframe element is focused
      - `"not_editable"`: a non-editable element (e.g. button, link, readonly input) is focused
      - `"root_only"`: only `RootWebArea` has focus (nothing inside the document is focused)
      - `"none"`: zero nodes have focus in this frame (e.g. focus moved into a child/cross-origin iframe)
    """
    has_iframe = False
    root_focused = False
    focused_non_root: list[tuple[str, dict[str, Any]]] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        role = str((node.get("role") or {}).get("value") or "")
        if role == "Iframe":
            has_iframe = True
        props: dict[str, Any] = {}
        for p in node.get("properties") or []:
            if isinstance(p, dict) and p.get("name"):
                props[str(p["name"])] = (p.get("value") or {}).get("value")
        if props.get("focused") is True:
            if role == "RootWebArea":
                root_focused = True
            else:
                focused_non_root.append((role, props))

    if focused_non_root:
        for role, props in focused_non_root:
            if role == "Iframe":
                return "editable", has_iframe
            editable = str(props.get("editable") or "").strip().lower()
            readonly = props.get("readonly") is True
            disabled = props.get("disabled") is True
            if editable in ("plaintext", "richtext") and not readonly and not disabled:
                return "editable", has_iframe
        return "not_editable", has_iframe
    if root_focused:
        return "root_only", has_iframe
    return "none", has_iframe


def _collect_child_frame_ids(frame_tree: dict[str, Any], *, limit: int = MAX_AX_CHILD_FRAMES) -> list[str]:
    out: list[str] = []
    queue = list(frame_tree.get("childFrames") or [])
    while queue and len(out) < limit:
        entry = queue.pop(0)
        if not isinstance(entry, dict):
            continue
        fid = str((entry.get("frame") or {}).get("id") or "").strip()
        if fid:
            out.append(fid)
        for ch in entry.get("childFrames") or []:
            queue.append(ch)
    return out


def _ensure_editable_focus(
    target: str,
    frame_tree: dict[str, Any],
    *,
    top_ax: dict[str, Any] | None = None,
) -> None:
    """Verify the target tab's focused element can accept typing (pure CDP AXTree, ZERO JS eval)."""
    if top_ax is None:
        [top_ax] = _commands(target, [{"method": "Accessibility.getFullAXTree"}])
    status, has_iframe = _ax_nodes_focus_status(top_ax.get("nodes") or [])
    if status == "editable":
        return
    if status in ("not_editable", "root_only"):
        raise TapError(409, "Tap the box you want to type in first.", reason="no_text_field")

    # Top frame has zero focused nodes: inspect bounded same-origin child frames in one batched call.
    child_ids = _collect_child_frame_ids(frame_tree)
    if child_ids:
        ws = f"ws://127.0.0.1:{AGENT_BROWSER_PORT}/devtools/page/{target}"
        replies = _cdp_send_commands(
            ws,
            [{"method": "Accessibility.getFullAXTree", "params": {"frameId": cfid}} for cfid in child_ids],
            timeout=3,
            batch=True,
        )
        for rep in replies:
            if not isinstance(rep, dict) or "result" not in rep:
                continue
            c_status, c_has_iframe = _ax_nodes_focus_status(rep["result"].get("nodes") or [])
            if c_has_iframe:
                has_iframe = True
            if c_status == "editable":
                return
            if c_status in ("not_editable", "root_only"):
                raise TapError(409, "Tap the box you want to type in first.", reason="no_text_field")

    # Cross-origin iframes (e.g. captchas) live out-of-process so the top page loses RootWebArea focus
    # while an Iframe node is present. Allow typing into the focused cross-origin iframe.
    if has_iframe:
        return
    raise TapError(409, "Tap the box you want to type in first.", reason="no_text_field")


def _dispatch_type(
    target: str,
    view: View,
    *,
    text: str | None = None,
    key: str | None = None,
    deadline: float,
) -> None:
    """Verify same page (ignoring scroll) + editable focus, then insert text or dispatch Backspace/Enter/Tab."""
    tree, top_ax = _commands(target, [{"method": "Page.getFrameTree"}, {"method": "Accessibility.getFullAXTree"}])
    frame_tree = tree["frameTree"]
    frame = frame_tree["frame"]
    if not str(frame.get("url") or "").startswith(("http://", "https://")):
        raise TapError(410, "This tab is no longer a web page.")
    if frame.get("loaderId") != view.loader or time.time() >= deadline:
        raise TapError(409, "The page changed. Refreshing…")

    _ensure_editable_focus(target, frame_tree, top_ax=top_ax)

    if text is not None:
        cmds: list[dict[str, Any]] = [{"method": "Input.insertText", "params": {"text": text}}]
    elif key is not None and key in _TYPE_KEYS:
        kp = _TYPE_KEYS[key]
        cmds = [
            {"method": "Input.dispatchKeyEvent", "params": {"type": "keyDown", **kp}},
            {
                "method": "Input.dispatchKeyEvent",
                "params": {
                    "type": "keyUp",
                    "key": kp["key"],
                    "code": kp["code"],
                    "windowsVirtualKeyCode": kp["windowsVirtualKeyCode"],
                    "nativeVirtualKeyCode": kp["nativeVirtualKeyCode"],
                },
            },
        ]
    else:
        raise TapError(400, "Send either text or a supported key.")

    # Once typing dispatch starts, a transport/CDP error MUST NOT return 400 or no_text_field
    # (which tell the Deck nothing was typed). Return 502 so the Deck knows it may have partly landed.
    try:
        _commands(target, cmds)
    except TapError as exc:
        raise TapError(502, "Typing may have partly landed; check the tab before trying again.") from exc


def _previews() -> Path:
    scope = hashlib.sha256(str(get_state_dir()).encode()).hexdigest()[:16]
    path = Path(tempfile.gettempdir()) / f"fleet-tap-{scope}"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def _format_tap_time_left(remaining_sec: float) -> str:
    sec = max(1, int(round(float(remaining_sec))))
    if sec <= 60:
        return f"{sec}s"
    mins, rem = divmod(sec, 60)
    return f"{mins}m" if rem == 0 else f"{mins}m {rem:02d}s"


def _push_one_tap(
    who: str,
    why: str,
    *,
    remaining_sec: float,
    notify_id: str,
    reminder: bool = False,
) -> dict[str, Any]:
    """Send a Web Push for a One Tap request carrying ONLY who, reason, and time left (NO token/URL/path)."""
    clean_who = " ".join(str(who or "agent").split())[:100]
    clean_why = " ".join(str(why or "tap requested").split())[:140]
    left_txt = _format_tap_time_left(remaining_sec)
    title = f"One Tap expiring soon ({clean_who})" if reminder else f"One Tap needed ({clean_who})"
    # Distinct `id`/`tag` on the 60s reminder so browsers/iOS sound again instead of silently replacing.
    notif_id = f"one-tap-{notify_id}-60s" if reminder else f"one-tap-{notify_id}"
    payload = {
        "id": notif_id,
        "kind": "one_tap_reminder" if reminder else "one_tap",
        "tab": "onetap",
        "title": title,
        "body": f"{clean_why} · {left_txt} left",
        "tag": notif_id,
        "url": "/?tab=onetap",
    }
    topic = notif_id
    try:
        return send_owner_webpush(payload, topic=topic, urgency="high")
    except Exception as exc:
        return {"ok": False, "reason": f"error:{type(exc).__name__}", "sent": 0}


def _notify(who: str, why: str) -> bool:
    """Send a plain-text One Tap alert carrying NO token, URL secret, hostname, IP/port, or file path."""
    clean_who = " ".join(str(who or "agent").split())[:100]
    clean_why = " ".join(str(why or "tap requested").split())[:140]
    mins = max(1, int(TTL // 60))
    msg = f"One Tap request from {clean_who}: {clean_why} (open Fleet Deck → One Tap; expires in {mins}m)"
    try:
        from .owner import role_name

        result = send_message(role_name("supervisor"), msg, sender="one-tap", exact=True)
    except (OSError, ValueError, RuntimeError):
        return False
    return bool(result.get("ok") or result.get("queued"))


@dataclass
class Request:
    target: str
    who: str
    why: str
    key: str = field(default_factory=lambda: secrets.token_urlsafe(18))
    notify_id: str = field(default_factory=lambda: secrets.token_hex(6))
    expires: float = field(default_factory=lambda: time.time() + TTL)
    taps: int = 0
    notified: bool = False
    reminder_sent: bool = False
    frames: dict[str, tuple[float, View]] = field(default_factory=dict)
    page_frames: dict[str, tuple[float, View]] = field(default_factory=dict)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    preview: Path | None = None
    timer: asyncio.TimerHandle | None = None
    reminder_timer: asyncio.TimerHandle | None = None
    reminder_task: asyncio.Task[Any] | None = None

    def audit(self, event: str) -> None:
        append_agent_browser_audit(session=self.who, tool=f"tap_{event}", detail=f"taps={self.taps} {self.why}")

    def audit_type(self, *, length: int = 0, key: str | None = None, result: str = "ok") -> None:
        """Privacy-safe typing audit: opaque request id, length, key name, result ONLY (no text, no hash)."""
        if key is not None:
            detail = f"req={self.notify_id} op=key key={key} result={result}"
        else:
            detail = f"req={self.notify_id} op=text len={int(length)} result={result}"
        append_agent_browser_audit(session=self.who, tool="tap_type", detail=detail)

    def info(self) -> dict:
        return {"id": self.key, "why": self.why, "who": self.who, "expires": self.expires, "taps": self.taps}


class TapRelay:
    """Owned by the tap service, separate from Fleet Deck state snapshots."""

    def __init__(self) -> None:
        self.live: dict[str, Request] = {}

    def clear_orphans(self) -> None:
        # A daemon crash invalidates all in-memory links.
        for path in _previews().glob("preview-*.jpg"):
            path.unlink(missing_ok=True)

    def close(self) -> None:
        for r in list(self.live.values()):
            self._finish(r, "shutdown")

    def _finish(self, r: Request, event: str) -> None:
        if not self.live.pop(r.key, None):
            return
        if r.timer:
            r.timer.cancel()
        if r.reminder_timer:
            r.reminder_timer.cancel()
        if r.reminder_task and not r.reminder_task.done():
            r.reminder_task.cancel()
        if r.preview:
            r.preview.unlink(missing_ok=True)
        r.audit(event)

    def _schedule_reminder(self, r: Request) -> None:
        if r.key not in self.live or r.reminder_sent or not r.notified:
            return
        remaining = r.expires - time.time()
        if remaining <= 0.0:
            return
        r.reminder_sent = True
        try:
            loop = asyncio.get_running_loop()
            r.reminder_task = loop.create_task(self._send_reminder(r, remaining))
        except RuntimeError:
            pass

    async def _send_reminder(self, r: Request, remaining_sec: float) -> None:
        try:
            res = await asyncio.to_thread(
                _push_one_tap,
                r.who,
                r.why,
                remaining_sec=remaining_sec,
                notify_id=r.notify_id,
                reminder=True,
            )
            if isinstance(res, dict) and res.get("ok") and r.key in self.live:
                r.audit("reminder_pushed")
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    def _check(self, r: Request | None) -> Request:
        if r and time.time() >= r.expires:
            self._finish(r, "expired")
        if not r or r.key not in self.live:
            raise TapError(410, "This request has ended.")
        return r

    def cards(self) -> list[dict]:
        return [r.info() for r in self.live.values() if r.notified and r.expires > time.time()]

    async def create(self, data: dict, dns: str | None) -> dict:
        if dns is not None and not re.fullmatch(r"[a-zA-Z0-9.-]+\.ts\.net", dns):
            raise TapError(503, "Fleet Deck needs a valid Tailscale HTTPS host to share this tab.")
        fields = [data.get(k) for k in ("selector", "who", "why")]
        if not all(isinstance(v, str) and v.strip() and v.isprintable() for v in fields):
            raise TapError(400, "Provide a tab and a short, single-line reason without sensitive information.")
        selector, who, why = (v.strip() for v in fields)
        if len(why) > 140 or len(who) > 100 or len(selector) > 2048:
            raise TapError(400, "Use a short tab selector and a reason of at most 140 characters.")
        target = await asyncio.to_thread(_resolve_target, selector, who)
        if any(r.target == target for r in self.live.values()):
            raise TapError(409, "There is already a live tap request for this tab.")
        r = Request(target, who, why)
        self.live[r.key] = r
        r.timer = asyncio.get_running_loop().call_later(TTL, self._finish, r, "expired")
        url = f"https://{dns}:{HTTPS_PORT}/tap#{r.key}" if dns else None
        try:
            await asyncio.to_thread(_capture, target)
            self._check(r)
            r.audit("requested")
            if not await asyncio.to_thread(_notify, who, why):
                from .owner import role_name

                raise TapError(503, f"Could not notify {role_name('supervisor')}.")
            self._check(r)
            r.notified = True
            rem_now = max(1.0, r.expires - time.time())
            push_res = await asyncio.to_thread(
                _push_one_tap,
                who,
                why,
                remaining_sec=rem_now,
                notify_id=r.notify_id,
                reminder=False,
            )
            if isinstance(push_res, dict) and push_res.get("ok") and r.key in self.live:
                r.audit("pushed")
            if r.key in self.live and TTL > REMINDER_BEFORE_EXPIRY_SEC:
                rem_delay = (r.expires - time.time()) - REMINDER_BEFORE_EXPIRY_SEC
                if rem_delay > 0.0:
                    r.reminder_timer = asyncio.get_running_loop().call_later(
                        rem_delay, self._schedule_reminder, r
                    )
            out: dict[str, Any] = {"ok": True, "id": r.key, "expires": r.expires}
            if url:
                out["url"] = url
            return out
        except BaseException:
            self._finish(r, "failed")
            raise

    async def handle(self, action: str, data: dict) -> dict[str, Any]:
        if action == "pending":
            # Dict insertion order is request order, even if the handoffs finish out of order.
            cards = self.cards()
            return {"next": cards[-1] if cards else None, "count": len(cards), "requests": cards}
        key = data.get("id")
        r = self._check(self.live.get(key) if isinstance(key, str) else None)
        async with r.lock:
            self._check(r)
            if action == "done":
                self._finish(r, "done")
                return {"ok": True}
            if action == "frame":
                try:
                    view, jpeg = await asyncio.to_thread(_capture, r.target)
                except TapError as error:
                    if error.status == 410:
                        self._finish(r, "closed")
                    raise
                self._check(r)
                # Allow the frame still displayed while its replacement is in flight.
                now_ts = time.time()
                r.frames = {k: f for k, f in r.frames.items() if f[0] > now_ts}
                r.page_frames = {k: f for k, f in r.page_frames.items() if f[0] > now_ts}
                if len(r.page_frames) >= 20:
                    oldest = sorted(r.page_frames.items(), key=lambda kv: kv[1][0])[: len(r.page_frames) - 19]
                    for old_k, _ in oldest:
                        r.page_frames.pop(old_k, None)
                frame = secrets.token_urlsafe(16)
                r.frames[frame] = (min(now_ts + MAX_FRAME_AGE, r.expires), view)
                r.page_frames[frame] = (min(now_ts + MAX_TYPE_FRAME_AGE, r.expires), view)
                result = {**r.info(), "frame": frame, "jpeg": jpeg}
                if data.get("queue") is True:
                    result["waiting"] = sum(card["id"] != key for card in self.cards())
                return result
            if action == "type":
                has_text = "text" in data and data.get("text") is not None
                has_key = "key" in data and data.get("key") is not None
                if has_text == has_key:
                    raise TapError(400, "Send either text or a supported key.")
                text_val: str | None = None
                key_val: str | None = None
                if has_text:
                    raw_text = data.get("text")
                    if not isinstance(raw_text, str) or len(raw_text) == 0 or len(raw_text) > MAX_TYPE_LEN:
                        raise TapError(400, f"Type between 1 and {MAX_TYPE_LEN} characters.")
                    if "\n" in raw_text or "\r" in raw_text or any(ord(c) < 32 or ord(c) == 127 for c in raw_text):
                        raise TapError(400, "Type single-line text without control characters.")
                    text_val = raw_text
                else:
                    raw_key = data.get("key")
                    if not isinstance(raw_key, str) or raw_key not in _TYPE_KEYS:
                        raise TapError(400, "Unsupported key.")
                    key_val = raw_key

                frame = data.get("frame")
                saved = r.page_frames.get(frame) if isinstance(frame, str) else None
                if not saved or saved[0] <= time.time():
                    r.audit_type(length=(len(text_val) if text_val is not None else 0), key=key_val, result="refused:stale_frame")
                    raise TapError(409, "Stale frame. Refreshing…")
                # Do NOT consume `frame` on type: multiple Backspaces / text + Enter reuse the same page frame.
                deadline, view = saved
                try:
                    await asyncio.to_thread(
                        _dispatch_type,
                        r.target,
                        view,
                        text=text_val,
                        key=key_val,
                        deadline=deadline,
                    )
                except TapError as err:
                    if err.status == 410:
                        self._finish(r, "closed")
                    res_lbl = f"refused:{err.reason}" if err.reason else f"error:{err.status}"
                    r.audit_type(length=(len(text_val) if text_val is not None else 0), key=key_val, result=res_lbl)
                    raise
                r.taps += 1
                r.audit_type(length=(len(text_val) if text_val is not None else 0), key=key_val, result="ok")
                return {"ok": True, "taps": r.taps}
            if action != "input":
                raise TapError(404, "Unknown action.")
            x, y = data.get("x"), data.get("y")
            if not all(type(n) in (float, int) and 0 <= n < 1 and math.isfinite(n) for n in (x, y)):
                raise TapError(400, "Tap inside the tab.")
            frame = data.get("frame")
            saved = r.frames.get(frame) if isinstance(frame, str) else None
            if not saved or saved[0] <= time.time():
                raise TapError(409, "Stale frame. Tap again on the new frame.")
            r.frames.clear()  # Never repeat a click, even if the client lost the response.
            deadline, view = saved
            await asyncio.to_thread(_dispatch, r.target, view, x, y, deadline)
            r.taps += 1
            r.audit("input")
            return {"ok": True, "taps": r.taps}
