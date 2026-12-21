#!/usr/bin/env python3
"""Transparent PTY host wrapping claude, codex, or agy inside an iTerm2 tab.

Exposes a per-session Unix socket for:
  - live idle/busy state & clean output ring buffer (`peek`)
  - immediate turn cancellation via Escape (`interrupt`)
  - queued or immediate text injection (`inject`) with 100ms-separated CR submit
"""
from __future__ import annotations

import argparse
import collections
import fcntl
import json
import os
import pty
import re
import select
import signal
import socket
import struct
import sys
import termios
import threading
import time
import tty
from pathlib import Path
from typing import Any

from .config import AGY_FORCE_FILE_ENV, ensure_dirs, get_state_dir, real_home, write_json_atomic

ANSI_RE = re.compile(
    r"\x1b\[[0-9;<=>?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[()][AB012]"
    r"|\x1b[78DEHM=>]"
)
OSC_TITLE_RE = re.compile(rb"\x1b\]([012]);([^\x07\x1b]*)(?:\x07|\x1b\\)")
TERMINAL_NOISE_RE = re.compile(
    rb"\x1b\[(?:I|O|<[0-9;]*[Mm]|M...|[\d;]*R|\?[\d;]*c)"
    rb"|\x1b\][0-9]+;[^\x07\x1b]*(?:\x07|\x1b\\)"
)
TITLE_GLYPHS = frozenset("✳◐◑◒◓⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏●○◉◎⚡✦✧")
AGY_CREDITS_RE = re.compile(r"AI\s+Credits:\s*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
CLAUDE_LIMIT_RE = re.compile(r"(?:you've hit your limit|usage limit reached|limit reached[^\n]{0,40}resets[^\n]*)", re.IGNORECASE)
AGY_LOGIN_RE = re.compile(r"you\s+are\s+currently\s+not\s+signed\s+in|select\s+login\s+method", re.IGNORECASE)
AGY_SIGNED_IN_RE = re.compile(
    r"\?\s+for\s+shortcuts|remote\s+control\s+on\s+for\s+this\s+session|auto\s+mode:",
    re.IGNORECASE,
)
BLOCKING_DIALOG_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"allow\s+external\s+claude\.md|external\s+claude\.md\s+file\s+imports", re.IGNORECASE), "Allow external CLAUDE.md file imports"),
    (re.compile(r"do\s+you\s+trust\s+the\s+files\s+in\s+this\s+folder|quick\s+safety\s+check:\s*is\s+this\s+a\s+project", re.IGNORECASE), "Do you trust the files in this folder"),
    (re.compile(r"trust\s+this\s+folder\?|1\.\s*trust\s+and\s+continue|yes,\s*continue\s+in\s+this\s+directory", re.IGNORECASE), "Trust this folder (Codex)"),
    (re.compile(r"do\s+you\s+trust\s+the\s+contents", re.IGNORECASE), "Do you trust the contents (Antigravity)"),
    (re.compile(r"hooks\s*are\s*new\s*or\s*changed|trust\s*all\s*and\s*continue|continue\s*without\s*trusting", re.IGNORECASE), "Review hooks (Codex)"),
    (re.compile(r"skip\s*until\s*next\s*version", re.IGNORECASE), "Update available (Codex)"),
    (AGY_LOGIN_RE, "Antigravity login required"),
    (re.compile(r"bypass\s+permissions\s+mode.{0,120}yes,\s*i\s+accept", re.IGNORECASE | re.DOTALL), "Bypass permissions confirmation"),
    (re.compile(r"this\s+session\s+belongs\s+to\s+another\s+(?:account|organization)", re.IGNORECASE), "Session belongs to another account"),
    (re.compile(r"exit\s+claude\s+code.{0,200}(?:change\s+login|copy\s+to\s+|continue,\s+and\s+don't\s+ask)", re.IGNORECASE | re.DOTALL), "Session belongs to another account"),
)
STARTUP_CONFIRM_DIALOG_RE = re.compile(r"(?:e?nter\s+to\s+confirm)\s*[·•\-\|]\s*esc\s+to\s+exit", re.IGNORECASE)
INTERACTIVE_PROMPT_WAIT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"enter\s+to\s+confirm\s*[·•\-\|]\s*esc\s+to\s+(?:cancel|exit|skip)", re.IGNORECASE), "Interactive confirmation prompt"),
    (re.compile(r"enter\s+continue\s*[·•\-\|]\s*esc\s+(?:skip|cancel|use\s+session)", re.IGNORECASE), "Interactive selection prompt"),
    (re.compile(r"(?:allow\s+once|allow\s+always|yes,\s*allow|approve\s+this\s+(?:command|tool|action))", re.IGNORECASE), "Permission approval prompt"),
    (re.compile(r"do\s+you\s+want\s+to\s+(?:proceed|allow|run|continue)\?", re.IGNORECASE), "Confirmation question"),
    (re.compile(r"(?:^|\n)\s*[›>]?\s*1\.\s*(?:yes|allow|approve|trust|update)\b", re.IGNORECASE), "Numbered confirmation menu"),
)
_PASTE_ESCAPE_CHARS = frozenset(" '\"()[]{}&;|<>$!*?~#\\")


def escape_path_for_tui_paste(path: str) -> str:
    """Escape spaces and shell metacharacters with backslashes for terminal drag-and-drop image paste."""
    out: list[str] = []
    for ch in str(path):
        if ch in _PASTE_ESCAPE_CHARS:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def detect_interactive_prompt_waiting(
    lines: list[str],
    *,
    blocked_dialog: str | None = None,
    state: str | None = None,
) -> str | None:
    """Return a non-empty prompt label when sending Enter could answer an active question/permission prompt."""
    if blocked_dialog:
        return str(blocked_dialog)
    if state and str(state).startswith("blocked:"):
        return str(state)
    tail = "\n".join(str(ln) for ln in (lines or [])[-20:] if str(ln).strip())
    if not tail:
        return None
    for pat, label in BLOCKING_DIALOG_PATTERNS:
        if pat.search(tail):
            return label
    for pat, label in INTERACTIVE_PROMPT_WAIT_PATTERNS:
        if pat.search(tail):
            return label
    return None
CURSOR_LINE_BREAK_RE = re.compile(r"\x1b\[[0-9;]*[HfBEG]|\r")
CURSOR_SPACE_RE = re.compile(r"\x1b\[[0-9]*C")


def strip_ansi(text: str) -> str:
    """Remove ANSI/VT escape sequences and normalize carriage-return line updates."""
    cleaned = ANSI_RE.sub("", text)
    out_lines: list[str] = []
    for raw_line in cleaned.split("\n"):
        if "\r" in raw_line:
            parts = [p for p in raw_line.split("\r") if p]
            out_lines.append(parts[-1] if parts else "")
        else:
            out_lines.append(raw_line)
    return "\n".join(out_lines)


def strip_ansi_preserve_cursor_lines(text: str) -> str:
    """Strip ANSI while preserving Ink cursor-positioned rows (never discarding text before `\\r`)."""
    spaced = CURSOR_SPACE_RE.sub(" ", text)
    broken = CURSOR_LINE_BREAK_RE.sub("\n", spaced)
    return ANSI_RE.sub("", broken)


def _set_winsize(fd: int, rows: int, cols: int) -> None:
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    except OSError:
        pass


def _get_winsize(fd: int) -> tuple[int, int]:
    try:
        data = fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\x00" * 8)
        rows, cols, _, _ = struct.unpack("HHHH", data)
        return (rows or 40, cols or 120)
    except OSError:
        return (40, 120)


def build_child_env(
    base: Any,
    extra_env: dict[str, str] | None,
    *,
    name: str,
    cli: str,
    account: str,
    role: str,
) -> dict[str, str]:
    """Return the wrapped CLI's environment: inherited env + spawner `--env` pairs + Fleet identity."""
    child_env = dict(base)
    # Strip inherited SSH markers (e.g. iTerm2 started from an SSH shell) so local
    # GUI/LaunchAgent children like `agy` use macOS Keychain instead of file-only OAuth.
    for _ssh_var in ("SSH_CLIENT", "SSH_CONNECTION", "SSH_TTY"):
        child_env.pop(_ssh_var, None)
    extra = dict(extra_env or {})
    if cli == "codex" and "CODEX_HOME" not in extra:
        # The spawner pins non-default Codex accounts with `--env CODEX_HOME=...`; without one this is
        # the default ~/.codex account, so never let a stray inherited CODEX_HOME pick another login.
        child_env.pop("CODEX_HOME", None)
    if cli == "agy" and "HOME" not in extra:
        # The spawner pins extra agy accounts with `--env HOME=<account home>` plus file-only tokens; without
        # one this is the default account: real HOME and the default Keychain-backed login, never a stray
        # inherited account home or force-file flag.
        child_env["HOME"] = str(real_home())
        child_env.pop(AGY_FORCE_FILE_ENV, None)
    child_env.update(extra)
    child_env["FLEET_AGENT_SESSION"] = "1"
    child_env["FLEET_SESSION_NAME"] = name
    child_env["FLEET_CLI"] = cli
    child_env["FLEET_ACCOUNT"] = account
    child_env["FLEET_ROLE"] = role
    child_env["FLEET_STATE_DIR"] = str(get_state_dir())
    if not child_env.get("TERM") or child_env.get("TERM") in ("dumb", "unknown"):
        child_env["TERM"] = "xterm-256color"
    return child_env


class PtyHost:
    def __init__(
        self,
        name: str,
        cli: str,
        account: str,
        role: str,
        cwd: str,
        cmd: list[str],
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.name = name
        self.cli = cli
        self.account = account
        self.role = role
        self.cwd = cwd
        self.cmd = cmd
        self.extra_env = extra_env or {}

        ensure_dirs()
        sd = get_state_dir()
        self.sock_path = sd / "socks" / f"{name}.sock"
        self.session_file = sd / "sessions" / f"{name}.json"
        self.session_file.parent.mkdir(parents=True, exist_ok=True)
        safe_lock = "".join(c if c.isalnum() or c in "-_" else "_" for c in name.lower()) or "session"
        self.lock_path = sd / "locks" / f"session-{safe_lock}.lock"
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_fh: Any = None

        self.started_at = time.time()
        self.last_output_at = self.started_at
        self.last_input_at = 0.0
        self._is_resume_launch = any(tok in ("--resume", "-r", "--continue", "-c") for tok in (cmd or []))
        self.last_human_key_at = 0.0
        self._last_human_touch_at = 0.0
        self.human_draft_len = 0
        self._prompt_draft_text = ""
        self._prompt_draft_at = 0.0
        self.tty: str | None = None
        self.child_pid: int | None = None
        self.master_fd: int | None = None
        self.bracketed_paste = False
        self.stop_event = threading.Event()
        self.write_lock = threading.Lock()
        self.buf_lock = threading.Lock()
        self.human_lock = threading.Lock()
        self.ring_lines: collections.deque[str] = collections.deque(maxlen=600)
        self._partial_line = ""
        self._dialog_buf = ""
        self.raw_chunks: collections.deque[bytes] = collections.deque(maxlen=128)
        self.inbox: list[str] = []
        self.safe_inbox: list[tuple[str, float, str]] = []  # (text, min_quiet_sec, sender)
        self.owner_inbox: list[tuple[str, list[str]]] = []  # (text, image_paths) queued mid-turn without interrupting
        self.inbox_lock = threading.Lock()
        self._inject_grace_until = 0.0
        self._human_quiet_sec = 2.0
        self.blocked_dialog: str | None = None
        self.blocked_dialog_at: float = 0.0

    def is_busy(self) -> bool:
        now = time.time()
        if now < self._inject_grace_until:
            return True
        if now - self.last_output_at < 1.5:
            return True
        return False

    def is_human_typing(self) -> bool:
        """True ONLY while real keys were pressed within the last ~2s (never holds indefinitely)."""
        now = time.time()
        with self.human_lock:
            if self.last_human_key_at > 0 and (now - self.last_human_key_at) < self._human_quiet_sec:
                return True
        return False

    def is_input_empty(self) -> bool:
        with self.human_lock:
            return self.human_draft_len == 0 and not self._prompt_draft_text

    def remote_draft_quiet_age(self) -> float:
        now = time.time()
        with self.human_lock:
            latest = max(self.last_human_key_at, self._prompt_draft_at)
        if latest <= 0.0:
            return 9999.0
        return max(0.0, now - latest)

    def can_deliver_inbox(self) -> bool:
        if self.master_fd is None or self.blocked_dialog:
            return False
        return not self.is_human_typing()

    def can_deliver_safe_inbox(self, min_quiet_sec: float = 10.0) -> bool:
        """Strict guard for Remote-Control / chief-of-staff PTY fallback: empty input AND >= min_quiet_sec quiet."""
        if self.master_fd is None or self.blocked_dialog or self.is_busy():
            return False
        if self.is_human_typing() or not self.is_input_empty():
            return False
        return self.remote_draft_quiet_age() >= min_quiet_sec

    def current_state(self) -> str:
        if self.blocked_dialog:
            return "blocked:dialog"
        return "busy" if self.is_busy() else "idle"

    @staticmethod
    def _agy_login_resolved(dialog_buf: str, recent_tail: str) -> bool:
        """True when AGY's transient Keychain startup login splash has been superseded by a live signed-in prompt."""
        login_matches = list(AGY_LOGIN_RE.finditer(dialog_buf))
        signed_matches = list(AGY_SIGNED_IN_RE.finditer(dialog_buf))
        if login_matches:
            return bool(signed_matches) and signed_matches[-1].end() > login_matches[-1].end()
        tail_login = list(AGY_LOGIN_RE.finditer(recent_tail))
        tail_signed = list(AGY_SIGNED_IN_RE.finditer(recent_tail))
        if tail_login:
            return bool(tail_signed) and tail_signed[-1].end() > tail_login[-1].end()
        return bool(signed_matches or tail_signed)

    def _detect_blocking_dialog(self, recent_text: str, *, now: float | None = None) -> str | None:
        for pat, label in BLOCKING_DIALOG_PATTERNS:
            if pat.search(recent_text):
                return label
        ts = time.time() if now is None else now
        if self.last_input_at <= self.started_at and (ts - self.started_at) < 20.0:
            if STARTUP_CONFIRM_DIALOG_RE.search(recent_text):
                return "Startup confirmation dialog (Enter to confirm / Esc to exit)"
        return None

    def _touch_global_human_input(self, now: float) -> None:
        if now - self._last_human_touch_at < 0.25:
            return
        self._last_human_touch_at = now
        marker = get_state_dir() / "last_human_input"
        try:
            marker.write_text(f"{now:.3f}\n", encoding="utf-8")
        except OSError:
            pass

    def _note_human_input(self, data: bytes) -> None:
        """Track unsent human draft text & keystrokes on stdin so inbox injection never clobbers typing."""
        if not data:
            return
        now = time.time()
        if b"\x1b[200~" in data:
            cleaned = data.replace(b"\x1b[200~", b"").replace(b"\x1b[201~", b"")
            if cleaned:
                with self.human_lock:
                    self.human_draft_len += len(cleaned)
                    self.last_human_key_at = now
                self._touch_global_human_input(now)
            return

        cleaned = TERMINAL_NOISE_RE.sub(b"", data)
        if not cleaned:
            return

        # Strip CSI/SS3 navigation keys (arrows, home/end, etc.) while counting them as live typing activity
        saw_real_key = False
        i = 0
        n = len(cleaned)
        with self.human_lock:
            while i < n:
                b = cleaned[i]
                if b == 0x1B:
                    if i + 1 < n and cleaned[i + 1] == ord("["):
                        j = i + 2
                        while j < n and not (0x40 <= cleaned[j] <= 0x7E):
                            j += 1
                        i = j + 1 if j < n else n
                        saw_real_key = True
                        continue
                    if i + 1 < n and cleaned[i + 1] == ord("O"):
                        i = min(n, i + 3)
                        saw_real_key = True
                        continue
                    # Bare Escape: cancels/clears
                    self.human_draft_len = 0
                    self.last_human_key_at = now
                    saw_real_key = True
                    i += 1
                    continue
                if b in (0x0D, 0x0A):  # Enter: submitting prompt -> hand off to busy grace
                    self.human_draft_len = 0
                    self.last_human_key_at = 0.0
                    self._inject_grace_until = max(self._inject_grace_until, now + 2.0)
                    saw_real_key = True
                elif b in (0x03, 0x15, 0x04):  # Ctrl-C / Ctrl-U / Ctrl-D: line cleared
                    self.human_draft_len = 0
                    self.last_human_key_at = now
                    saw_real_key = True
                elif b in (0x7F, 0x08):  # Backspace
                    self.human_draft_len = max(0, self.human_draft_len - 1)
                    self.last_human_key_at = now
                    saw_real_key = True
                elif b == 0x17:  # Ctrl-W delete word
                    self.human_draft_len = max(0, self.human_draft_len - 4)
                    self.last_human_key_at = now
                    saw_real_key = True
                elif b >= 0x20:
                    self.human_draft_len += 1
                    self.last_human_key_at = now
                    saw_real_key = True
                i += 1
            if saw_real_key and self.last_human_key_at == 0.0 and self.human_draft_len == 0:
                pass
            elif saw_real_key:
                self.last_human_key_at = now
        if saw_real_key:
            self._touch_global_human_input(now)

    def _rewrite_osc_titles(self, chunk: bytes) -> bytes:
        """Keep the iTerm2 tab title pinned to `self.name` (preserving a single spinner glyph if any)."""
        if b"\x1b]" not in chunk:
            return chunk
        name_bytes = self.name.encode("utf-8", errors="replace")

        def _repl(m: re.Match[bytes]) -> bytes:
            code = m.group(1)
            raw_title = m.group(2).decode("utf-8", errors="replace").strip()
            prefix = b""
            if raw_title and raw_title[0] in TITLE_GLYPHS:
                prefix = (raw_title[0] + " ").encode("utf-8")
            return b"\x1b]" + code + b";" + prefix + name_bytes + b"\x07"

        return OSC_TITLE_RE.sub(_repl, chunk)

    def _record_meta(self, status_override: str | None = None) -> None:
        state = status_override or self.current_state()
        with self.inbox_lock:
            qlen = len(self.inbox) + len(self.safe_inbox) + len(self.owner_inbox)
        payload = {
            "name": self.name,
            "cli": self.cli,
            "account": self.account,
            "role": self.role,
            "cwd": self.cwd,
            "tty": self.tty,
            "host_pid": os.getpid(),
            "child_pid": self.child_pid,
            "sock_path": str(self.sock_path),
            "started_at": self.started_at,
            "last_output_at": self.last_output_at,
            "state": state,
            "blocked_dialog": self.blocked_dialog,
            "human_typing": self.is_human_typing(),
            "input_empty": self.is_input_empty(),
            "queue_len": qlen,
            "managed": True,
        }
        try:
            write_json_atomic(self.session_file, payload, mode=0o600)
        except OSError:
            pass

    @staticmethod
    def _is_submitted_echo_text(after: str) -> bool:
        """True when text after `❯` is a submitted Fleet/scrollback echo rather than an unsent human draft."""
        s = (after or "").strip()
        if not s:
            return True
        if s.startswith(('Try "', "Press ", "Ask ", "...", "…", "[Message from ", "[Fleet ")):
            return True
        if "[Message from " in s or "Never just stop." in s or "Treat it as a teammate" in s:
            return True
        return False

    def _update_prompt_draft_state(self, recent_lines: list[str], now: float) -> None:
        """Observe ONLY Claude's live bottom input box (`❯ ...`), ignoring echoed submitted scrollback."""
        if self.cli != "claude":
            return
        # Scan from bottom for the live `❯` input box line.
        # If we hit an assistant output line (`⏺`, `⎿`) or live spinner before seeing `❯`,
        # any `❯` further up is a submitted message echoed in scrollback, NOT an active draft!
        prompt_text: str | None = None
        for raw_ln in reversed(recent_lines[-12:]):
            ln = raw_ln.strip()
            if not ln:
                continue
            if ln.startswith(("⏺", "⎿")):
                # Reached assistant output above the bottom area without seeing a live `❯` draft
                prompt_text = ""
                break
            if ln.startswith("❯"):
                after = ln[1:].strip()
                if self._is_submitted_echo_text(after):
                    prompt_text = ""
                else:
                    prompt_text = after
                break
        if prompt_text is None:
            return
        with self.human_lock:
            prev = self._prompt_draft_text
            if prompt_text != prev:
                self._prompt_draft_text = prompt_text
                if prompt_text:
                    self._prompt_draft_at = now
                elif prev:
                    # Draft just cleared (submitted or erased): start quiet timer from now
                    self._prompt_draft_at = now
            elif prompt_text:
                self._prompt_draft_at = now
            # If the live bottom input box is empty (or assistant output resumed) and stdin has been quiet >= 5s,
            # clear any stale launch-time/terminal-reply `human_draft_len` latch so input_empty recovers cleanly.
            if not prompt_text and self.human_draft_len > 0 and (now - self.last_human_key_at) >= 5.0:
                self.human_draft_len = 0

    def _ingest_output(self, chunk: bytes) -> None:
        if b"\x1b[?2004h" in chunk:
            self.bracketed_paste = True
        if b"\x1b[?2004l" in chunk:
            self.bracketed_paste = False

        text = chunk.decode("utf-8", errors="replace")
        clean = strip_ansi(text)
        dialog_chunk = strip_ansi_preserve_cursor_lines(text)
        with self.buf_lock:
            self.raw_chunks.append(chunk)
            combined = self._partial_line + clean
            lines = combined.split("\n")
            partial = lines.pop()
            if len(partial) > 16384:
                partial = partial[-16384:]
            self._partial_line = partial
            for line in lines:
                self.ring_lines.append(line[-16384:] if len(line) > 16384 else line)
            if dialog_chunk.strip():
                self._dialog_buf = (self._dialog_buf + "\n" + dialog_chunk)[-8192:]

        if clean.strip() or dialog_chunk.strip():
            self.last_output_at = time.time()
            with self.buf_lock:
                tail_list = list(self.ring_lines)[-14:] + ([self._partial_line] if self._partial_line else [])
                recent_tail = "\n".join(tail_list)
                dialog_buf_snap = self._dialog_buf
                dialog_scan = recent_tail + "\n" + dialog_buf_snap
            self._update_prompt_draft_state(tail_list, self.last_output_at)
            found_dialog = self._detect_blocking_dialog(dialog_scan, now=self.last_output_at)
            if (
                self.cli == "agy"
                and found_dialog in (None, "Antigravity login required")
                and (
                    found_dialog == "Antigravity login required"
                    or self.blocked_dialog == "Antigravity login required"
                )
                and self._agy_login_resolved(dialog_buf_snap, recent_tail)
            ):
                # AGY's transient ~20ms Keychain startup login splash stays in the 8 KB
                # cursor-preserved `_dialog_buf` after auto-login completes; clear it so it
                # doesn't shadow the live signed-in prompt.
                self.blocked_dialog = None
                with self.buf_lock:
                    self._dialog_buf = ""
                found_dialog = None
            if found_dialog:
                self.blocked_dialog = found_dialog
                self.blocked_dialog_at = self.last_output_at
            elif self.blocked_dialog:
                if self.last_input_at > self.blocked_dialog_at:
                    self.blocked_dialog = None
                    with self.buf_lock:
                        self._dialog_buf = ""
            if self.cli == "agy":
                self._maybe_record_agy_usage(clean)
            elif self.cli == "claude":
                self._maybe_record_claude_limit(clean)

    def _maybe_record_claude_limit(self, clean_text: str) -> None:
        now = time.time()
        # During a `--resume` launch's initial screen replay (before any new input on the current account),
        # Claude Code redraws prior turns — including any old limit hit from a previous account.
        in_resume_replay = (
            self._is_resume_launch
            and self.last_input_at <= self.started_at
            and (now - self.started_at) < 15.0
        )
        try:
            from .usage import (
                _scoped_footer_disagrees_with_fresh_cache,
                _scoped_match_is_quoted_or_message,
                cached_scoped_limit_for_account,
                parse_claude_scoped_limit_text,
                record_scoped_limit_observation,
            )

            for obs in parse_claude_scoped_limit_text(clean_text):
                if in_resume_replay and obs.get("hit"):
                    continue
                cached_sc = cached_scoped_limit_for_account(self.account, obs["name"])
                if _scoped_footer_disagrees_with_fresh_cache(float(obs["percent"]), now, cached_sc):
                    continue
                record_scoped_limit_observation(
                    self.account,
                    obs["name"],
                    obs["percent"],
                    reset_text=obs.get("reset_text") or "",
                    observed_at=now,
                    session=self.name,
                    source="session-footer",
                )
        except Exception:
            _scoped_match_is_quoted_or_message = None  # type: ignore[assignment]

        if in_resume_replay:
            return
        m = CLAUDE_LIMIT_RE.search(clean_text)
        if not m:
            return
        if _scoped_match_is_quoted_or_message is not None and _scoped_match_is_quoted_or_message(
            clean_text, m.start(), m.end()
        ):
            return
        usage_file = get_state_dir() / "usage" / f"{self.account}.json"
        cur: dict[str, Any] = {}
        try:
            cur = json.loads(usage_file.read_text(encoding="utf-8"))
            if not isinstance(cur, dict):
                cur = {}
        except Exception:
            cur = {}
        cur["profile"] = self.account
        cur["seven_day_pct"] = 100.0
        cur["limit_hit"] = True
        cur["note"] = m.group(0).strip()[:140]
        cur["updated_at"] = time.time()
        try:
            write_json_atomic(usage_file, cur, mode=0o600)
        except OSError:
            pass

    def _maybe_record_agy_usage(self, clean_text: str) -> None:
        m_cr = AGY_CREDITS_RE.search(clean_text)
        if not m_cr:
            return
        acct = re.sub(r"[^A-Za-z0-9_.-]", "_", str(self.account or "agy")) or "agy"
        usage_file = get_state_dir() / "usage" / f"{acct}.json"
        cur: dict[str, Any] = {}
        try:
            cur = json.loads(usage_file.read_text(encoding="utf-8"))
        except Exception:
            cur = {}
        try:
            cur["ai_credits"] = float(m_cr.group(1))
        except ValueError:
            return
        cur["updated_at"] = time.time()
        try:
            write_json_atomic(usage_file, cur, mode=0o600)
        except OSError:
            pass

    def peek_lines(self, limit: int = 80) -> list[str]:
        with self.buf_lock:
            items = list(self.ring_lines)
            if self._partial_line:
                items.append(self._partial_line)
        return items[-max(1, min(limit, 600)) :]

    def _write_pty(self, data: bytes) -> None:
        if self.master_fd is None:
            raise RuntimeError("PTY not open")
        with self.write_lock:
            mv = memoryview(data)
            sent = 0
            while sent < len(mv):
                n = os.write(self.master_fd, mv[sent:])
                sent += n
        self.last_input_at = time.time()
        with self.buf_lock:
            self._dialog_buf = ""

    def send_interrupt(self) -> dict[str, Any]:
        """Cancel the current agent turn using Escape without terminating the TUI."""
        self._write_pty(b"\x1b")
        # Give the CLI up to 1.0s to wind down spinner output after Escape
        deadline = time.time() + 1.0
        time.sleep(0.25)
        while time.time() < deadline:
            if time.time() - self.last_output_at >= 0.35:
                break
            time.sleep(0.1)
        self._record_meta("idle")
        return {"ok": True, "interrupted": True, "name": self.name}

    def _deliver_text_now(self, text: str) -> None:
        payload = text.rstrip("\r\n")
        encoded = payload.encode("utf-8")
        self._inject_grace_until = time.time() + 2.0
        if self.bracketed_paste:
            self._write_pty(b"\x1b[200~" + encoded + b"\x1b[201~")
        else:
            self._write_pty(encoded)
        # Critical: submit CR as a separate write after 100ms so Ink/Ratatui TUIs don't swallow it.
        time.sleep(0.10)
        self._write_pty(b"\r")
        self.last_output_at = time.time()
        self._record_meta("busy")

    def _deliver_owner_now(self, body: str, imgs: list[str]) -> None:
        """Paste each image path in its own bracketed paste, then text, then separate CR >= 100ms later."""
        self._inject_grace_until = time.time() + 3.0
        for img_p in imgs:
            esc = escape_path_for_tui_paste(img_p).encode("utf-8")
            if self.bracketed_paste:
                self._write_pty(b"\x1b[200~" + esc + b"\x1b[201~")
            else:
                self._write_pty(esc + b" ")
            # Give Codex/Claude TUI paste handler time to attach `[Image #N]` before the next paste.
            time.sleep(0.15)

        if body:
            out_body = (" " + body) if imgs and not body.startswith((" ", "\n")) else body
            enc_body = out_body.encode("utf-8")
            if self.bracketed_paste:
                self._write_pty(b"\x1b[200~" + enc_body + b"\x1b[201~")
            else:
                self._write_pty(enc_body)

        # Critical terminal-safety rule: CR in a separate os.write >= 100ms after closing `\x1b[201~`.
        time.sleep(0.15)
        self._write_pty(b"\r")
        self.last_output_at = time.time()
        self._record_meta("busy")

    def inject_owner(
        self,
        text: str,
        *,
        image_paths: list[str] | None = None,
        queue_if_busy: bool = True,
        reject_if_draft: bool = True,
    ) -> dict[str, Any]:
        """Deliver bare owner input (and optional TUI image attachments) directly into the child PTY.

        Never adds `[Message from ...]`, interrupt wrappers, or Claude UDS peer envelopes.
        Refuses before writing any bytes if the seat is at a prompt/permission dialog (`seat_waiting`)
        or has unsent human draft text (`seat_busy`, `why="draft"`). If the seat is mid-turn and
        `queue_if_busy` is True, queues like a typed owner message without interrupting.
        """
        cur_state = self.current_state()
        waiting = detect_interactive_prompt_waiting(
            self.peek_lines(25),
            blocked_dialog=self.blocked_dialog,
            state=cur_state,
        )
        if waiting:
            return {
                "ok": False,
                "reason": "seat_waiting",
                "dialog": waiting,
                "error": f"Seat '{self.name}' is waiting at a prompt ({waiting}); refusing to press Enter",
            }
        if reject_if_draft and (not self.is_input_empty() or self.is_human_typing()):
            return {
                "ok": False,
                "reason": "seat_busy",
                "why": "draft",
                "error": f"Seat '{self.name}' has unsent draft text or active typing",
            }
        imgs = [str(p) for p in (image_paths or []) if str(p).strip()]
        body = str(text or "").rstrip("\r\n")
        if not imgs and not body:
            return {"ok": False, "reason": "empty_payload", "error": "Nothing to send"}
        if self.master_fd is None:
            return {"ok": False, "reason": "pty_not_open", "error": "PTY not open"}
        if imgs and self.cli == "codex" and not self.bracketed_paste:
            return {
                "ok": False,
                "reason": "bracketed_paste_disabled",
                "error": "Bracketed paste is not enabled on this Codex TUI",
            }

        if cur_state not in ("idle", "idle+bg"):
            if queue_if_busy:
                with self.inbox_lock:
                    self.owner_inbox.append((body, imgs))
                    qlen = len(self.inbox) + len(self.safe_inbox) + len(self.owner_inbox)
                self._record_meta()
                return {
                    "ok": True,
                    "delivered": False,
                    "queued": True,
                    "queue_len": qlen,
                    "attached_images": len(imgs),
                    "delivered_via": "pty-owner-queue",
                }
            return {
                "ok": False,
                "reason": "seat_busy",
                "why": "turn",
                "error": f"Seat '{self.name}' is in the middle of something. Try again when it's idle.",
            }

        self._deliver_owner_now(body, imgs)
        return {
            "ok": True,
            "delivered": True,
            "queued": False,
            "attached_images": len(imgs),
            "delivered_via": "pty-owner-attachments" if imgs else "pty-owner-bare",
        }

    def _try_claude_uds_delivery(self, text: str, *, sender: str = "fleet", interrupt: bool = False) -> dict[str, Any] | None:
        """Deliver to child Claude Code via its native inter-session UDS socket (zero bytes written to PTY)."""
        if self.cli != "claude" or not self.child_pid or not text.strip():
            return None
        try:
            from .messaging import _claude_peer_token, _send_claude_uds, _find_claude_uds_for_pid

            info = _find_claude_uds_for_pid(int(self.child_pid))
            if not info:
                return None
            uds_sock, sdir, sid = info
            if not uds_sock or not os.path.exists(uds_sock):
                return None
            token = _claude_peer_token(Path(sdir), int(self.child_pid), uds_sock)
            if not token:
                return None
            # Deliver `interrupt=True` directly via Claude UDS `priority="now"` between tool calls —
            # NEVER send raw PTY Escape mid-tool (which makes Claude think the owner cancelled the tool).
            from .owner import is_owner_sender

            clean_sender = (sender or "fleet").strip() or "fleet"
            is_owner = is_owner_sender(clean_sender)
            delivered_text = text
            if interrupt and not is_owner and not text.lstrip().startswith("[Fleet interrupt from "):
                delivered_text = (
                    f"[Fleet interrupt from {clean_sender}, not the owner: "
                    "delivered with priority=now between tool calls (if any tool call was cancelled, "
                    f"it was this message, not the owner; re-run it if still needed)]\n{text}"
                )
            res = _send_claude_uds(
                uds_sock,
                token,
                sid,
                delivered_text,
                sender=clean_sender,
                priority="now" if interrupt else "next",
            )
            return {
                "ok": True,
                "delivered": True,
                "interrupted": bool(interrupt),
                "queued": False,
                "delivered_via": "claude-uds",
                "reply": res.get("reply", ""),
            }
        except Exception:
            return None

    def inject(
        self,
        text: str,
        interrupt: bool = False,
        *,
        sender: str = "fleet",
        safe_queue: bool = False,
        min_quiet_sec: float = 10.0,
        force_pty: bool = False,
    ) -> dict[str, Any]:
        # Defense-in-depth: for Claude sessions, ALWAYS route through native Claude Code UDS first
        # (even if called by an older in-memory MCP server!) so text is NEVER spliced into the owner's draft.
        if self.cli == "claude" and not force_pty and text.strip():
            uds_res = self._try_claude_uds_delivery(text, sender=sender, interrupt=interrupt)
            if uds_res is not None:
                return uds_res

        # Only queue when the child PTY is genuinely unreachable (not yet open).
        if self.master_fd is None:
            with self.inbox_lock:
                self.inbox.append(text)
                qlen = len(self.inbox) + len(self.safe_inbox)
            self._record_meta()
            return {"ok": True, "delivered": False, "queued": True, "queue_len": qlen}

        if interrupt:
            self.send_interrupt()
            with self.inbox_lock:
                queued = self.inbox[:]
                self.inbox.clear()
            from .owner import is_owner_sender

            clean_sender = (sender or "fleet").strip() or "fleet"
            is_owner = is_owner_sender(clean_sender)
            body = text
            if body.strip() and not is_owner and not body.lstrip().startswith("[Fleet interrupt from "):
                body = (
                    f"[Fleet interrupt from {clean_sender}, not the owner: "
                    "the tool call you were running was cancelled by this message; re-run it if still needed]\n"
                    f"{body}"
                )
            combined = "\n\n".join(queued + ([body] if body else [])) if queued else body
            self._deliver_text_now(combined)
            return {"ok": True, "delivered": True, "interrupted": True, "queued": False}

        # Fallback guard when native Claude UDS isn't available for chief-of-staff or Remote Control sessions:
        # NEVER inject into a non-empty prompt or while a remote/local draft was active within `min_quiet_sec` (~10s).
        from .owner import role_name

        effective_safe = bool(safe_queue) or (
            self.cli == "claude" and not force_pty and self.name.lower() == role_name("supervisor").lower()
        )
        if effective_safe and not self.can_deliver_safe_inbox(min_quiet_sec):
            with self.inbox_lock:
                self.safe_inbox.append((text, float(min_quiet_sec), sender))
                qlen = len(self.inbox) + len(self.safe_inbox)
            self._record_meta()
            return {
                "ok": True,
                "delivered": False,
                "queued": True,
                "queue_len": qlen,
                "delivered_via": "pty-safe-queue",
                "reason": f"Waiting for empty input and {int(min_quiet_sec)}s quiet before PTY fallback",
            }

        # At most a brief <=2s pause ONLY while real keys were pressed in the last ~2s;
        # always deliver directly into the PTY even mid-turn (AGY/Codex queue mid-turn input natively).
        if self.is_human_typing():
            wait_deadline = time.time() + self._human_quiet_sec
            while time.time() < wait_deadline and self.is_human_typing():
                time.sleep(0.1)

        with self.inbox_lock:
            queued = self.inbox[:]
            self.inbox.clear()
        combined = "\n\n".join(queued + [text]) if queued else text
        try:
            self._deliver_text_now(combined)
            return {"ok": True, "delivered": True, "interrupted": False, "queued": False}
        except OSError:
            with self.inbox_lock:
                self.inbox.append(combined)
                qlen = len(self.inbox) + len(self.safe_inbox)
            self._record_meta()
            return {"ok": True, "delivered": False, "queued": True, "queue_len": qlen}

    def _drain_loop(self) -> None:
        last_hb = 0.0
        while not self.stop_event.is_set():
            time.sleep(0.15)
            now = time.time()
            # 0. Drain queued owner sends (text + image attachments) once idle, empty input, and not at a prompt
            if (
                self.master_fd is not None
                and self.current_state() in ("idle", "idle+bg")
                and self.is_input_empty()
                and not self.is_human_typing()
                and detect_interactive_prompt_waiting(
                    self.peek_lines(25), blocked_dialog=self.blocked_dialog, state=self.current_state()
                )
                is None
            ):
                owner_item: tuple[str, list[str]] | None = None
                with self.inbox_lock:
                    if self.owner_inbox:
                        owner_item = self.owner_inbox.pop(0)
                if owner_item is not None:
                    try:
                        self._deliver_owner_now(owner_item[0], owner_item[1])
                    except OSError:
                        with self.inbox_lock:
                            self.owner_inbox.insert(0, owner_item)
                    last_hb = now
                    continue

            # 1. Drain safe_inbox (preferring native Claude UDS if it came online, else only when input empty + >=10s quiet)
            safe_batch: list[tuple[str, float, str]] = []
            with self.inbox_lock:
                if self.safe_inbox:
                    min_q = max(item[1] for item in self.safe_inbox)
                    if self.cli == "claude" or self.can_deliver_safe_inbox(min_q):
                        safe_batch = self.safe_inbox[:]
            if safe_batch:
                if self.cli == "claude":
                    # Try UDS first without touching PTY even while the owner is typing!
                    uds_ok_count = 0
                    for txt, _, snd in safe_batch:
                        if self._try_claude_uds_delivery(txt, sender=snd, interrupt=False) is not None:
                            uds_ok_count += 1
                        else:
                            break
                    if uds_ok_count:
                        with self.inbox_lock:
                            del self.safe_inbox[:uds_ok_count]
                        self._record_meta()
                        last_hb = now
                        continue
                min_q = max(item[1] for item in safe_batch)
                if self.can_deliver_safe_inbox(min_q):
                    with self.inbox_lock:
                        drained = [item[0] for item in self.safe_inbox]
                        self.safe_inbox.clear()
                    if drained:
                        try:
                            self._deliver_text_now("\n\n".join(drained))
                        except OSError:
                            pass
                        last_hb = now
                        continue

            # 2. Drain normal inbox (AGY / Codex / unreachable-PTY buffer)
            if self.can_deliver_inbox():
                with self.inbox_lock:
                    if self.inbox:
                        msg = "\n\n".join(self.inbox)
                        self.inbox.clear()
                    else:
                        msg = None
                if msg is not None:
                    try:
                        self._deliver_text_now(msg)
                    except OSError:
                        pass
                    last_hb = now
                    continue
            if now - last_hb >= 1.5:
                self._record_meta()
                last_hb = now

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            chunks = []
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
            raw = b"".join(chunks).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
            if not raw:
                return
            req = json.loads(raw)
            op = req.get("op")
            if op == "ping":
                resp: dict[str, Any] = {"ok": True, "name": self.name, "child_pid": self.child_pid}
            elif op == "status":
                with self.inbox_lock:
                    qlen = len(self.inbox) + len(self.safe_inbox)
                non_empty = [ln.strip() for ln in self.peek_lines(20) if ln.strip()]
                resp = {
                    "ok": True,
                    "name": self.name,
                    "cli": self.cli,
                    "account": self.account,
                    "role": self.role,
                    "cwd": self.cwd,
                    "tty": self.tty,
                    "host_pid": os.getpid(),
                    "child_pid": self.child_pid,
                    "state": self.current_state(),
                    "blocked_dialog": self.blocked_dialog,
                    "human_typing": self.is_human_typing(),
                    "human_draft_len": self.human_draft_len,
                    "input_empty": self.is_input_empty(),
                    "prompt_draft_len": len(self._prompt_draft_text),
                    "prompt_draft_preview": self._prompt_draft_text[:120],
                    "remote_draft_quiet_sec": round(self.remote_draft_quiet_age(), 2),
                    "queue_len": qlen,
                    "last_output_at": self.last_output_at,
                    "started_at": self.started_at,
                    "last_line": non_empty[-1][:140] if non_empty else "",
                    "supports_attachments": True,
                    "bracketed_paste": bool(self.bracketed_paste),
                }
            elif op == "peek":
                lines = self.peek_lines(int(req.get("lines") or 80))
                resp = {"ok": True, "name": self.name, "lines": lines, "state": self.current_state(), "blocked_dialog": self.blocked_dialog}
            elif op == "probe_documents":
                docs_dir = os.path.expanduser("~/Documents")
                docs_ok = False
                docs_err: str | None = None
                docs_errno: int | None = None
                try:
                    with os.scandir(docs_dir) as it:
                        next(it, None)
                    docs_ok = True
                except OSError as exc:
                    docs_ok = False
                    docs_err = str(exc)
                    docs_errno = exc.errno
                cwd_ok = False
                try:
                    if self.cwd:
                        os.stat(self.cwd)
                        cwd_ok = True
                except OSError:
                    cwd_ok = False
                resp = {
                    "ok": bool(docs_ok and (cwd_ok or not self.cwd)),
                    "name": self.name,
                    "documents_readable": docs_ok,
                    "cwd_readable": cwd_ok,
                    "error": docs_err,
                    "errno": docs_errno,
                }
            elif op == "probe_fleet_list":
                try:
                    from . import mcp_server as _mcp

                    fl_res = _mcp.handle_tool_call("fleet_list", {})
                    rows = fl_res.get("sessions") if isinstance(fl_res, dict) else None
                    if not isinstance(rows, list):
                        resp = {"ok": False, "name": self.name, "error": "fleet_list returned no sessions list"}
                    else:
                        me_low = self.name.strip().lower()
                        hit = next(
                            (r for r in rows if isinstance(r, dict) and str(r.get("name") or "").strip().lower() == me_low),
                            None,
                        )
                        hit_state = str((hit or {}).get("state") or "")
                        resp = {
                            "ok": hit is not None and hit_state.strip().lower() != "blocked:auth",
                            "name": self.name,
                            "session_count": len(rows),
                            "self_present": hit is not None,
                            "self_state": hit_state or None,
                            "self_blocked_auth": hit_state.strip().lower() == "blocked:auth",
                        }
                except Exception as exc:
                    resp = {"ok": False, "name": self.name, "error": str(exc)[:200]}
            elif op == "interrupt":
                resp = self.send_interrupt()
            elif op == "inject":
                resp = self.inject(
                    str(req.get("text") or ""),
                    interrupt=bool(req.get("interrupt")),
                    sender=str(req.get("sender") or "fleet"),
                    safe_queue=bool(req.get("safe_queue", False)),
                    min_quiet_sec=float(req.get("min_quiet_sec") or 10.0),
                    force_pty=bool(req.get("force_pty", False)),
                )
            elif op == "inject_owner":
                raw_imgs = req.get("image_paths")
                img_list = [str(p) for p in raw_imgs if isinstance(p, str) and p.strip()] if isinstance(raw_imgs, list) else []
                resp = self.inject_owner(
                    str(req.get("text") or ""),
                    image_paths=img_list,
                    queue_if_busy=bool(req.get("queue_if_busy", True)),
                    reject_if_draft=bool(req.get("reject_if_draft", True)),
                )
            elif op == "kill":
                if self.child_pid:
                    os.kill(self.child_pid, signal.SIGTERM)
                resp = {"ok": True, "killed": True}
            else:
                resp = {"ok": False, "error": f"unknown op: {op}"}
            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        except Exception as e:
            try:
                conn.sendall((json.dumps({"ok": False, "error": str(e)}) + "\n").encode("utf-8"))
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _bind_listener(self) -> tuple[socket.socket, int]:
        if self.sock_path.exists() or self.sock_path.is_symlink():
            try:
                self.sock_path.unlink()
            except OSError:
                pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        srv.listen(32)
        srv.settimeout(0.5)
        try:
            ino = int(self.sock_path.stat().st_ino)
        except OSError:
            ino = -1
        return srv, ino

    def _socket_server(self) -> None:
        srv, bound_ino = self._bind_listener()
        last_check = time.monotonic()
        try:
            while not self.stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    # Self-heal if our socket path was ever unlinked or overwritten externally while we hold the lock
                    now_m = time.monotonic()
                    if (now_m - last_check) >= 5.0:
                        last_check = now_m
                        try:
                            cur_ino = int(self.sock_path.stat().st_ino)
                        except OSError:
                            cur_ino = -2
                        if bound_ino > 0 and cur_ino != bound_ino:
                            try:
                                srv.close()
                            except OSError:
                                pass
                            try:
                                srv, bound_ino = self._bind_listener()
                            except OSError:
                                break
                    continue
                except OSError:
                    break
                t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
                t.start()
        finally:
            try:
                srv.close()
            except OSError:
                pass
            try:
                if bound_ino > 0 and self.sock_path.exists() and int(self.sock_path.stat().st_ino) == bound_ino:
                    self.sock_path.unlink()
            except OSError:
                pass

    def _acquire_session_lock(self) -> bool:
        """Acquire an exclusive non-blocking lock per session name so duplicate tabs/fallbacks never collide."""
        fh = open(self.lock_path, "a+")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        try:
            fh.seek(0)
            fh.truncate()
            fh.write(f"{os.getpid()}\n")
            fh.flush()
        except OSError:
            pass
        self._lock_fh = fh
        return True

    def _release_session_lock(self) -> None:
        fh = self._lock_fh
        self._lock_fh = None
        if fh is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                fh.close()
            except OSError:
                pass

    def run(self) -> int:
        if not self._acquire_session_lock():
            sys.stderr.write(f"[fleetd.pty_host] refusing duplicate session '{self.name}': active lock held at {self.lock_path}\n")
            sys.stderr.flush()
            return 2

        try:
            from .pins import pin_self, start_pin_child_thread

            pin_self()
        except Exception:
            start_pin_child_thread = None  # type: ignore[assignment]

        is_tty = os.isatty(0)
        if is_tty:
            try:
                self.tty = os.ttyname(0)
            except OSError:
                self.tty = None
        rows, cols = _get_winsize(0) if is_tty else (40, 120)
        saved_termios = termios.tcgetattr(0) if is_tty else None

        child_env = build_child_env(
            os.environ,
            self.extra_env,
            name=self.name,
            cli=self.cli,
            account=self.account,
            role=self.role,
        )

        pid, master_fd = pty.fork()
        if pid == 0:
            try:
                os.chdir(self.cwd)
            except OSError:
                pass
            # Run session CLIs (claude, agy, codex) and all builds/tests they spawn at nice 10
            # so fleetd (nice 0) and the owner's phone UI stay responsive under heavy machine load.
            try:
                target_nice = int(os.environ.get("FLEET_SESSION_NICE", "10"))
                cur_nice = os.getpriority(os.PRIO_PROCESS, 0)
                if cur_nice < target_nice:
                    os.setpriority(os.PRIO_PROCESS, 0, target_nice)
            except (OSError, ValueError):
                pass
            os.execvpe(self.cmd[0], self.cmd, child_env)
            os._exit(127)

        self.child_pid = pid
        self.master_fd = master_fd
        _set_winsize(master_fd, rows, cols)
        self._record_meta("idle")
        if start_pin_child_thread is not None:
            try:
                start_pin_child_thread(pid)
            except Exception:
                pass

        def on_winch(_sig: int, _frame: Any) -> None:
            if is_tty and self.master_fd is not None:
                r, c = _get_winsize(0)
                _set_winsize(self.master_fd, r, c)
                try:
                    os.kill(pid, signal.SIGWINCH)
                except OSError:
                    pass

        old_winch = signal.signal(signal.SIGWINCH, on_winch)

        def on_term(_sig: int, _frame: Any) -> None:
            self.stop_event.set()
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass

        old_term = signal.signal(signal.SIGTERM, on_term)

        if is_tty:
            tty.setraw(0)
            try:
                os.write(1, f"\x1b]1;{self.name}\x07\x1b]2;{self.name}\x07".encode("utf-8"))
            except OSError:
                pass

        sock_thread = threading.Thread(target=self._socket_server, daemon=True)
        sock_thread.start()
        drain_thread = threading.Thread(target=self._drain_loop, daemon=True)
        drain_thread.start()

        exit_code = 0
        try:
            watch_fds = [master_fd] + ([0] if is_tty else [])
            while True:
                try:
                    rlist, _, _ = select.select(watch_fds, [], [], 0.25)
                except InterruptedError:
                    continue
                if master_fd in rlist:
                    try:
                        data = os.read(master_fd, 16384)
                    except OSError:
                        data = b""
                    if not data:
                        break
                    self._ingest_output(data)
                    if is_tty:
                        try:
                            os.write(1, self._rewrite_osc_titles(data))
                        except OSError:
                            pass
                if is_tty and 0 in rlist:
                    try:
                        user_data = os.read(0, 4096)
                    except OSError:
                        user_data = b""
                    if not user_data:
                        watch_fds = [master_fd]
                    else:
                        self._note_human_input(user_data)
                        self._write_pty(user_data)

                done_pid, status = os.waitpid(pid, os.WNOHANG)
                if done_pid == pid:
                    exit_code = os.waitstatus_to_exitcode(status)
                    break
                if self.stop_event.is_set():
                    break
        finally:
            self.stop_event.set()
            signal.signal(signal.SIGWINCH, old_winch)
            signal.signal(signal.SIGTERM, old_term)
            if saved_termios is not None:
                try:
                    termios.tcsetattr(0, termios.TCSADRAIN, saved_termios)
                except OSError:
                    pass
            try:
                os.close(master_fd)
            except OSError:
                pass
            if self.child_pid:
                for _ in range(15):
                    try:
                        wpid, wstatus = os.waitpid(pid, os.WNOHANG)
                        if wpid == pid:
                            exit_code = os.waitstatus_to_exitcode(wstatus)
                            break
                    except ChildProcessError:
                        break
                    time.sleep(0.1)
                else:
                    try:
                        os.kill(pid, signal.SIGKILL)
                        _, wstatus = os.waitpid(pid, 0)
                        exit_code = os.waitstatus_to_exitcode(wstatus)
                    except (OSError, ChildProcessError):
                        pass
            uptime = time.time() - self.started_at
            if not is_tty and (exit_code != 0 or uptime < 60.0):
                try:
                    ts = time.strftime("%Y-%m-%d %H:%M:%S")
                    sys.stderr.write(
                        f"[fleetd.pty_host] {ts} headless exit name={self.name} cli={self.cli} "
                        f"account={self.account} exit_code={exit_code} uptime={uptime:.2f}s "
                        f"blocked_dialog={self.blocked_dialog!r}\n"
                    )
                    tail = [ln.strip() for ln in self.peek_lines(25) if ln.strip()]
                    if not tail:
                        with self.buf_lock:
                            tail = [ln.strip() for ln in self._dialog_buf.splitlines() if ln.strip()]
                    for ln in tail[-20:]:
                        sys.stderr.write(f"  | {ln[:240]}\n")
                    sys.stderr.flush()
                except Exception:
                    pass
            try:
                if self.session_file.exists():
                    self.session_file.unlink()
            except OSError:
                pass
            self._release_session_lock()
        return exit_code


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fleet PTY host wrapper")
    ap.add_argument("--name", required=True)
    ap.add_argument("--cli", required=True)
    ap.add_argument("--account", required=True)
    ap.add_argument("--role", default="worker")
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--env", action="append", default=[])
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.exit("pty_host requires target command after --")
    extra_env = {}
    for item in args.env:
        if "=" in item:
            k, v = item.split("=", 1)
            extra_env[k] = v
    host = PtyHost(
        name=args.name,
        cli=args.cli,
        account=args.account,
        role=args.role,
        cwd=args.cwd,
        cmd=cmd,
        extra_env=extra_env,
    )
    return host.run()


if __name__ == "__main__":
    raise SystemExit(main())
