"""iTerm2 AppleScript orchestration without stealing active focus or triggering TCC popups."""
from __future__ import annotations

import ctypes
import os
import shlex
import subprocess
import sys
import time
from typing import Iterable

from .config import get_state_dir


def can_automate_iterm_without_prompt() -> tuple[bool, str]:
    """Non-blocking macOS TCC check: returns True only if Automation for iTerm2 is already allowed."""
    if sys.platform != "darwin":
        return False, "iterm_automation_unavailable(non-darwin)"
    try:
        cs = ctypes.cdll.LoadLibrary("/System/Library/Frameworks/CoreServices.framework/CoreServices")

        class _AEDesc(ctypes.Structure):
            _fields_ = [("descriptorType", ctypes.c_uint32), ("dataHandle", ctypes.c_void_p)]

        def _fourcc(s: str) -> int:
            return int.from_bytes(s.encode("ascii"), "big")

        desc = _AEDesc()
        bundle_id = b"com.googlecode.iterm2"
        cs.AECreateDesc(_fourcc("bund"), ctypes.c_char_p(bundle_id), len(bundle_id), ctypes.byref(desc))
        cs.AEDeterminePermissionToAutomateTarget.argtypes = [
            ctypes.POINTER(_AEDesc),
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_bool,
        ]
        cs.AEDeterminePermissionToAutomateTarget.restype = ctypes.c_int32
        rc = int(cs.AEDeterminePermissionToAutomateTarget(ctypes.byref(desc), _fourcc("wild"), _fourcc("wild"), False))
        cs.AEDisposeDesc(ctypes.byref(desc))
        if rc == 0:
            return True, "ok"
        return False, f"iterm_automation_unavailable(rc={rc})"
    except Exception as e:
        return False, f"iterm_automation_check_error({e})"


def _osa_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _wrap_tab_command(cmd: str) -> str:
    """Wrap a shell command for iTerm2 `command` so zsh sources login PATH and execs directly."""
    return f"/bin/zsh -lc {shlex.quote(cmd)}"


def wait_for_human_typing_pause(quiet_sec: float = 2.5, max_wait_sec: float = 10.0) -> None:
    """Wait briefly if the owner recently pressed a key in any managed Fleet terminal."""
    marker = get_state_dir() / "last_human_input"
    deadline = time.time() + max_wait_sec
    while time.time() < deadline:
        try:
            age = time.time() - marker.stat().st_mtime
        except OSError:
            return
        if age >= quiet_sec:
            return
        time.sleep(min(0.25, max(0.05, quiet_sec - age)))


def build_open_tabs_script(tabs: Iterable[tuple[str, str]], new_window: bool = False) -> str:
    """Build AppleScript opening titled auto-closing iTerm2 tabs while minimizing focus disruption.

    Each tab launches directly via `command` (no interactive shell, no `write text`, no `delay`),
    so stray keystrokes cannot corrupt the command and closing the child closes the tab cleanly.
    """
    tab_list = list(tabs)
    if not tab_list:
        return 'tell application "iTerm2"\nend tell'

    lines = ['tell application "iTerm2"']
    if new_window:
        first_title, first_cmd = tab_list[0]
        lines.append("activate")
        lines.append(f"set w to (create window with default profile command {_osa_str(_wrap_tab_command(first_cmd))})")
        lines.append(f"tell current session of w to set name to {_osa_str(first_title)}")
        for title, cmd in tab_list[1:]:
            lines.append(
                f"tell w to set t to (create tab with default profile command {_osa_str(_wrap_tab_command(cmd))})"
            )
            lines.append(f"tell current session of t to set name to {_osa_str(title)}")
    else:
        lines += [
            "set prevTab to missing value",
            "if (count of windows) is 0 then",
            f"  set w to (create window with default profile command {_osa_str(_wrap_tab_command(tab_list[0][1]))})",
            f"  tell current session of w to set name to {_osa_str(tab_list[0][0])}",
        ]
        for title, cmd in tab_list[1:]:
            lines += [
                f"  tell w to set t to (create tab with default profile command {_osa_str(_wrap_tab_command(cmd))})",
                f"  tell current session of t to set name to {_osa_str(title)}",
            ]
        lines += [
            "else",
            "  set w to current window",
            '  set prevUid to ""',
            "  try",
            "    set prevUid to (unique ID of current session of w)",
            "  end try",
        ]
        for title, cmd in tab_list:
            lines += [
                f"  tell w to set t to (create tab with default profile command {_osa_str(_wrap_tab_command(cmd))})",
                "  try",
                '    if prevUid is not "" then',
                "      repeat with tPrev in tabs of w",
                "        repeat with sPrev in sessions of tPrev",
                "          if (unique ID of sPrev) is prevUid then",
                "            tell tPrev to select",
                "            exit repeat",
                "          end if",
                "        end repeat",
                "      end repeat",
                "    end if",
                "  end try",
                "  try",
                f"    tell current session of t to set name to {_osa_str(title)}",
                "  end try",
            ]
        lines.append("end if")
    lines.append("end tell")
    return "\n".join(lines)


def open_tabs(
    tabs: Iterable[tuple[str, str]],
    new_window: bool = False,
    allow_prompt: bool = False,
    respect_typing_pause: bool = True,
) -> tuple[bool, str]:
    """Execute AppleScript to open titled iTerm2 tabs without triggering blocking TCC dialogs."""
    if not allow_prompt:
        ok_tcc, reason = can_automate_iterm_without_prompt()
        if not ok_tcc:
            return False, reason
    if not new_window and respect_typing_pause:
        wait_for_human_typing_pause()
    script = build_open_tabs_script(tabs, new_window=new_window)
    try:
        r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=12.0)
    except subprocess.TimeoutExpired:
        return (
            False,
            "osascript timed out (check macOS System Settings -> Privacy & Security -> Automation -> allow iTerm2)",
        )
    if r.returncode != 0:
        return False, r.stderr.strip() or f"osascript exited {r.returncode}"
    return True, "ok"


def build_close_tab_by_tty_script(tty_path: str) -> str:
    """Build AppleScript to close the session matching `tty_path` and restore focus by immutable session unique ID."""
    tty_norm = tty_path if tty_path.startswith("/dev/") else f"/dev/{tty_path}"
    return "\n".join(
        [
            'tell application "iTerm2"',
            "  repeat with w in windows",
            '    set activeUid to ""',
            "    try",
            "      set activeUid to (unique ID of current session of w)",
            "    end try",
            "    repeat with t in tabs of w",
            "      repeat with s in sessions of t",
            "        try",
            f"          if (tty of s) is {_osa_str(tty_norm)} then",
            "            set closingUid to (unique ID of s)",
            "            tell s to close",
            "            try",
            '              if activeUid is not "" and activeUid is not closingUid then',
            "                repeat with t2 in tabs of w",
            "                  repeat with s2 in sessions of t2",
            "                    if (unique ID of s2) is activeUid then",
            "                      tell t2 to select",
            '                      return "closed"',
            "                    end if",
            "                  end repeat",
            "                end repeat",
            "              end if",
            "            end try",
            '            return "closed"',
            "          end if",
            "        end try",
            "      end repeat",
            "    end repeat",
            "  end repeat",
            '  return "not_found"',
            "end tell",
        ]
    )


def close_tab_by_tty(tty_path: str) -> bool:
    """Close the iTerm2 session/tab matching `tty_path` without shifting the active tab."""
    if not tty_path:
        return False
    ok_tcc, _ = can_automate_iterm_without_prompt()
    if not ok_tcc:
        return False
    script = build_close_tab_by_tty_script(tty_path)
    try:
        r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=3.5)
        return r.returncode == 0 and "closed" in r.stdout
    except subprocess.TimeoutExpired:
        return False


def close_dead_shell_tabs() -> dict[str, int | list[str]]:
    """Close idle non-active iTerm2 tabs whose tty holds only a bare shell with zero child processes."""
    ok_tcc, _ = can_automate_iterm_without_prompt()
    if not ok_tcc:
        return {"closed": 0, "ttys": []}

    # Snapshot tty -> list of (pid, ppid, comm)
    ps_r = subprocess.run(["ps", "-eo", "pid=,ppid=,tty=,comm="], capture_output=True, text=True, timeout=3.0)
    procs_by_tty: dict[str, list[tuple[int, int, str]]] = {}
    for line in ps_r.stdout.splitlines():
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        try:
            pid, ppid = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        tty_short, comm = parts[2], parts[3].strip()
        if tty_short in ("?", "??"):
            continue
        procs_by_tty.setdefault(f"/dev/{tty_short}", []).append((pid, ppid, comm))

    # Ask iTerm2 for non-active tabs' ttys
    list_script = "\n".join(
        [
            'tell application "iTerm2"',
            '  set out to ""',
            "  repeat with w in windows",
            "    set activeT to current tab of w",
            "    repeat with t in tabs of w",
            "      if t is not activeT and (count of sessions of t) is 1 then",
            "        set s to current session of t",
            "        set out to out & (tty of s) & linefeed",
            "      end if",
            "    end repeat",
            "  end repeat",
            "  return out",
            "end tell",
        ]
    )
    r = subprocess.run(["osascript", "-e", list_script], capture_output=True, text=True, timeout=4.0)
    if r.returncode != 0:
        return {"closed": 0, "ttys": []}

    shell_names = {"zsh", "-zsh", "bash", "-bash", "sh", "-sh", "login"}
    closed_ttys: list[str] = []
    for raw_tty in r.stdout.splitlines():
        tty_path = raw_tty.strip()
        if not tty_path:
            continue
        procs = procs_by_tty.get(tty_path, [])
        # Bare shell tab: only login + zsh (or just zsh) and no active child tools
        if procs and all(os.path.basename(c) in shell_names for _, _, c in procs):
            if close_tab_by_tty(tty_path):
                closed_ttys.append(tty_path)
    return {"closed": len(closed_ttys), "ttys": closed_ttys}


def focus_tab(title: str) -> bool:
    """Bring an iTerm2 tab matching `title` into focus."""
    ok_tcc, _ = can_automate_iterm_without_prompt()
    if not ok_tcc:
        return False
    script = "\n".join(
        [
            'tell application "iTerm2"',
            "  repeat with w in windows",
            "    repeat with t in tabs of w",
            "      repeat with s in sessions of t",
            f"        if name of s is {_osa_str(title)} then",
            "          tell t to select",
            "          tell w to select",
            "          activate",
            '          return "found"',
            "        end if",
            "      end repeat",
            "    end repeat",
            "  end repeat",
            '  return "not_found"',
            "end tell",
        ]
    )
    try:
        r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=3.5)
        return r.returncode == 0 and "found" in r.stdout
    except subprocess.TimeoutExpired:
        return False


def test_iterm_tab(allow_prompt: bool = True) -> tuple[bool, str]:
    """Open one harmless self-closing test tab in iTerm2 and restore previous focus."""
    cmd = "echo 'fleet: iTerm2 tab scripting ok'; sleep 1"
    return open_tabs([("fleet-test-tab", cmd)], new_window=False, allow_prompt=allow_prompt, respect_typing_pause=False)
