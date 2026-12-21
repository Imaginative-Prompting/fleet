#!/usr/bin/env python3 -I
"""Claude Code PreToolUse hook (matcher: Bash). Refuses the shell commands that read secrets
directly instead of going through Vault:
  - Keychain value reads: security find-generic-password/find-internet-password -w|-g,
    security dump-keychain -d, security export
  - other processes' environments: ps -E / -e / BSD 'e' (they show env vars, incl. injected keys)
  - the clipboard: pbpaste, osascript … the clipboard (the owner may be mid-copy of a key)
  - the files Vault hands to running commands (its run/ folder)
Prints a deny decision as JSON; anything else passes through untouched."""
import json
import re
import sys

RULES = [
    (r"\bsecurity\s+(find-generic-password|find-internet-password)\b[^;&|]*\s-[a-zA-Z]*[wg][a-zA-Z]*\b",
     "reads a Keychain value. Keys live in Vault: use `vault run`, `vault http` or `vault push` (see `vault ls`)."),
    (r"\bsecurity\s+dump-keychain\b[^;&|]*\s-[a-zA-Z]*d[a-zA-Z]*\b", "dumps Keychain values. Use `vault ls` for names."),
    (r"\bsecurity\s+export\b", "exports Keychain items. Use Vault."),
    (r"(^|[;&|(\s])ps\s+(-[a-zA-Z]*[eE][a-zA-Z]*|[a-zA-Z]*e[a-zA-Z]*)(\s|$)",
     "shows other processes' environment variables (which can hold injected keys). Use `ps -A -o pid,ppid,comm` or `ps aux`."),
    (r"(^|[;&|(\s])pbpaste\b", "reads the clipboard, where the owner may have just copied a key. Ask them to save it: ⌃⌥⌘V / `vault add`."),
    (r"osascript\b.*\bthe clipboard\b", "reads the clipboard. Ask the owner to save the key with ⌃⌥⌘V."),
    (r"Application(\\)? Support/Vault/run\b", "touches the files Vault gives to running commands. Use `vault run --file KEY=ENV -- <command>` for your own."),
]

def main():
    try:
        event = json.load(sys.stdin)
    except Exception:
        return 0
    if event.get("tool_name") != "Bash":
        return 0
    cmd = (event.get("tool_input") or {}).get("command") or ""
    for pattern, why in RULES:
        if re.search(pattern, cmd, re.IGNORECASE | re.MULTILINE):
            print(json.dumps({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "Vault hook: this command " + why,
            }}))
            return 0
    return 0

if __name__ == "__main__":
    sys.exit(main())
