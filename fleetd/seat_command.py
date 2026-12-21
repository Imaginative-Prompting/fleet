"""Short-lived single-source-of-truth command builder invoked fresh per spawn by `fleetd.seatd`.

The permanent seat keeper (`fleetd.seatd`) never imports `fleetd.spawner`, `fleetd.server`,
or any CLI flag/env/MCP builder into its long-lived process. On each validated headless spawn,
`seatd` invokes:

    python3 -m fleetd.seat_command

passing the validated spawn spec on stdin and reading `{"ok": true, "cli_argv": [...], "env_pairs": {...}}`
from stdout. Because every spawn runs fresh and calls `fleetd.spawner.build_child_command` directly:
1. Keeper-born seats stay 100% identical to `spawner.build_child_command` across CLI flags,
   env overrides, MCP configs, workspace trust, and standing-brief rules.
2. Future changes to CLI flags, env hooks, or brief rules take effect on the very next spawn
   without restarting `com.imaginativeprompting.fleet-seats`.
"""
from __future__ import annotations

import json
import sys
from typing import Any

MAX_SPEC_BYTES = 512 * 1024  # covers up to 256 KiB prompt_text + JSON escaping


def build_from_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Delegate directly to `fleetd.spawner.build_child_command` and return JSON-serializable output."""
    from . import spawner

    if not isinstance(spec, dict):
        raise ValueError("Spawn spec must be a JSON object")

    name = str(spec.get("name") or "").strip()
    cli = str(spec.get("cli") or "").strip()
    account = str(spec.get("account") or "").strip()
    cwd = str(spec.get("cwd") or "").strip()
    role = str(spec.get("role") or "worker").strip()
    if not name or not cli or not account or not cwd:
        raise ValueError("Missing required spawn spec fields (name, cli, account, cwd)")

    resume_id = spec.get("resume_id")
    resume_id = str(resume_id).strip() if isinstance(resume_id, str) and resume_id.strip() else None
    model = spec.get("model")
    model = str(model).strip() if isinstance(model, str) and model.strip() else None
    effort = spec.get("effort")
    effort = str(effort).strip() if isinstance(effort, str) and effort.strip() else None
    remote_control = bool(spec.get("remote_control", True))
    prompt_text = spec.get("prompt_text")
    prompt_val = str(prompt_text) if isinstance(prompt_text, str) and prompt_text.strip() else None
    raw_tags = spec.get("needs_tags")
    needs_tags = (
        [str(t).strip() for t in raw_tags if isinstance(t, str) and t.strip()]
        if isinstance(raw_tags, list)
        else []
    )
    inject_rules = bool(spec.get("inject_rules", True))

    cli_argv, env_pairs = spawner.build_child_command(
        name=name,
        cli=cli,
        account_id=account,
        cwd=cwd,
        role=role,
        prompt=prompt_val,
        model=model,
        effort=effort,
        remote_control=remote_control,
        resume_id=resume_id,
        extra_env=None,
        needs_tags=needs_tags or None,
        inject_rules=inject_rules,
    )
    return {
        "ok": True,
        "cli_argv": [str(a) for a in cli_argv],
        "env_pairs": {str(k): str(v) for k, v in env_pairs.items()},
    }


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_SPEC_BYTES + 1)
        if len(raw) > MAX_SPEC_BYTES:
            raise ValueError("Spawn spec exceeds maximum size")
        if not raw.strip():
            raise ValueError("Empty spawn spec on stdin")
        spec = json.loads(raw.decode("utf-8"))
        out = build_from_spec(spec)
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}) + "\n")
        sys.stdout.flush()
        return 1
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
