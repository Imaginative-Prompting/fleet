"""Package entrypoint for `python3 -m fleetd --demo <fixture.json>`."""
from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--demo" in args or any(a.startswith("--demo=") for a in args):
        from .demo_server import main as demo_main

        return demo_main(args)

    demo_only_flags = ("--overlay", "--var", "--clock-time", "--clock-paused", "--clock-run", "--clock-speed", "--no-auto-reply")
    for a in args:
        if any(a == fl or a.startswith(fl + "=") for fl in demo_only_flags):
            sys.stderr.write(f"error: {a} is only valid with --demo <fixture>\n")
            return 2

    from .config import DEFAULT_PORT
    from .server import run_server

    port = DEFAULT_PORT
    if len(args) >= 1 and args[0].isdigit():
        port = int(args[0])
    run_server(port=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
