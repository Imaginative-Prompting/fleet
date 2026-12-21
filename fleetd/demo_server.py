"""Isolated loopback `--demo` launcher running the REAL FleetHTTPServer over DemoBackend.

Zero forked HTTP routing: every route and Sessions Provider v1 payload runs through
`fleetd.server.FleetHTTPServer` and `fleetd.server.build_sessions_provider_payload`
backed exclusively by `DemoBackend(DemoStore)`.

Hard isolation invariants:
  - Binds loopback ONLY (`127.0.0.1`, `::1`, or `localhost`).
  - Refuses live service ports (7399, 7401, 7780, 7453, 7380).
  - Refuses real `~/.ip-fleet` as state dir (always uses an isolated temp dir).
  - Never spawns `state_worker`, PTYs, iTerm2 tabs, `LocalAppProxy`, `watchdog`,
    `bug_watcher`, peer pollers, Keychain commands, usage probes, or Tailscale calls.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import shutil
import signal
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import server as _server_mod
from .demo_backend import DemoBackend
from .demo_store import DEFAULT_DEMO_PORT, DemoStore, resolve_fixture_path
from .server import FleetHTTPServer, _DEMO_FORBIDDEN_PORTS, _assert_demo_loopback_bind

FORBIDDEN_LIVE_PORTS = set(_DEMO_FORBIDDEN_PORTS)


def _assert_loopback_host(host: str) -> str:
    clean = (host or "127.0.0.1").strip()
    if clean not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError(f"Demo Fleet must bind loopback only (127.0.0.1 / ::1 / localhost), refused host={clean!r}")
    return "127.0.0.1" if clean == "localhost" else clean


def _assert_safe_port(port: int) -> int:
    p = int(port)
    if p in FORBIDDEN_LIVE_PORTS:
        raise ValueError(f"Demo Fleet refuses live service port {p} (use 7499 or another free loopback port)")
    if p < 0 or p > 65535:
        raise ValueError(f"Invalid port: {p}")
    return p


def _validate_demo_bind(host: str, port: int) -> tuple[str, int]:
    return _assert_loopback_host(host), _assert_safe_port(port)


def _assert_safe_state_dir(state_dir: str | Path) -> Path:
    real_live = (Path.home() / ".ip-fleet").resolve()
    cand = Path(state_dir).expanduser().resolve()
    if cand == real_live or str(cand).startswith(str(real_live) + os.sep):
        raise ValueError(f"Demo Fleet refuses real Fleet state dir: {cand}")
    return cand


class DemoFleetHTTPServer(FleetHTTPServer):
    """Real `FleetHTTPServer` configured in isolated `--demo` mode with `DemoBackend`."""

    def __init__(
        self,
        store: DemoStore,
        *,
        host: str = "127.0.0.1",
        port: int = DEFAULT_DEMO_PORT,
        guard_leaks: bool | None = None,
        strict_scan: bool | None = None,
        auto_reply: bool = True,
    ) -> None:
        safe_host = _assert_demo_loopback_bind(host, port)
        safe_port = _assert_safe_port(port)
        self.store = store
        self._auto_reply = bool(auto_reply)
        effective_guard = True if (guard_leaks is None and strict_scan is None) else bool(
            guard_leaks if guard_leaks is not None else strict_scan
        )
        demo_backend = DemoBackend(store, port=safe_port, guard_leaks=effective_guard, auto_reply=self._auto_reply)
        super().__init__(host=safe_host, port=safe_port, backend=demo_backend, demo_mode=True)
        self._demo_backend = demo_backend
        self._loop: asyncio.AbstractEventLoop | None = None

        def _threadsafe_bump() -> None:
            loop = self._loop
            if loop and loop.is_running():
                loop.call_soon_threadsafe(self.bump)
            else:
                self.bump()

        demo_backend.on_bump = _threadsafe_bump

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        await super().start()

    async def close(self) -> None:
        self._demo_backend.cancel_timers()
        await super().close()

    def actual_port(self) -> int:
        if self.server and self.server.sockets:
            return int(self.server.sockets[0].getsockname()[1])
        return int(self.port)

    async def stop(self) -> None:
        await self.close()


def _load_overlay_arg(
    overlay: str | Path | dict[str, Any] | None = None,
    var_items: list[str] | dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    merged: dict[str, Any] = {}
    if isinstance(overlay, (str, Path)):
        import json

        p = Path(overlay).expanduser().resolve()
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Demo overlay must be a JSON object: {p}")
        merged.update(raw)
    elif isinstance(overlay, dict):
        merged.update(overlay)
    if isinstance(var_items, dict):
        merged.update(var_items)
    elif isinstance(var_items, list):
        for item in var_items:
            if "=" not in str(item):
                raise ValueError(f"Invalid --var argument (expected KEY=VALUE): {item!r}")
            k, v = str(item).split("=", 1)
            k = k.strip()
            if not k:
                raise ValueError(f"Empty key in --var argument: {item!r}")
            merged[k] = v
    return merged or None


def create_demo_server(
    fixture: str | Path,
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_DEMO_PORT,
    clock_t: float | None = None,
    clock_paused: bool | None = None,
    clock_speed: float | None = None,
    guard_leaks: bool = True,
    auto_reply: bool = True,
    overlay: str | Path | dict[str, Any] | None = None,
    var_items: list[str] | dict[str, Any] | None = None,
) -> DemoFleetHTTPServer:
    ov = _load_overlay_arg(overlay, var_items)
    store = DemoStore.from_file(
        fixture,
        clock_t=clock_t,
        clock_paused=clock_paused,
        clock_speed=clock_speed,
        strict_scan=True,
        overlay=ov,
    )
    return DemoFleetHTTPServer(store, host=host, port=port, guard_leaks=guard_leaks, auto_reply=auto_reply)


def run_demo_server(
    fixture: str | Path,
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_DEMO_PORT,
    clock_t: float | None = None,
    clock_paused: bool | None = None,
    clock_speed: float | None = None,
    state_dir: str | Path | None = None,
    web_dir: str | Path | None = None,
    auto_reply: bool = True,
    overlay: str | Path | dict[str, Any] | None = None,
    var_items: list[str] | dict[str, Any] | None = None,
) -> None:
    safe_host = _assert_loopback_host(host)
    safe_port = _assert_safe_port(port)
    fpath = resolve_fixture_path(fixture)
    if web_dir is not None:
        wd = Path(web_dir).expanduser().resolve()
        if not wd.is_dir():
            raise FileNotFoundError(f"Demo --web-dir not found: {wd}")
        _server_mod.WEB_DIR = wd

    owned_temp_dir: str | None = None
    if state_dir is not None:
        safe_sd = _assert_safe_state_dir(state_dir)
        safe_sd.mkdir(parents=True, exist_ok=True)
        os.environ["FLEET_STATE_DIR"] = str(safe_sd)
    else:
        inherited = (os.environ.get("FLEET_STATE_DIR") or "").strip()
        real_live = (Path.home() / ".ip-fleet").resolve()
        use_inherited = False
        if inherited:
            cand = Path(inherited).expanduser().resolve()
            if cand != real_live and not str(cand).startswith(str(real_live) + os.sep):
                use_inherited = True
        if not use_inherited:
            owned_temp_dir = tempfile.mkdtemp(prefix="fleet-sandbox-state-")
            os.environ["FLEET_STATE_DIR"] = owned_temp_dir

    srv = create_demo_server(
        fpath,
        host=safe_host,
        port=safe_port,
        clock_t=clock_t,
        clock_paused=clock_paused,
        clock_speed=clock_speed,
        guard_leaks=True,
        auto_reply=auto_reply,
        overlay=overlay,
        var_items=var_items,
    )
    clk = srv.store.get_clock()
    print(
        f"[fleetd --demo] pid={os.getpid()} listening=http://{safe_host}:{safe_port} "
        f"fixture={fpath.name} mode={clk['mode']} clock_t={clk['t']} paused={clk['paused']} "
        f"state_dir={os.environ.get('FLEET_STATE_DIR')}",
        file=sys.stderr,
        flush=True,
    )

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    stop_ev = asyncio.Event()

    def _request_stop() -> None:
        if not stop_ev.is_set():
            stop_ev.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_stop)
        except NotImplementedError:
            pass

    async def _serve() -> None:
        await srv.start()
        try:
            await stop_ev.wait()
        finally:
            await srv.close()

    try:
        loop.run_until_complete(_serve())
    except KeyboardInterrupt:
        pass
    finally:
        loop.close()
        if owned_temp_dir:
            shutil.rmtree(owned_temp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fleetd --demo", description="Isolated in-memory Fleet Deck demo server")
    parser.add_argument("--demo", required=True, metavar="FIXTURE", help="Fixture path or shorthand (real-shaped, film)")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_DEMO_PORT, help=f"Loopback port (default: {DEFAULT_DEMO_PORT})")
    parser.add_argument("--clock-time", type=float, default=None, help="Initial scripted clock time in seconds")
    parser.add_argument("--clock-paused", action="store_true", default=False, help="Start scripted clock paused")
    parser.add_argument("--clock-run", action="store_true", default=False, help="Start scripted clock running")
    parser.add_argument("--clock-speed", type=float, default=None, help="Initial clock speed multiplier")
    parser.add_argument("--state-dir", default=None, help="Isolated temp state directory (refuses ~/.ip-fleet)")
    parser.add_argument("--web-dir", default=None, metavar="DIR", help="Optional web assets directory for multi-look capture")
    parser.add_argument("--overlay", default=None, metavar="JSON", help="Optional JSON overlay file for placeholder refs, images, copy, or clock epoch")
    parser.add_argument("--var", dest="vars", action="append", default=[], metavar="KEY=VALUE", help="Override one overlay variable (repeatable; overrides --overlay)")
    parser.add_argument("--no-auto-reply", action="store_true", default=False, help="Disable simulated auto-reply delay")
    args = parser.parse_args(argv)

    paused: bool | None = None
    if args.clock_paused:
        paused = True
    elif args.clock_run:
        paused = False

    run_demo_server(
        args.demo,
        host=args.host,
        port=args.port,
        clock_t=args.clock_time,
        clock_paused=paused,
        clock_speed=args.clock_speed,
        state_dir=args.state_dir,
        web_dir=args.web_dir,
        auto_reply=not args.no_auto_reply,
        overlay=args.overlay,
        var_items=args.vars or None,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
