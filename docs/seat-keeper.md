# Fleet Seat Keeper (`com.imaginativeprompting.fleet-seats`)

## Why a Permanent Seat Keeper Exists

On macOS, TCC (Files & Folders, `~/Documents`, Full Disk Access) evaluates every process by its **responsible process** (recorded by the kernel at `fork`/`posix_spawn` time and visible via `launchctl procinfo <pid>`).

- Previously, `com.imaginativeprompting.fleetd` (`Fleetd.app/Contents/MacOS/Fleetd -m fleetd.server 7399`) spawned every headless `fleetd.pty_host` child directly.
- Reloading `fleetd` (`launchctl bootout` + `bootstrap`) left headless seats alive in their own sessions, reparented them to `launchd` (`ppid = 1`), and caused macOS to **re-point each orphan's responsible PID at itself**. Once responsible PID points at an unsigned/orphan Python or CLI process instead of a live signed `Fleetd.app`, macOS TCC can deny `~/Documents` access.
- Process responsibility is fixed at process creation and cannot be reassigned afterward. Therefore, a `fleetd` reload must **never orphan headless seats**.

### Process Tree

```
launchd (PID 1)
├── com.imaginativeprompting.fleet-seats  [NEVER reloaded during fleetd reloads]
│   └── ~/Applications/Fleetd.app/Contents/MacOS/Fleetd -m fleetd.seatd
│       └── python3 -m fleetd.seatd       [owns <state_dir>/seatd.sock, reaps children]
│           ├── python3 -m fleetd.pty_host --name <seat-1> ... -- <cli>
│           │   └── <claude | codex | agy>
│           └── python3 -m fleetd.pty_host --name <seat-2> ... -- <cli>
│               └── <claude | codex | agy>
│
├── com.imaginativeprompting.fleetd       [reloaded freely on any Deck/daemon update]
│   └── ~/Applications/Fleetd.app/Contents/MacOS/Fleetd -m fleetd.server 7399
│       └── python3 -m fleetd.server 7399
│
└── com.imaginativeprompting.fleet-one-tap
    └── ~/Applications/Fleetd.app/Contents/MacOS/Fleetd -m fleetd.tap_server
```

- **Headless seats:** Every headless spawn path (`spawn_session`, `reopen_session`, `handoff_session`, `relaunch_manifest`, `fleet migrate --headless`, `spawn_via_daemon_or_local`) routes through `fleetd.seatd`. Its responsible process is the keeper's signed `Fleetd.app`, which stays alive across every `fleetd` reload. If the keeper is down, headless spawns **refuse with one plain line** and never silently fall back to spawning under `fleetd.server`.
- **iTerm2-hosted seats:** Seats started inside an iTerm2 tab have iTerm2 as their responsible process and are unaffected by `fleetd` reloads or the seat keeper.
- **Vault identity invariants:**
  - `fleetd.seatd`'s argv never contains `fleetd.server`, so Vault's `BrokerText.who` never mislabels a seat or outside process under `seatd` as `"Fleet Deck"`.
  - `fleetd.pty_host`'s argv (`python -m fleetd.pty_host --name <name> --cli <cli> --account <account> --role <role> --cwd <cwd> [--env K=V ...] -- <cli_argv>`) is unchanged, so Vault's `IdentityResolver` resolves every seat identically.

---

## Security & Confused-Deputy Boundaries

Because `com.imaginativeprompting.fleet-seats` runs under the same signed `Fleetd.app` TCC identity (Full Disk Access), it enforces fail-closed boundaries:

1. **Owner-only Unix socket (`<state_dir>/seatd.sock`, mode `0600`)** created under `umask(0o077)` behind an exclusive flock (`seatd.lock`).
2. **Kernel peer verification on every connection:** Reads `LOCAL_PEERPID` and `getpeereid()` from the kernel, asks `launchd` directly (`launchctl print gui/<uid>/com.imaginativeprompting.fleetd`) for the live `fleetd` job PID, walks kernel `PROC_PIDTBSDINFO` parent PIDs + start times + `KERN_PROCARGS2` argv, and accepts **only** the live `fleetd` LaunchAgent process or its own non-agent descendant with `-m fleetd.server` in the ancestry. Every refusal is logged to `<state_dir>/logs/seatd-audit.jsonl` (`0600`) and `fleet-seats.err.log`.
3. **Fixed, versioned request schema (`version: 1`):** Accepts only `{version, op, name, cli, account, role, cwd, resume_id, model, effort, remote_control, prompt_file, needs_tags, inject_rules}`. Never accepts `argv`, `cmd`, executable paths, or arbitrary `env` over the socket. `cli` is restricted to `claude | codex | agy`, `role` to `worker | director`, and `prompt_file` must be a regular non-symlink file inside `<state_dir>/briefs/`.
4. **Single command builder loaded fresh per spawn (`fleetd/seat_command.py`):** The long-lived `fleetd.seatd` process holds ONLY the socket, peer check, fixed schema, and `pty_host` spawn/reap loop — never CLI flag, MCP config, or standing-brief builder code. On each validated spawn, `seatd` invokes a short-lived `python3 -m fleetd.seat_command` child (whose responsibility stays the keeper's) that delegates directly to `fleetd.spawner.build_child_command` on disk and returns `{cli_argv, env_pairs}` JSON. This eliminates drift with `spawner` AND means future CLI flag, env, MCP, or standing-brief updates take effect on the very next spawn without ever restarting `com.imaginativeprompting.fleet-seats`.
5. **Never exposed to MCP (`fleetd/mcp_server.py`)** and never weakens `is_agent_caller()` or human TTY gates.
6. **Small, boring codebase:** Stdlib + minimal `fleetd.config` helpers only; never imports `fleetd.server`, `fleetd.spawner`, or `fleetd.extensions`; reaps its own exited `pty_host` children continuously.

---

## First-Time Installation

```bash
# 1. Verify ~/Applications/Fleetd.app exists (built and signed via tools/launchd/build-fleetd-app.sh --install)
# 2. Install and start com.imaginativeprompting.fleet-seats (idempotent; refuses to restart if already running)
python3 tools/launchd/install-seatd.py --install

# 3. Verify via fleet doctor
fleet doctor
```

---

## Rare Heavy Procedure: Upgrading or Restarting the Seat Keeper Itself

Normal `fleetd` and One Tap reloads **never** touch `com.imaginativeprompting.fleet-seats`.

`fleet doctor` queries the running keeper's `SEATD_VERSION` and `SEATD_PROTOCOL_VERSION` against the repo's expected versions and reports a `Seat keeper (fleet-seats): VERSION MISMATCH` warning whenever they diverge so a drift is never silent.

Because restarting `com.imaginativeprompting.fleet-seats` would orphan any headless seats born under the old keeper, upgrading `fleetd/seatd.py` itself is a deliberate, heavy operation:

### Step 1 — Confirm version mismatch and list live headless seats
```bash
set -euo pipefail
fleet doctor
fleet list --json | python3 -c '
import json, sys
for s in json.load(sys.stdin):
    if s.get("managed") and not s.get("tty"):
        print(s["name"], s.get("cli"), s.get("account"), s.get("state"), "host_pid=", s.get("host_pid"))
'
```

### Step 2 — Park every active headless seat
Wait for working seats to finish their current turn (or coordinate with active directors), then park every headless seat so its conversation ID / handoff is saved cleanly in `manifest.json`:
```bash
fleet park "$SEAT_NAME"
```
Confirm zero headless `pty_host` children remain under `com.imaginativeprompting.fleet-seats` (iTerm2-hosted seats with a real `/dev/ttys*` do **not** need to be parked):
```bash
python3 - <<'PY'
import os, subprocess
from fleetd.seatd import launchd_job_pid, proc_bsdinfo
k_launcher = launchd_job_pid("com.imaginativeprompting.fleet-seats")
assert k_launcher, "fleet-seats is not running"
out = subprocess.check_output(["ps", "-eo", "pid=,ppid=,args="], text=True)
kids = []
# Find seatd python pid under k_launcher, then any pty_host under seatd
seatd_pids = set()
rows = []
for ln in out.splitlines():
    parts = ln.strip().split(None, 2)
    if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
        rows.append((int(parts[0]), int(parts[1]), parts[2]))
        if int(parts[1]) == k_launcher and "fleetd.seatd" in parts[2]:
            seatd_pids.add(int(parts[0]))
for pid, ppid, args in rows:
    if ppid in seatd_pids and "fleetd.pty_host" in args:
        kids.append((pid, args[:100]))
print("Remaining headless seats under fleet-seats:", len(kids))
for k in kids:
    print(" ", k)
assert not kids, "Park all remaining headless seats before restarting fleet-seats!"
PY
```

### Step 3 — Restart `com.imaginativeprompting.fleet-seats` onto the new version
```bash
set -euo pipefail
python3 tools/launchd/install-seatd.py --install --force-restart
fleet doctor
```
Verify `Seat keeper (fleet-seats)` shows `OK` with the new `SEATD_VERSION` and `launchctl print gui/$(id -u)/com.imaginativeprompting.fleet-seats` shows `state = running`.

### Step 4 — Reopen parked seats
```bash
fleet reopen "$SEAT_NAME" --headless
```
Verify each reopened seat's `responsible pid` (`sudo -n launchctl procinfo <child_pid>`) names the new keeper's `Fleetd` launcher PID.
