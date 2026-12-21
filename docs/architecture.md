# Fleet Architecture

**Fleet** is a local-first agentic system for macOS — daemon, CLI, permanent seat keeper, and Vault integration — paired with **Fleet Deck**, the app you open on your Mac and iPhone to manage AI coding CLI sessions (`claude`, `codex`, `agy`), track usage across accounts, approve Vault secret requests with Face ID, answer browser One Tap checkpoints, and message agent sessions over Tailscale.

It is implemented with **zero third-party runtime dependencies**: pure Python 3 standard library on the daemon/CLI side (`fleetd/`, `bin/`) and plain HTML, CSS, and vanilla ES modules in the browser (`web/`).

---

## System Overview

```mermaid
flowchart LR
  subgraph Phone["iPhone / Mac Browser (Private Tailscale HTTPS)"]
    Deck["Fleet Deck PWA<br/>Usage · Vault · One Tap · Agents"]
    Push["Home Screen<br/>Web Push Alerts"]
    FaceID["Face ID / Touch ID<br/>WebAuthn Passkey"]
  end

  subgraph Mac["Your Mac (Loopback 127.0.0.1 Only)"]
    TS["Tailscale Serve<br/>Kernel PID + Device Allowlist"]
    Server["fleetd.server (:7399)<br/>Fleetd.app LaunchAgent"]
    Worker["fleetd.state_worker<br/>Snapshot Builder (nice 10)"]
    OneTap["fleetd.tap_server (:7401)<br/>Isolated One Tap Relay"]
    Seatd["fleetd.seatd<br/>Permanent Seat Keeper"]
    Vault["Vault.app (Optional)<br/>Keychain + Touch ID"]
    Seats["Managed PTY Sessions<br/>claude · codex · agy + ip-fleet MCP"]
    Browser["Agent Browser<br/>Shared Chrome CDP"]
  end

  Deck -->|"Tailscale HTTPS + Cookie"| TS
  FaceID -.->|"Single-use ES256 Proof"| Server
  TS -->|"Loopback"| Server
  Server -->|"Web Push (VAPID)"| Push
  Server --> Worker
  Server -->|"Verified Relay"| OneTap
  Server -->|"CLI --json (no values)"| Vault
  Server -->|"UDS / PTY"| Seats
  Seatd -->|"Hosts Headless Seats"| Seats
  OneTap -->|"CDP Click / InsertText"| Browser
```

## Process Model

Fleet separates long-lived terminal sessions from the HTTP server so the daemon can be upgraded or restarted without interrupting any running agent:

```
launchd (com.imaginativeprompting.fleet-seats)   [permanent Seat Keeper — never restarted on fleetd reload]
  └─ ~/Applications/Fleetd.app/Contents/MacOS/Fleetd -m fleetd.seatd
       └─ headless python3 -m fleetd.pty_host --name <session>
            └─ pinned claude | codex | agy
                 └─ python3 -m fleetd.mcp_server (stdio MCP server: ip-fleet)

launchd (com.imaginativeprompting.fleetd)
  └─ ~/Applications/Fleetd.app/Contents/MacOS/Fleetd   (signed Mach-O supervisor, RLIMIT_NOFILE=8192)
       └─ python3 -m fleetd.server 7399                (asyncio HTTP + SSE server, WebAuthn, Web Push, API)
            └─ nice -n 10 python3 -m fleetd.state_worker   (background state snapshot builder)

Independent interactive sessions (survive fleetd restarts):
  iTerm2 tab -> python3 -m fleetd.pty_host --name <session> -> claude | codex | agy

Optional standalone services:
  launchd (com.imaginativeprompting.fleet-one-tap)
    └─ Fleetd.app -> python3 -m fleetd.tap_server      (loopback :7401, One Tap relay)

  launchd (com.imaginative-prompting.vault)            (bundled in vault/, optional)
    └─ ~/Applications/Vault.app/Contents/MacOS/Vault   (invoked via ~/.local/bin/vault --json)
```

### Why `Fleetd.app` exists

On macOS, TCC privacy grants (Full Disk Access, Automation for iTerm2, Screen Recording) attach to the responsible app bundle rather than a bare Homebrew Python binary whose path or signature changes on `brew upgrade`. `tools/launchd/fleetd-launcher/fleetd_launcher.c` is a tiny Mach-O wrapper compiled and signed with a local self-signed Code Signing certificate (`~/.ip-fleet/signing/`). It raises `RLIMIT_NOFILE` to `8192`, spawns `python3 -m fleetd.server`, stays alive as its direct parent, and forwards `SIGTERM`/`SIGINT`/`SIGHUP` to the server child without touching independent `pty_host` process groups.

---

## Core Modules (`fleetd/`)

| Module | Responsibility |
|---|---|
| `config.py` | Runtime paths (`FLEET_STATE_DIR`, default `~/.ip-fleet`), CLI binary discovery, account definitions (`accounts.json`), settings (`settings.json`), user project catalog (`projects.json`), atomic JSON I/O, advisory file locks. |
| `server.py` | Asyncio HTTP + SSE server (`FleetHTTPServer`, default `127.0.0.1:7399` with opt-in Tailscale peer bind), HTTP security guards (`Host`, `Origin`, `Sec-Fetch-Site`, `Content-Type`), Tailscale Serve & cookie auth, WebAuthn step-up enforcement, Deck payload sanitization, One Tap loopback relay proxy, and optional configurable `LocalAppProxy`. |
| `backend.py` | Injectable `FleetBackend` interface (`LiveBackend` for real operations, `DemoBackend` for isolated `--demo` fixtures) so live and demo share one HTTP server and route layer. |
| `state_worker.py` | Low-priority (`nice 10`) out-of-process snapshot builder that writes `state-snapshot.json` atomically so heavy session/usage scans never block HTTP latency on the Deck. |
| `seatd.py` + `seat_command.py` | Permanent `com.imaginativeprompting.fleet-seats` Seat Keeper daemon that launches and supervises headless `pty_host` sessions so they keep stable macOS TCC responsibility across `fleetd` restarts (see [`docs/seat-keeper.md`](seat-keeper.md)). |
| `pins.py` | Program Pins: copies CLI binaries to Fleet-owned paths before launching seats so background CLI self-updates never unlink the running binary and break macOS TCC permissions. |
| `pty_host.py` | PTY supervisor for every managed session. Owns a per-session Unix domain socket (`~/.ip-fleet/socks/<name>.sock`), detects human typing so agent messages never splice into an active draft, injects bracketed paste with a `>= 100 ms` delay before `\r`, locks iTerm2 tab titles, and detects blocking CLI dialogs. |
| `spawner.py` | Session spawning, spawn proposal queue, session parking/reopening, cross-account Claude handoff/migrate guards, Remote Control/supervisor restart confirmation, and `is_agent_caller()` enforcement. |
| `messaging.py` | Cross-CLI session discovery (`claude`, `codex`, `agy`), UDS/PTY/Codex-queue delivery, transcript inspection, and plain-language activity summaries. |
| `mcp_server.py` | Stdio MCP server (`ip-fleet`) registered into Claude, Codex, and Antigravity. Exposes `fleet_list`, `fleet_send`, `fleet_interrupt`, `fleet_peek`, `fleet_usage`, `fleet_spawn` (local-trust via `owner_token`), `fleet_propose_spawn` (owner-approved queue), `fleet_post_brief`, `fleet_list_briefs`, and `fleet_resolve_brief`, while blocking owner-alias sender spoofing. |
| `usage.py` + `statusline_hook.py` | Local-only quota & reset-window tracking from Claude statusline hooks, `.claude.json`, local JSONL transcripts, Codex session logs, and Antigravity local state. Never polls Anthropic's OAuth usage API directly. |
| `profiles.py` | Multi-account profile setup for Claude (`CLAUDE_CONFIG_DIR`), Codex (`CODEX_HOME`), and Antigravity (`HOME` + `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`), plus `ip-fleet` MCP registration. |
| `briefs.py` | Structured session briefs (`question`, `blocker`, `info`) with tappable choices, automatic stale/parked/gone reconciliation, and optional passkey-gated resolution. |
| `vault.py` | Optional CLI bridge to the bundled Vault app in `vault/` (`vault status/ls/approvals/approval-challenge/approve/deny/freeze/unfreeze/agent-mode/alerts/due --json`). Never handles or stores secret values. |
| `browser_tap.py` + `tap_server.py` | Short-lived human checkpoint relay (`180 s` TTL, tap + short-text typing ≤200 chars / `Backspace`/`Enter`/`Tab` into a focused editable box with zero-text/zero-hash logging, no CDP focus/activate calls) for answering browser captchas or sign-in prompts from a phone. |
| `chat_stream.py` + `owner_send.py` | Clean Chat byte-offset transcript reader/SSE stream (`/messages`, `/messages/events`), verbatim `as_owner` verification, and payload-bound local file sending (`/send-files`). |
| `webpush.py` | Pure-stdlib W3C Web Push (P-256 ECDH, HKDF-SHA256, AES-128-GCM, VAPID ES256) for iPhone Home Screen alerts on One Tap requests and Claude login-expiry / auto-move events. |
| `security.py` + `webauthn.py` | Tailscale & loopback kernel PID verification (`proc_pidinfo`, including agent-browser classification), enrolled-device allowlist (`trusted_devices.json`), sliding HTTP-only auth cookies, and pure-stdlib WebAuthn ES256 passkey verification (`passkeys.json`). |
| `nodes.py` | Optional multi-machine federation over Tailscale with per-peer token auth and cached snapshots. |
| `watchdog.py` | Background health checks for stalled sessions, auth-blocked sessions, Claude login-expiry warnings + automatic session moves off ending logins, API error retries, and stale lock files. |
| `trip.py` | LaunchAgent management (`fleet trip on/off/status`), Tailscale Serve HTTPS setup (`fleet https setup`), QR pairing (`fleet qr`), and readiness diagnostics (`fleet doctor`). |

---

## Web App (`web/`)

Fleet Deck is a Progressive Web App (installable to iPhone Home Screen over Tailscale HTTPS) built from vanilla ES modules with four primary tabs and Settings behind a gear icon:

1. **Usage** — Quota meters, reset countdowns, and Claude login-expiry warnings / automatic handoff across configured Claude, Codex, and Antigravity accounts.
2. **Vault** — Pending approval requests in plain language (key name and destination, never secret values) with Face ID confirmation, key inventory (names and hints only), audit log, Freeze/Unfreeze, and Agent Mode toggle. When Vault is not installed, explains how to add it.
3. **One Tap** — Pending browser checkpoints. Opening a request shows the live viewport with zoom and pan; tap sends mouse clicks in place and tapping an input box enables short-text typing (≤200 chars) or `Backspace`/`Enter`/`Tab`; countdown timer and **Done** stay visible.
4. **Agents** — Agent briefs in a compact strip at the top, followed by live and parked sessions with Clean Chat transcript streaming, sending local Mac files as the owner, direct messaging, and spawn proposal approval (including an account picker).
5. **Settings (gear)** — Tailscale status, **Alerts on this phone** (Home Screen Web Push + test alert proof), enrolled devices, passkey enrollment/revocation, account toggles, and daemon diagnostics.

State updates stream over Server-Sent Events (`GET /api/events`) with content-signature deduplication so ticking idle timers do not trigger redundant payload pushes.

---

## Fleet–Vault Contract

Vault is bundled in [`vault/`](../vault/README.md) under the same MIT license and is completely optional (see [`vault/docs/DESIGN.md`](../vault/docs/DESIGN.md) and [`vault/docs/protocol.md`](../vault/docs/protocol.md)). Without Vault installed, Fleet runs normally and the Vault tab displays setup instructions.

When both are installed on the same Mac, they coordinate through the following stable contract (do not rename any item without updating both `fleetd/` and `vault/`):

1. **LaunchAgent label prefix:** `com.imaginativeprompting.` — Vault recognizes jobs under this prefix as Fleet-managed daemons.
2. **Session identity:** Vault identifies an agent session by walking the caller's parent process tree for `-m fleetd.pty_host --name <session>` and verifying that PID against `host_pid` in `~/.ip-fleet/sessions/<name>.json`.
3. **Deck identity:** Vault recognizes Fleet Deck calls by `fleetd.server` in the parent process's arguments (not descending from any `fleetd.pty_host`).
4. **Shared passkeys:** Vault reads registered WebAuthn public keys from `~/.ip-fleet/passkeys.json` so the same iPhone Face ID passkey signs Vault approval challenges bound to the exact approval ID, action, and summary SHA-256.

---

## Runtime State Directory (`~/.ip-fleet/`)

All runtime state stays outside git under `~/.ip-fleet/` (overridable via `FLEET_STATE_DIR`), created with `0700` directory permissions and `0600` file permissions:

- `accounts.json` — Enabled/disabled CLI accounts and their config directories.
- `settings.json` — Optional user overrides (`workspaces_root`, `primary_workspace`, `gpu_script`, `bind_tailscale_peers`, `local_proxies`, `roles`, `auto_relaunch_on_boot`, `browser_account`, `tailscale_owner_login`). Under `"roles"`, users can override Fleet's three built-in org role session names (`supervisor`, `usage`, `director`), which default to `chief-of-staff`, `fleet-usage`, and `fleet-director`.
- `projects.json` — Optional user-defined project catalog and display metadata (empty by default).
- `auth.json` — Persistent random owner bearer/cookie secret (auto-generated on first run).
- `passkeys.json` — Registered WebAuthn public keys (no private keys ever leave the authenticator).
- `trusted_devices.json` — Enrolled Tailscale devices allowed to reach Fleet Deck remotely.
- `sessions/` & `socks/` — Per-session metadata (`host_pid`, CLI, account) and PTY Unix sockets.
- `manifest.json`, `proposals.json`, `awaiting_briefs.json` — Parked/relaunchable sessions, spawn proposals, and briefs.
- `usage/` & `logs/` — Cached local quota readings, daemon logs, and append-only audit logs.
