# Fleet Security Model

Fleet runs on a developer's Mac alongside autonomous AI coding agents. Its security model starts from a practical assumption: **untrusted local web pages and autonomous agent sessions share the same machine**. Every guard below is designed to hold even when an agent browser opens arbitrary local dev servers or external pages, and even when an agent session has shell access.

---

## Threat Model

1. **Malicious or buggy local pages (Cross-Port CSRF & DNS Rebinding):**
   - Agent browsers and dev workflows routinely open pages on other `localhost` / `127.0.0.1` ports or `*.localhost` origins.
   - Browsers do not show a private-network prompt between two `localhost` ports, and a `no-cors` `fetch(..., { method: "POST", headers: { "Content-Type": "text/plain" } })` skips CORS preflight completely.
   - Without strict HTTP guards, any open local tab could inject prompts into live agent sessions or trigger daemon mutations, and any DNS-rebound domain (`evil.example` resolving to `127.0.0.1`) could read `/api/state` or issue writes.
2. **Session spawning, destructive restarts, and caller impersonation by agents:**
   - Local agent processes already run as the same macOS user and can spawn sibling sessions under a local-trust model, so security boundaries must clearly distinguish local trust from enforced human gates: preventing agents from impersonating the owner on messages/interrupts, migrating/restarting protected seats without human confirmation, or triggering remote spawns without passkey step-up.
3. **Remote access over Tailscale:**
   - Exposing Fleet Deck to an iPhone over Tailscale must prevent other tailnet devices, header-spoofing callers, or stolen session cookies from approving high-impact actions.
4. **Secret and private-data exposure:**
   - Secret values must never enter Fleet's API, logs, browser DOM, or agent context.
   - Personal host details (local file paths, email addresses, Tailscale hostnames/IPs, device keys, PIDs) should not leak into browser payloads served to the Deck UI.
5. **Browser automation focus hijacking & over-broad remote control:**
   - Human-in-the-loop browser checkpoints (One Tap) must not steal macOS window focus, log typed input, or grant arbitrary browser control.

---

## Guards in Plain Words

### 1. Spawn & Human-Gate Trust Model (`fleetd/spawner.py`, `fleetd/mcp_server.py`, `fleetd/server.py`, `bin/fleet`)

- **Local-trust model for `fleet_spawn`:** `fleet_spawn` **is** exposed to every session's MCP server (`fleetd/mcp_server.py`) and is gated by `owner_token`, which each local MCP server reads from `~/.ip-fleet/auth.json`. Any process running as the same macOS user on this Mac can read the state directory and spawn sessions; local spawning is a **local-trust model**, not a human-approval gate.
- **Proposal queue when approval is wanted:** `fleet_propose_spawn` (and `fleet propose`) remain available whenever an agent wants explicit owner review and approval (via Fleet Deck or `fleet approve`) before launching seats.
- **Actual human gates enforced in code:**
  1. **Interactive human TTY + `is_agent_caller()` on `fleet migrate` and `--i-am-owner` (`bin/fleet`, `fleetd/spawner.py`):** checks both agent environment markers (`FLEET_AGENT_SESSION`, CLI env markers) and ancestor process names **plus** requires an interactive terminal (`stdin`/`stdout` TTY), so an agent shell cannot self-run `fleet migrate` or pass `--i-am-owner`.
  2. **Protected Remote Control / supervisor restarts (`confirm_remote_restart`):** restarting the supervisor role seat (default `chief-of-staff`) or a Remote Control seat requires explicit restart confirmation rather than silent replacement.
  3. **Cross-account Claude 2.1.337+ migrate refusal:** prevents silent cross-account Claude session migration where Claude's transcript format would lose or corrupt session state.
  4. **Remote spawn passkey step-up (`POST /api/sessions/spawn`):** remote callers must pass Tailscale + enrolled-device auth **and** a fresh WebAuthn passkey step-up (`428` with action `spawn-session`) before launching a session remotely.
  5. **Owner-only route closure & agent-browser peer labeling (`fleetd/mcp_server.py`, `fleetd/server.py`, `fleetd/security.py`, `fleetd/owner_send.py`):** `_caller_identity()` rejects owner-alias names, and every loopback HTTP request—including browser requests carrying `Origin` / `Sec-Fetch-*`—runs macOS kernel peer-process classification (`classify_loopback_peer`, failing closed with `503 peer_check_unavailable` if unreadable). Owner-only routes (Clean Chat transcripts `/messages`, local file listing/thumbnails/sending `/fs/list`, `/fs/thumb`, `/send-files`, brief resolution, security/spawn/relaunch/settings routes) return **`403`** to agent processes and agent-driven browsers. On `POST /api/sessions/{name}/send`, agent-originated browser sends are relabeled with a kernel-derived peer sender (`[Message from <peer>]`, never bare owner input), and non-browser agent sends claiming an owner alias return `403 owner_sender_spoof` (only the explicit verbatim `as_owner` check in `owner_send.py` allows the supervisor to forward the owner's exact words). *Honest limit:* local processes running as the same macOS user that are neither agent sessions nor agent browsers remain under local trust.

### 2. Loopback-Only Default Bind & Opt-In Tailscale Peer Sync (`fleetd/config.py`, `fleetd/server.py`)

- Fresh installs bind `FleetHTTPServer` strictly to **`127.0.0.1:7399`** (never `0.0.0.0` and never LAN interfaces). Wildcard binds (`FLEET_HOST=0.0.0.0` or `::`) are explicitly rejected at startup with plain guidance pointing to `FLEET_HOST=127.0.0.1` + `settings.json["bind_tailscale_peers"] = true` (`fleet nodes bind-tailscale on`).
- Single-Mac iPhone access works completely through Tailscale Serve forwarding HTTPS directly to loopback (`127.0.0.1:7399`).
- Multi-Mac federation (`fleet nodes bind-tailscale on` / `settings.json["bind_tailscale_peers"] = true`) binds an additional listener **strictly to this Mac's Tailscale IP** (`100.64.0.0/10` or `fd7a:...`), never `0.0.0.0`.
- Optional companion app proxies (`LocalAppProxy`) are **off by default** (`local_proxies: []`).

### 3. HTTP DNS-Rebinding, Cross-Origin CSRF & Content-Type Guards (`fleetd/server.py`)

Applied uniformly to `FleetHTTPServer` (`:7399`) and any configured `LocalAppProxy`:

1. **Strict `Host` allowlist (every HTTP method, including `GET`):**
   - Requires exactly one valid `Host` header.
   - Allows only local hosts (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`), the active Tailscale MagicDNS hostname **only** when arriving over a kernel-verified Tailscale Serve socket, or a Tailscale CGNAT/ULA peer IP literal (`100.64.0.0/10` / `fd7a:...`) on a genuine non-loopback Tailscale socket.
   - Any DNS-rebound hostname (for example `Host: evil.example:7399`) is rejected with **`403`** before any route handler or upstream connection runs.
2. **Same-Origin & `Sec-Fetch-Site` enforcement on all writes (non-`GET`/`HEAD`/`OPTIONS`):**
   - Whenever `Sec-Fetch-Site` is present, it must equal `same-origin` (`cross-site`, `same-site`, and `none` are rejected with **`403`**).
   - Whenever `Origin` is present, it must be single, non-`null`, and an exact match for the server's verified origin (scheme + host + port), else **`403`**.
   - Requests with `Sec-Fetch-*` headers but no `Origin` are treated as browser requests and require explicit `Sec-Fetch-Site: same-origin` (`403` otherwise) and `Content-Type: application/json` (`415` otherwise).
   - Non-browser callers (CLI `bin/fleet`, local MCP `mcp_server.py`, enrolled peer daemons) carrying neither `Origin` nor `Sec-Fetch-*` are accepted only on a valid local `Host` over loopback (or an enrolled peer node).
3. **Strict `Content-Type` on browser writes (`415 Unsupported Media Type`):**
   - Any browser write (`Origin` or `Sec-Fetch-*` present) must declare `Content-Type: application/json` (which triggers CORS preflight and cannot be sent via a `no-cors` form or `text/plain` `fetch`), except explicit non-CORS-safelisted routes (`DELETE` with empty/JSON body, and binary chunk upload `PUT /api/uploads/<id>/chunk` with `application/octet-stream`).
   - Simple CORS-safelisted content types (`text/plain`, `multipart/form-data`, `application/x-www-form-urlencoded`) are always refused with **`415`** (or **`403`** if cross-origin).
4. **Proxy "verify, then translate" (for optional configured `LocalAppProxy` upstreams):**
   - Strips all client-supplied `X-Fleet-Remote-Client`, `X-Fleet-Proxy`, and `X-Forwarded-*` headers unconditionally.
   - Verifies `Host`, `Sec-Fetch-Site`, `Origin`, and `Content-Type` **before** opening any upstream socket (zero upstream hits on refusal).
   - Only after verification passes does it forward `X-Forwarded-Origin`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Fleet-Proxy: 1`, and (for remote callers) `X-Fleet-Remote-Client: 1`.

### 4. Kernel-Verified Tailscale Identity & Enrolled Device Allowlist (`fleetd/security.py`)

- Remote access runs exclusively over **Tailscale Serve HTTPS** (never public Funnel, never unencrypted LAN).
- When a request arrives on loopback claiming `Tailscale-User-Login` / `X-Forwarded-For`, Fleet verifies the peer TCP socket's owning process via macOS XNU `proc_pidinfo` (`is_tailscale_serve_process`) to confirm the socket genuinely belongs to Tailscale's daemon rather than a local process spoofing Tailscale headers.
- The authenticated Tailscale login must match the machine owner's Tailscale account, **and** the calling Tailscale device's stable node ID must be explicitly enrolled in `~/.ip-fleet/trusted_devices.json`. Unknown devices are blocked (`403`) and logged as pending for owner review.
- Remote pairing issues an `HttpOnly`, `SameSite=Lax`, `Secure` (over HTTPS) sliding auth cookie.

### 5. WebAuthn Passkey (Face ID / Touch ID) Step-Up & Trust Boundary (`fleetd/webauthn.py`, `fleetd/server.py`)

- **Initial setup (0 passkeys registered):** the first passkey registration is trust-on-first-use from a browser (`Origin` header required). While zero passkeys are registered, One Tap stays **fail-closed** (`403 passkey_setup_required`).
- **Once at least one passkey exists (`>= 1`):**
  - `POST /api/webauthn/register/options`, `POST /api/webauthn/revoke`, `POST /api/devices/enroll`, `POST /api/devices/revoke`, and One Tap `open` / `frame` / `input` / `type` all require a browser `Origin` **and** a fresh WebAuthn passkey step-up on **both loopback and remote** (`require_on_loopback=True`).
  - `POST /api/webauthn/register/verify` accepts only single-use registration challenges that were issued after step-up.
  - Other high-impact remote actions (`eff_loopback == False`) require a fresh, single-use, action-bound WebAuthn assertion (`X-Fleet-Passkey-Proof` header), otherwise Fleet returns **`428 Precondition Required`** (`{"passkey_required": true, "action": "..."}`), including:
    - Vault approvals and denials (cryptographically bound to approval ID, action, and summary SHA-256, verified by Vault itself)
    - Vault unfreeze and turning Agent Mode back on
    - Spawning sessions remotely (`POST /api/sessions/spawn`, action `spawn-session`) and approving spawn proposals
    - Sending local Mac files to a session remotely (`POST /api/sessions/{name}/send-files`, bound to the chosen file payload)
    - High-impact briefs marked `passkey_required: true`
    - Account toggles, browser account changes, and bulk relaunch / boot-relaunch settings
- Assertions are verified in pure Python + system `openssl` (ES256 P-256 signature, `rpId` SHA-256 hash, User Present + User Verified flags, exact single-use challenge, and exact origin match).
- Live `webauthn.py` and `LiveBackend` explicitly reject any simulated credential payload (`400`/`403`) so `--demo` mode can never weaken live authentication.
- **What this guarantees:** no Fleet HTTP API path can register a rogue passkey, revoke the owner's passkey, enroll a rogue Tailscale device, or click a One Tap target without the owner's Face ID / Touch ID.
- **Honest limit:** a local process running as the same macOS user that directly edits Fleet's files on disk (`~/.ip-fleet/passkeys.json` or `fleetd` itself) is outside what Fleet's HTTP API can prevent. Vault defends against that stronger local-file-tampering threat separately by pinning its own copy of the trusted key.

### 6. Deck Payload Privacy Sanitization (`fleetd/server.py`)

- Default browser payloads (`GET /api/state`, `GET /api/events`, `GET /api/nodes`, `GET /api/briefs`, `GET /api/vault`, `GET /api/sessions/{name}/detail`, `GET /api/doctor`, `GET /api/bugs`) pass through `sanitize_deck_state_payload()`:
  - Strips account emails, local config directories, session `cwd` / socket paths / transcript paths / PIDs / TTYs / session IDs, Tailscale IPs, Tailscale DNS names, owner login emails, node keys, and Vault exposure paths.
  - Scrubs residual email addresses, `/Users/<user>` home prefixes, `*.ts.net` hostnames, and `100.64.0.0/10` addresses from free-text snippets and logs.
- Internal local tools (`bin/fleet`, `fleetd/mcp_server.py`) receive full local paths only on loopback with the owner Bearer token (`?scope=internal`); browser cookies and remote callers always receive the sanitized Deck payload.
- Management IDs needed only in Settings or Spawn (`GET /api/security`, `GET /api/workspaces`) are loaded on demand and still omit private keys, PEMs, node keys, and raw IPs.

### 7. Vault Secret Isolation (`fleetd/vault.py`, `vault/`)

- Fleet never reads, receives, caches, or transmits secret values. Vault (bundled in [`vault/`](../vault/README.md)) has no API operation that returns a raw secret value; see [`vault/docs/DESIGN.md`](../vault/docs/DESIGN.md) for Vault's full enforced-vs-trust threat model and [`vault/SECURITY.md`](../vault/SECURITY.md) for Vault-specific security reporting scope.
- Fleet Deck shows only key names, short hints (such as trailing characters), deployment metadata, and plain-language approval headlines.
- Emergency shutdown actions (`vault freeze`, `vault agent-mode off`) take effect immediately without Face ID; re-enabling (`vault unfreeze`, `vault agent-mode on`) requires Face ID (or Touch ID at the Mac).

### 8. One Tap Containment (`fleetd/browser_tap.py`, `fleetd/tap_server.py`, `fleetd/server.py`)

- Runs as an isolated loopback process (`127.0.0.1:7401`) with no spawn routes, no session controls, and no browser lifecycle control.
- Integrated into Fleet Deck's **One Tap** tab behind Deck auth, the HTTP CSRF/Host guard, fail-closed `403 passkey_setup_required` until a passkey exists, once-per-session Face ID / Touch ID step-up on both loopback and remote, and XNU listener PID binding verification when `fleetd.server` talks to `:7401`.
- Requests expire automatically after **180 seconds** (or immediately when the owner taps **Done**).
- Scoped to **tap + short-text typing into a focused box**: forwards mouse clicks on the live frame (`Input.dispatchMouseEvent`), screenshots (`Page.captureScreenshot`), and—only after verifying the same page (`loaderId`) and editable focus via `Accessibility.getFullAXTree`—short text up to **200 characters** (`Input.insertText`) or `Backspace`/`Enter`/`Tab` key events (`Input.dispatchKeyEvent`). Typed text is sent once and is **never** stored, echoed back, or logged (zero-text/zero-hash audit). One Tap **never** exposes scroll/drag or calls CDP window-focus or activation commands (`Target.activateTarget`, `Page.bringToFront`, `Emulation.setFocusEmulationEnabled(false)`).
- Live frames stay in memory only; previews are deleted on Done, expiry, error, or shutdown.
- Target selection rejects ambiguous URL substrings (`409`) and non-HTTP(S) schemes.

---

## Reporting a Vulnerability

If you discover a security issue in Fleet (including the Fleet Deck app) or Vault, please report it privately through this repository's GitHub private security advisory feature (**Security** tab → **Report a vulnerability**) rather than opening a public issue. See [`vault/SECURITY.md`](../vault/SECURITY.md) for Vault-specific scope. Never include real tokens, keys, emails, or machine identifiers in reports.
