# Sessions Provider API (v1)

Optional HTTP + SSE contract allowing a local tool or companion app on the same machine to read Fleet's live session roster, stream changes, list and resolve briefs, message sessions, and pause/resume sessions.

- **Standalone by default:** Fleet runs with zero external apps configured, and external consumers are entirely optional.
- **Capability discovery:** Callers inspect `capabilities` in `GET /api/sessions-provider` before calling optional endpoints (such as `detail_chat_only`).

---

## Security Rules

Every endpoint sits behind Fleet's HTTP write/rebinding guard (`fleetd/server.py`) and authentication boundary:

1. **Local callers only by default (`127.0.0.1` / `localhost`):**
   - `fleetd` binds strictly to `127.0.0.1` on a fresh install (`DEFAULT_HOST = "127.0.0.1"`; wildcard binds `0.0.0.0` / `::` are refused).
   - **DNS-rebinding `Host` guard (every method, reads included):** `Host` must be a single valid local name (`127.0.0.1`, `localhost`, `*.localhost`, `[::1]`, with valid port) or the verified tailnet hostname arriving over a kernel-verified Tailscale Serve hop; any other `Host` returns **`403`**.
2. **Browser CSRF & `Content-Type` guard (all non-`GET`/`HEAD`/`OPTIONS` requests):**
   - `Sec-Fetch-Site`, whenever present, must equal `same-origin` (else **`403`**).
   - `Origin`, whenever present, must be single, valid (refuses `Origin: null`), and match the server's verified origin and local port (else **`403`**).
   - Any browser write (`Origin` or `Sec-Fetch-Site` present) must carry `Content-Type: application/json` (else **`415`**), except `DELETE` and explicit binary chunk uploads.
   - Server-side local clients (`curl`, CLI, MCP, Python `urllib`, Node `fetch()` with neither `Origin` nor `Sec-Fetch-Site`) are accepted on loopback sockets with a valid local `Host`.
3. **Remote access via Tailscale Serve & optional `LocalAppProxy`:**
   - Direct remote access goes through Tailscale Serve with kernel-verified (`proc_pidinfo`) `Tailscale-User-Login` + enrolled-device allowlist (`trusted_devices.json`).
   - `LocalAppProxy` is **off unless configured** in `settings.json["local_proxies"]`. When configured, it binds `127.0.0.1`, enforces the exact same `Host` / `Origin` / `Sec-Fetch-Site` / `Content-Type` checks before opening any upstream socket, strips client-supplied `X-Fleet-Remote-Client`, `X-Fleet-Proxy`, and `X-Forwarded-*` headers, and sets `X-Fleet-Remote-Client: 1` for remote clients.
   - When an upstream app forwards a remote browser action back to `http://127.0.0.1:7399/api/...`:
     - **Forward:** `X-Fleet-Remote-Client: 1`, `X-Fleet-Passkey-Proof` (when present), `X-Forwarded-Host`, and `X-Forwarded-Proto`.
     - **Never forward:** `Origin`, `Sec-Fetch-*`, `Tailscale-User-Login`, or `X-Forwarded-For`.
4. **Passkey (Face ID / Touch ID) step-up (`428`):**
   - High-impact actions (briefs marked `passkey_required: true`, spawn proposals, Vault approvals, account toggles, session handoff) return **`428 Precondition Required`** (`{"passkey_required": true, "action": "..."}`) over remote/proxied connections unless a single-use `X-Fleet-Passkey-Proof` verified via `/api/webauthn/assert/{options,verify}` is supplied.
   - Passkey registration/revocation, device enrollment/revocation, and One Tap require WebAuthn confirmation on **both** loopback and remote once a passkey is registered.

---

## Endpoints

| Method & Path | Purpose |
|---|---|
| `GET /api/sessions-provider` | Snapshot of `provider`, `capabilities`, `projects`, `sessions`, `briefs`, `stale_briefs`, and `recent_resolved_briefs`. |
| `GET /api/sessions-provider/events` | Deduplicated Server-Sent Events (`data: <json>\n\n`) stream of snapshot updates. |
| `GET /api/briefs` | Filter briefs (`?status=open\|resolved\|superseded\|stale\|all`, `&project=`, `&session=`, `&kind=`). |
| `POST /api/briefs` | Create/update a brief (`session`, `title`, `summary`, `kind`, `project`, `options`/`choices`, `refs`, `passkey_required`, `replace_previous`). |
| `POST /api/briefs/{id}/resolve` | Resolve a brief with optional `chosen_option` / `answer`, delivering to the posting session (returns `delivered`, `queued`, `delivered_via`, `delivered_at`, `node`; `409` if already resolved; `428` if `passkey_required` remotely). |
| `POST /api/briefs/{id}/reopen` | Move a superseded/set-aside brief back to `open` (`428` remotely without passkey proof). |
| `POST /api/sessions/{name}/send` | Send a message to a live session (`{message, sender, interrupt}` -> returns delivery metadata). |
| `POST /api/sessions/{name}/pause` | Pause/resume a session (`{paused: true\|false}`). |
| `GET /api/sessions/{name}/detail?chat_only=1&since=<iso>&limit=<n>` | Light chat-only reader (gated on `capabilities.detail_chat_only === true`): returns `{session: {name, state, cli, role, project, paused}, chat: [...]}` with no PTY peek, PIDs, accounts, or host paths. |
| `POST /api/webauthn/assert/{options,verify}` | Standard WebAuthn assertion endpoints returning a single-use `X-Fleet-Passkey-Proof` token. |
