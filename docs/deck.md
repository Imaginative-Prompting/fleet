# Fleet Deck (Mac & iPhone App)

**Fleet Deck** is the zero-dependency Progressive Web App served by `fleetd` (`http://127.0.0.1:7399` locally, and `https://<your-mac>.<your-tailnet>.ts.net` privately over Tailscale Serve). You open it in your Mac browser or install it to your iPhone Home Screen to handle the checkpoints only a person can approve.

---

## Try Demo Mode First (Zero Side Effects)

Explore the full Fleet Deck interface immediately without installing anything or touching `~/.ip-fleet`:

```sh
./bin/fleetd --demo fixtures/real-shaped.json
# Open http://127.0.0.1:7499
```

---

## Connect Your iPhone Over Private Tailscale HTTPS

Fleet Deck is never exposed to the public internet and never uses Tailscale Funnel.

### 1. Enable Tailscale Serve HTTPS

1. Install and sign in to [Tailscale](https://tailscale.com/) on both your Mac and your iPhone under the same tailnet account.
2. In the [Tailscale admin console](https://login.tailscale.com/admin/dns), enable **MagicDNS** and **HTTPS Certificates**.
3. On your Mac, enroll the Mac itself and publish `127.0.0.1:7399` over private tailnet HTTPS:

```sh
fleet devices trust-self
fleet https setup
```

### 2. Pair and Add to Home Screen

```sh
fleet qr
```

1. Scan the QR code with your iPhone Camera (or open `http://127.0.0.1:7399/pair` on your Mac) and open it in **Safari**.
2. On first run with Tailscale connected, Fleet enrolls your Mac and iOS device(s) under your Tailscale user in `~/.ip-fleet/trusted_devices.json`. Any other Tailscale device is blocked (`403`) and queued under **Settings → Waiting to be let in** on your Mac until you approve it.
3. Reload on your iPhone, then tap **Share → Add to Home Screen** so Fleet Deck runs full-screen and can receive Web Push alerts.

### 3. Add a Face ID Passkey

High-impact remote actions (Vault approvals, spawn approvals, One Tap, sending local files, security/account changes) require a WebAuthn passkey assertion from your iPhone:

1. Open Fleet Deck on your iPhone over Tailscale HTTPS.
2. Go to **Settings → Face ID → Set up** (or **Add** for another device).
3. Complete the Face ID prompt. Only the public key is stored in `~/.ip-fleet/passkeys.json`; the private key never leaves iOS Secure Enclave / iCloud Keychain.

To approve Vault requests from your phone as well, follow [Trust for Vault](vault.md#trust-your-iphone-passkey-in-vault). To turn on background phone notifications, see [Phone Alerts (Web Push)](push-alerts.md).

---

## The Four Tabs + Settings

### Usage
- Live **5-hour** and **7-day** usage meters and reset countdowns across Claude Code, Codex, and Antigravity accounts (read strictly from local hooks, transcripts, and caches — never polling OAuth usage endpoints).
- **Claude login-expiry protection:** warns at **48 h**, **12 h**, and **2 h** before a Claude OAuth login expires, stops placing new sessions on that account in its last **2 hours**, and automatically hands off sessions to another healthy Claude account when a login is within 1 hour of ending or signs out.
- **Hand off:** moves a session to another account of the **same CLI** (Claude → Claude, Codex → Codex) when one account runs low. Hidden automatically when you only have one account of that CLI.

### Vault
- Plain-language pending approval cards showing the key name and destination (never secret values) with **Approve / Deny** via Face ID.
- Key inventory (names and hints only), audit log, one-tap **Freeze / Unfreeze**, and **Agent Mode** toggle (off in one tap; back on with Face ID).
- See [`docs/vault.md`](vault.md).

### One Tap
- Live viewport of a single Agent Browser tab waiting on a captcha or sign-in box.
- Supports **Fit / 2× / 3×** zoom, drag-to-pan, tapping in place, and typing short text (≤200 characters) or `Backspace`/`Enter`/`Tab` into a focused box.
- Protected by once-per-session Face ID and ends immediately on **Done** or automatically after 3 minutes.
- See [`docs/one-tap.md`](one-tap.md).

### Agents
- Compact **Briefs** strip at the top for questions or blockers agents posted via `fleet_post_brief`.
- Live and parked sessions across `claude`, `codex`, and `agy` with:
  - **Clean Chat** — readable conversation history streamed via SSE with plain-language tool summaries instead of raw terminal escape codes.
  - **Send files as you** — pick local files from your Mac and send them directly to a session as the owner (payload-bound Face ID on phone).
  - **Spawn proposals** — review agent spawn requests and launch them with your Face ID approval and chosen account.
  - **Per-session Hand off, Park, Reopen, and Restart** actions under the session menu (`⋯`).
- Every loopback request (including agent-driven browsers) is verified in the macOS kernel so agents are blocked (`403`) from owner-only actions and agent-originated messages are always labeled with their real sender.

### Settings (Gear Icon)
- **Tailscale** status and private HTTPS address.
- **Alerts on this phone** (Home Screen Web Push + 60-second test alert proof).
- **Face ID** passkey enrollment, revocation, and **Trust for Vault**.
- **Waiting to be let in** / enrolled Tailscale devices (revoking a device signs it out immediately and stops its push alerts).
- Account toggles and daemon health diagnostics.
