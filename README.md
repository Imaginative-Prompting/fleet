<div align="center">

<img src="docs/assets/hero.png" alt="Fleet and Fleet Deck — local-first multi-agent control center on Mac and iPhone" width="100%" />

# Fleet

**Local-first multi-agent infrastructure for macOS, paired with Fleet Deck on your Mac and iPhone.**
Your coding agents (`claude`, `codex`, `agy`) run in real terminals on your Mac, while you handle human checkpoints—usage handoffs, encrypted Vault approvals, One Tap browser prompts, and phone alerts—over private Tailscale HTTPS.

[![Tested on macOS 26 Apple Silicon](https://img.shields.io/badge/macOS_26-Apple_Silicon-111111?style=flat-square&logo=apple&logoColor=white)](docs/install.md) [![Python 3.11+ Stdlib](https://img.shields.io/badge/Python-3.11%2B_stdlib-2b5b84?style=flat-square&logo=python&logoColor=white)](docs/architecture.md) [![Runtime Deps: None](https://img.shields.io/badge/runtime_deps-none-16a34a?style=flat-square)](CONTRIBUTING.md) [![Vault Swift 6](https://img.shields.io/badge/Vault-Swift_6-f05138?style=flat-square&logo=swift&logoColor=white)](vault/README.md) [![License: MIT](https://img.shields.io/badge/license-MIT-3b82f6?style=flat-square)](LICENSE)

[One-Shot Setup](#one-shot-setup-prompt) · [Visual Tour](#visual-tour) · [Quickstart](#quickstart) · [Architecture](#architecture) · [Docs](#documentation) · [FAQ](#faq)

**Watch the video:** [https://youtu.be/73i8yjKP5V8](https://youtu.be/73i8yjKP5V8)

</div>

---

## One-Shot Setup Prompt

To install Fleet along with a Chief of Staff, a GPU Manager, a Usage Manager, a local GPU/render queue, and a clean agent team structure tailored to your Mac and subscriptions, tell your coding agent (Claude Code, Codex, or Antigravity):

```text
Read SETUP.md in github.com/Imaginative-Prompting/fleet and set me up.
```

Your agent asks which CLIs and accounts you have, what Mac you run, and what you make—then sets up and **proves** only what fits your answers. See [`SETUP.md`](SETUP.md) and [`docs/setup-prompt.md`](docs/setup-prompt.md).

---

## Visual Tour

Everything below runs locally on your Mac and connects privately to your iPhone over Tailscale HTTPS.

<table>
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/assets/deck.gif" alt="Fleet Deck showing Clean Chat, Usage meters, and same-CLI Hand off to Claude 2" width="270" /><br />
      <strong>Fleet Deck &amp; Hand Off</strong><br />
      <sub>Clean Chat, live 5 h / 7 d usage meters, and same-CLI Hand off between accounts.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/assets/one-tap.gif" alt="One Tap unlocking with Face ID, tapping an input box, and typing a code" width="270" /><br />
      <strong>One Tap (Tap + Type)</strong><br />
      <sub>Face ID-gated live tab view: tap and type up to 200 chars or keys, never logged.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/assets/vault.gif" alt="Fleet Deck Vault tab approving a key request with Face ID and Freeze/Unfreeze" width="270" /><br />
      <strong>Bundled Vault</strong><br />
      <sub>Plain-language Face ID key approvals (never showing values), one-tap Freeze, and audit log.</sub>
    </td>
  </tr>
</table>

---

## What's Inside

- **Usage** — Live 5-hour and 7-day usage meters, Claude login-expiry warnings with automatic moves off an ending login, and same-CLI **Hand off** across Claude Code, Codex, and Antigravity, read strictly from local hooks and logs.
- **Vault** — Bundled native Swift 6 macOS key manager ([`vault/`](vault/README.md)) that lets agents use approved keys without Vault or Fleet ever revealing a secret value.
- **One Tap** — Isolated loopback browser relay (`127.0.0.1:7401`) for Face ID-gated clicks and short-text typing (≤200 characters plus `Backspace`/`Enter`/`Tab`), with nothing logged and no window-focus stealing.
- **Agents** — Pending briefs, live and parked sessions, readable **Clean Chat** history, local file sending as the owner, cross-CLI messaging, and Face ID-approved spawns, with kernel loopback checks blocking agents (`403`) from owner-only actions.
- **Phone alerts** — Native W3C Web Push notifications to your iPhone Home Screen app (**Settings → Alerts on this phone**) for One Tap checkpoints and Claude login-expiry moves, with a built-in test alert to mark delivery **Proven**.
- **Local GPU & Render Queue** — Standard-library Python queue ([`tools/queue/gpu_queue.py`](tools/queue/gpu_queue.py)) with workload classes, memory ceilings, and live status so heavy builds and renders do not crash your Mac.

---

## Quickstart

### Requirements

- **Tested on macOS 26 on Apple Silicon**
- **Python 3.11+** (`install.sh` checks `/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`, or `FLEETD_PYTHON`; clean-VM installs are tested with Homebrew Python 3.15.2)
- **Xcode Command Line Tools** (`xcode-select --install` — `clang` for `Fleetd.app`, and **Swift 6+** for bundled Vault)
- At least one supported CLI installed locally: [Claude Code](https://docs.anthropic.com/en/docs/claude-code) (`claude`), [Codex CLI](https://github.com/openai/codex) (`codex`), or Antigravity CLI (`agy`)
- **iTerm2** *(optional, for interactive managed tabs; headless sessions work without it)* and **[Tailscale](https://tailscale.com/)** *(optional for local-only use; required for private iPhone HTTPS + Face ID)*

### 1. Install on Your Mac

Clone the repository into any folder and run `./install.sh`:

```sh
git clone https://github.com/Imaginative-Prompting/fleet
cd fleet
./install.sh
```

`./install.sh` checks prerequisites (printing a one-line fix for anything missing), initializes `~/.ip-fleet/` and `~/.local/bin/fleet`, builds and signs `~/Applications/Fleetd.app`, starts the permanent Seat Keeper (`com.imaginativeprompting.fleet-seats`), Fleet daemon (`127.0.0.1:7399`), and One Tap (`127.0.0.1:7401`) LaunchAgents, builds and installs bundled `vault/` (when Swift 6+ is present), and checks readiness.

```sh
./install.sh --dry-run    # Print the install plan without changing anything
./install.sh --no-vault   # Install Fleet & One Tap without building Vault
./install.sh --reinstall  # Take over an existing install from another checkout
```

> **macOS Permissions:** Add `~/Applications/Fleetd.app` under **System Settings → Privacy & Security → Full Disk Access** (and allow **Automation → iTerm** if you use iTerm2 tabs). Test with `fleet test-tab --daemon`.

### 2. Connect Your iPhone (Private Tailscale HTTPS + Face ID)

1. Sign in to [Tailscale](https://tailscale.com/) on your Mac and iPhone under the same tailnet, and enable **MagicDNS** and **HTTPS Certificates** in the Tailscale admin console.
2. Publish Fleet Deck privately over Tailscale Serve and print a pairing QR code:

```sh
fleet devices trust-self
fleet https setup
fleet qr
```

3. Scan the QR code in **Safari** on your iPhone (unrecognized devices queue under **Settings → Waiting to be let in** on your Mac until approved), tap **Share → Add to Home Screen**, and open Fleet Deck from its Home Screen icon.
4. Add a Face ID passkey in **Settings → Face ID → Set up** (or **Add** for another device).
5. **If Vault is installed:** open **Settings → Face ID → Trust for Vault**, copy the ready-made line it shows, run it in Terminal on your Mac, and confirm with Touch ID or your Mac password. Save your Vault **Recovery Kit…** off your Mac.
6. **Optional phone alerts:** open **Settings → Alerts on this phone**, turn alerts on, and press **Send me a test alert** (close Fleet Deck and tap the alert a minute later so delivery marks **Proven**).

### 3. Try Without Installing (Demo Mode)

Explore Fleet Deck locally without touching `~/.ip-fleet`:

```sh
./bin/fleetd --demo fixtures/real-shaped.json
# Open http://127.0.0.1:7499
```

For manual steps, multi-account setup (`claude-2..4`, `codex-2`, `agy-2`), and clean uninstall commands, see [`docs/install.md`](docs/install.md).

---

## Architecture

Fleet runs locally on your Mac with pure Python 3 standard library (`fleetd/`, `tools/queue/`), vanilla ES modules (`web/`), and Swift 6 (`vault/`). Long-lived agent PTY sessions run under the permanent Seat Keeper (`com.imaginativeprompting.fleet-seats`) with Program Pins so `fleetd` restarts and CLI updates do not drop running agents or macOS TCC permissions.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.png" />
  <img alt="Fleet local-first architecture: iPhone and Mac browser over Tailscale HTTPS to loopback Fleet daemon, Seat Keeper, One Tap relay, bundled Vault, managed sessions, and local GPU queue" src="docs/assets/architecture-light.png" width="100%" />
</picture>

- **No Fleet account, cloud server, or telemetry.** Default bind is strictly `127.0.0.1` (`:7399` and `:7401`).
- **Kernel-verified loopback isolation.** Every loopback request—including browser requests—checks the calling peer process in the macOS kernel so agent processes and agent browsers receive `403` on owner-only actions and cannot send bare messages as the owner.
- **Deep dives:** [`docs/architecture.md`](docs/architecture.md) · [`docs/security.md`](docs/security.md) · [`docs/seat-keeper.md`](docs/seat-keeper.md)

---

## The Four Tabs & Common CLI Commands

| Tab | What it's for |
|---|---|
| **Usage** | 5-hour and 7-day usage meters, reset countdowns, Claude login-expiry warnings + automatic session moves off an ending login, and same-CLI **Hand off** (hidden when you have only one account of each). |
| **Vault** | Plain-language approval cards (Approve/Deny with Face ID), key inventory (names & hints only), audit log, one-tap Freeze/Unfreeze, and Agent Mode toggle. |
| **One Tap** | Pending browser checkpoints with live viewport, Fit/2×/3× zoom & pan, tap & short-text typing (≤200 chars or `Backspace`/`Enter`/`Tab`), 3-minute timer, and Done button. |
| **Agents** | Compact **Briefs** strip at the top, live & parked sessions, readable **Clean Chat** history, sending local Mac files as the owner, direct messaging, and Face ID-approved spawn proposals. |
| **Settings (gear)** | Tailscale status, **Alerts on this phone**, Face ID passkeys & **Trust for Vault**, enrolled devices, account toggles, and daemon health. |

```sh
fleet list                       # Live sessions + pending spawn proposals
fleet usage                      # Quota & reset timers across enabled accounts
fleet accounts status            # Auth & login-expiry status across accounts
fleet accounts login claude-1    # Sign in an account slot
fleet send <session> "message"   # Send a message to any live Claude/Codex/AGY session
fleet peek <session>             # Inspect recent session output
fleet brief list                 # List pending agent briefs
fleet approve <id>               # Approve and launch a pending spawn proposal
fleet park <session>             # Cleanly park an idle session for later resume
fleet reopen <session>           # Reopen a parked session
fleet qr                         # Print iPhone Tailscale pairing QR & URL
fleet doctor                     # Check CLIs, accounts, Tailscale, Web Push, and daemon health
```

---

## Documentation

| Guide | What it covers |
|---|---|
| [`SETUP.md`](SETUP.md) · [`docs/setup-prompt.md`](docs/setup-prompt.md) | One-shot agent setup prompt (Fleet, Chief of Staff, GPU Manager, Usage Manager, queue, team structure) |
| [`docs/install.md`](docs/install.md) | Prerequisites, `./install.sh` flags, macOS permissions, multi-account setup, manual install, uninstall |
| [`docs/deck.md`](docs/deck.md) | Fleet Deck on Mac & iPhone, Tailscale Serve HTTPS, pairing, Face ID, Clean Chat, Send files, demo mode |
| [`docs/one-tap.md`](docs/one-tap.md) | One Tap isolated relay (`:7401`), tapping & short-text typing (≤200 chars), containment guarantees |
| [`docs/vault.md`](docs/vault.md) · [`vault/README.md`](vault/README.md) | Bundled macOS key manager, Recovery Kit, **Trust for Vault**, Freeze, Agent Mode, secret-read hooks |
| [`docs/push-alerts.md`](docs/push-alerts.md) | iPhone Home Screen Web Push alerts (**Settings → Alerts on this phone**), test proof, VAPID keys |
| [`docs/queue.md`](docs/queue.md) · [`tools/queue/README.md`](tools/queue/README.md) | Bundled local GPU & render queue (`tools/queue/gpu_queue.py`) and Fleet integration |
| [`docs/architecture.md`](docs/architecture.md) · [`docs/seat-keeper.md`](docs/seat-keeper.md) | Process model, `Fleetd.app` supervisor, permanent Seat Keeper, Program Pins, Fleet–Vault contract |
| [`docs/security.md`](docs/security.md) · [`SECURITY.md`](SECURITY.md) | Threat model, human gates, HTTP/Tailscale/passkey guards, kernel peer checks, vulnerability reporting |
| [`docs/sessions-provider-api.md`](docs/sessions-provider-api.md) | Optional local HTTP + SSE contract for companion apps |
| [`docs/troubleshooting.md`](docs/troubleshooting.md) | Diagnostics (`fleet doctor`), permissions, Tailscale, Web Push, Vault, One Tap, and account fixes |
| [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Release notes, contributor guide, test commands, and community standards |

---

## FAQ

**Is there a Fleet cloud account, relay server, or telemetry?**
No. Fleet listens strictly on `127.0.0.1` (`:7399` and `:7401`) on your Mac. Your iPhone connects privately through your own Tailscale tailnet (`tailscale serve` HTTPS, never Funnel).

**Do I need Tailscale or an iPhone to use Fleet?**
No. Everything runs locally on your Mac at `http://127.0.0.1:7399` and through the `fleet` CLI. Tailscale is only needed if you want to reach Fleet Deck from your phone.

**Does Fleet ever see or store my API keys?**
No. Bundled **Vault** encrypts secrets locally with its master key in your macOS Keychain and has no API that returns a raw secret value. Fleet only receives key names, short hints, and signed approval metadata.

**Can an agent impersonate me or run owner-only actions over localhost?**
No. Every loopback HTTP request—including requests from agent-driven browsers—is checked against its peer process in the macOS kernel. Owner-only routes (Clean Chat transcripts, local file browsing/sending, resolving briefs as owner, security/spawn/settings routes) return `403`, and agent-originated sends are always labeled with their real sender.

**Why no third-party runtime dependencies?**
Daemon supervisors (`launchd`) and long-lived PTY wrappers break when virtualenvs, npm packages, or Homebrew Python formulas shift underneath them. Pure Python 3 stdlib (`fleetd/`, `tools/queue/`), vanilla ES modules (`web/`), and Swift 6 (`vault/`) keep Fleet stable across updates.

**Does Fleet run on Windows or Linux?**
Fleet is built and tested for **macOS** (`launchd`, `Fleetd.app`, XNU `proc_pidinfo`, macOS Keychain/Touch ID in Vault). If you want to port it to Linux or Windows/WSL, [`SETUP.md`](SETUP.md) spells out the exact OS-specific pieces to ask your agent to adapt.

**How do I uninstall cleanly?**
Everything `./install.sh` creates lives under `$HOME` (`~/Library/LaunchAgents/`, `~/Applications/Fleetd.app`, `~/.local/bin/fleet`, `~/.ip-fleet/`). Copy-paste uninstall commands that leave your Vault encrypted database safe are in [`docs/install.md#uninstalling-cleanly`](docs/install.md#uninstalling-cleanly).

---

## License

Free and open source under the [MIT License](LICENSE) (`Copyright (c) 2026 Imaginative Prompting`), covering both Fleet and bundled Vault. Bundled fonts in `web/fonts/` (**Bricolage Grotesque**, **Geist Mono**, and **Instrument Sans**) are licensed under the [SIL Open Font License 1.1](web/fonts/OFL.txt) (`Copyright 2022 The Bricolage Grotesque Project Authors`, `Copyright 2024 The Geist Project Authors`, `Copyright 2022 The Instrument Sans Project Authors`).
