# Changelog

All notable changes to **Fleet** (including **Fleet Deck**, bundled **Vault**, `SETUP.md`, and the local resource queue) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed
- **`fleet push setup` works with a real Vault.** The first public version stopped phone alerts: it put a new key in Vault and deleted the local one without installing the job that signs with it. It now keeps the existing key, installs the job, and deletes the local key only after the job's first signature checks out. If a step fails, it puts everything back. If you ran the earlier version, see [how to tell and how to fix it](docs/push-alerts.md#if-you-ran-an-earlier-version-of-fleet-push-setup).
- Fleet Deck and `fleet doctor` no longer suggest `fleet push setup` when the Mac has no alert keys. Restarting Fleet creates them.

### Added
- `fleet push setup --local` moves alert signing back to the local key file.
- `fleet doctor` and `fleet push status` say when Vault refuses the signing job, and how to approve it again.

## [1.0.0] - 2026-12-20

Initial public open-source release under the [MIT License](LICENSE).

### Added
- **One-command installer (`./install.sh`)** — idempotent macOS setup with prerequisite checks, `--dry-run`, `--no-vault`, `--reinstall`, foreign-checkout and real-home safety guards, `Fleetd.app` codesigning, LaunchAgent setup (`fleet-seats`, `fleetd`, `fleet-one-tap`, and bundled `vault`), and readiness verification.
- **One-shot setup prompt (`SETUP.md`)** — interactive agent-driven setup guide for installing Fleet, configuring a Chief of Staff, a Usage Manager, the bundled local GPU/render queue, and a scalable team structure.
- **Permanent Seat Keeper (`fleetd/seatd.py`) & Program Pins (`fleetd/pins.py`)** — keeps managed PTY sessions alive across `fleetd` restarts and pins CLI binaries to Fleet-owned copies so background CLI auto-updates never invalidate running macOS TCC permissions.
- **Fleet Deck (`web/`)** — zero-dependency vanilla ES module PWA for Mac and iPhone over private Tailscale Serve HTTPS with four tabs (**Usage**, **Vault**, **One Tap**, **Agents**) plus **Settings**:
  - **Usage** — local-only 5-hour and 7-day quota meters, reset countdowns, same-CLI **Hand off**, and Claude OAuth login-expiry warnings (48 h / 12 h / 2 h) with automatic session moves off an ending login.
  - **Vault (`vault/`)** — bundled native Swift 6 macOS menu-bar app and CLI for encrypted secrets with Touch ID / Face ID approvals, **Trust for Vault** phone passkey pairing, one-tap **Freeze**, and **Agent Mode** guardrails.
  - **One Tap (`127.0.0.1:7401`)** — Face ID-gated live browser checkpoint relay supporting taps, short-text typing (≤200 characters), and `Backspace`/`Enter`/`Tab` into a focused input box with zero-text/zero-hash logging and no CDP window-focus calls.
  - **Agents** — pending agent briefs, live and parked sessions across `claude`, `codex`, and `agy`, readable **Clean Chat** history with plain-language tool steps, sending local Mac files as the owner, cross-CLI messaging, and Face ID-approved spawn proposals.
  - **Phone alerts (`fleetd/webpush.py`)** — pure-stdlib W3C Web Push (P-256 ECDH, HKDF-SHA256, AES-128-GCM, VAPID ES256) to the iPhone Home Screen app via **Settings → Alerts on this phone**, with a built-in test alert proof.
- **Security & isolation (`fleetd/security.py`, `fleetd/webauthn.py`, `fleetd/owner_send.py`)** — strict loopback-only default bind, HTTP Host/Origin/`Sec-Fetch-Site`/Content-Type guards, macOS kernel peer-process verification on loopback (including agent browsers), enrolled Tailscale device allowlist, pure-stdlib WebAuthn ES256 passkey step-up, Deck payload sanitization, and owner-only route enforcement.
- **Local GPU / render queue** — pure-stdlib Python queue tool with job classes, memory ceilings, honest estimates, and live status view so heavy local jobs do not crash the Mac.
- **Zero-side-effect demo mode (`./bin/fleetd --demo fixtures/real-shaped.json`)** — lets anyone explore Fleet Deck locally without touching `~/.ip-fleet`.
