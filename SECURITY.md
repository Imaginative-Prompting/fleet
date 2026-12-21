# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Use GitHub's private vulnerability reporting instead: open this repository's **Security** tab → **Report a vulnerability**. Include what you did, what you observed, and the commit SHA you tested. Never include real API keys, tokens, emails, IP addresses, or machine identifiers; synthetic examples are sufficient.

## Scope & Threat Models

This repository (`fleet`) ships **Fleet** (daemon, CLI, permanent seat keeper, One Tap relay, Web Push alerts, local resource queue, and the **Fleet Deck** app) and the bundled **Vault** macOS key manager:

- **Fleet (system, Fleet Deck, One Tap, Web Push, local queue):** see [`docs/security.md`](docs/security.md) for the threat model, spawn & human-gate trust model, HTTP CSRF/DNS-rebinding guards, kernel loopback peer checks (including agent browsers), Tailscale kernel PID verification, WebAuthn passkey step-up, Fleet Deck payload sanitization, and One Tap containment.
- **Vault (`vault/`):** see [`vault/SECURITY.md`](vault/SECURITY.md) for what counts as a Vault vulnerability and [`vault/docs/DESIGN.md`](vault/docs/DESIGN.md) for Vault's enforced-vs-trust threat model.

## Supported Versions

Security fixes land on the newest release on `main`. There are no long-term support branches.
