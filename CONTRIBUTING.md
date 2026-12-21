# Contributing to Fleet

Thank you for your interest in contributing to Fleet (including the Fleet Deck app, local queue tool, and bundled Vault). By participating, please follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Core Design Principles

1. **Zero third-party runtime dependencies.**
   - `fleetd/` uses only the Python 3 standard library.
   - `web/` uses only plain HTML, CSS, and vanilla ES modules (no build step, no `node_modules` at runtime).
   - Keeping runtime dependencies at zero ensures `launchd` supervisors and long-lived PTY session hosts never break across updates.
2. **Security invariants are non-negotiable.**
   - Never weaken the enforced human gates: `is_agent_caller()` + interactive TTY checks on `fleet migrate` and `--i-am-owner`, Remote Control / supervisor `confirm_remote_restart`, cross-account Claude 2.1.337+ migrate refusal, remote auth + WebAuthn passkey step-up on `POST /api/sessions/spawn`, and kernel loopback peer-process classification (closing owner-only routes with `403` to agent processes and agent-driven browsers, relabeling agent-browser sends, and refusing owner-alias spoofing on agent sends).
   - Never weaken HTTP `Host`, `Origin`, `Sec-Fetch-Site`, `Content-Type`, Tailscale PID verification, device enrollment, or WebAuthn passkey step-up guards in `fleetd/server.py`, `fleetd/security.py`, or `fleetd/webauthn.py`.
   - Never expose secret values anywhere in Fleet or Vault integration code, and never log or store One Tap typed text or Web Push private keys / subscription endpoints.
   - Never send CDP window-focus or window-activation calls (`Target.activateTarget`, `Page.bringToFront`, `Emulation.setFocusEmulationEnabled(false)`) in browser automation or One Tap.
3. **Terminal & quota safety.**
   - When injecting text into PTY sessions (`fleetd/pty_host.py`), send `\r` in a separate `os.write` at least 100 ms after closing bracketed paste (`\x1b[201~`).
   - Never poll Claude's OAuth usage endpoint directly; read local statusline hook outputs and local transcript/cache files.
   - Never kill a Codex process on a home whose SQLite backfill state is incomplete.
   - Run extra Antigravity accounts (`agy-N`) only with both `HOME=<account-home>` and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` so the default macOS Keychain login is never overwritten.
4. **Fleet–Vault contract.**
   - Do not rename the `com.imaginativeprompting.` launchd label prefix, the `-m fleetd.pty_host --name <session>` process argument pattern, `~/.ip-fleet/sessions/<name>.json` (`host_pid`), `fleetd.server` parent identification, or `~/.ip-fleet/passkeys.json` without updating both `fleetd/` and the bundled `vault/` package (see [`vault/AGENTS.md`](vault/AGENTS.md) and [`vault/docs/protocol.md`](vault/docs/protocol.md)).
5. **No personal data in code, docs, fixtures, or tests.**
   - Use synthetic identifiers (`example.com`, `example.test`, `host.tail00000.ts.net`, synthetic UUIDs, temporary directories). Never commit real emails, paths, keys, tokens, tailnet names, IP addresses, or device IDs.

## Running Tests

Always run tests with an isolated temporary `FLEET_STATE_DIR` so your live `~/.ip-fleet` directory is never touched:

```sh
TMP_STATE="$(mktemp -d)"
FLEET_STATE_DIR="$TMP_STATE" python3 -m unittest discover -s tests -p 'test_*.py'
node tests/test_markdown.mjs
rm -rf "$TMP_STATE"
```

To run a single test file:

```sh
FLEET_STATE_DIR="$(mktemp -d)" python3 -m unittest -v tests/test_102_public_config.py
```

To run Vault's Swift test suite (requires Swift 6 command line tools):

```sh
cd vault && swift test
```

## Submitting Changes

- Write failing-first unit tests for bug fixes and security changes.
- Keep commits focused and clear.
- Verify the full test suite passes with a fresh `FLEET_STATE_DIR` before opening a pull request.
