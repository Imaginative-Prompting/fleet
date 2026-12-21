# Installing Fleet on macOS

Fleet installs entirely under your home directory (`$HOME`) with zero third-party runtime dependencies. Nothing is installed system-wide and nothing phones home.

---

## Requirements

- **Tested on macOS 26 on Apple Silicon**
- **Python 3.11+** in `/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`, or pointed to by `FLEETD_PYTHON` (clean-VM installs are tested with Homebrew Python 3.15.2)
- **Xcode Command Line Tools** (`xcode-select --install` — `clang` for `Fleetd.app`, and **Swift 6+** to build bundled Vault)
- **At least one supported agent CLI:**
  - [Claude Code](https://docs.anthropic.com/en/docs/claude-code) (`claude`)
  - [Codex CLI](https://github.com/openai/codex) (`codex`)
  - Antigravity CLI (`agy`)
- **iTerm2** *(optional)* — for interactive managed terminal tabs; headless sessions work without it
- **[Tailscale](https://tailscale.com/)** *(optional)* — required only for iPhone access over private HTTPS + Face ID

---

## Quick Install (`./install.sh`)

Clone the repository into any folder and run `./install.sh`:

```sh
git clone https://github.com/Imaginative-Prompting/fleet
cd fleet
./install.sh
```

Or hand [`SETUP.md`](../SETUP.md) to your coding agent to install Fleet and set up your Chief of Staff, Usage Manager, local queue, and team structure in one interactive pass (see [`docs/setup-prompt.md`](setup-prompt.md)).

### Installer Flags

```sh
./install.sh --dry-run    # Check prerequisites and print the plan without changing anything
./install.sh --no-vault   # Install Fleet & One Tap without building bundled Vault
./install.sh --reinstall  # Take over an existing install from another checkout and rebuild Fleetd.app
```

### Safety & Idempotency

- Re-running `./install.sh` from the same checkout is safe and idempotent — steps already configured report `already set up`, and a running Seat Keeper is never restarted unnecessarily.
- If an existing LaunchAgent plist or `~/Applications/Fleetd.app` belongs to a **different checkout**, or another process already owns port `7399` or `7401`, `./install.sh` prints what it found and exits non-zero without changing anything unless you explicitly pass `--reinstall`.
- `./install.sh` refuses to run with a spoofed `$HOME` that does not match your macOS user database home, because `launchd`'s `gui/$UID` domain is per user.

---

## macOS Permissions

1. Make sure `~/.local/bin` is on your `PATH` (open a new terminal or add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc`).
2. Grant `~/Applications/Fleetd.app` **Full Disk Access** in **System Settings → Privacy & Security → Full Disk Access** so the daemon and managed seats can read transcripts and workspace files reliably.
3. If you use interactive iTerm2 tabs, allow **System Settings → Privacy & Security → Automation → Fleetd → iTerm** and verify with:

```sh
fleet test-tab --daemon
```

Because `Fleetd.app` is compiled and signed with a stable local identity in `~/.ip-fleet/signing/`, these macOS TCC grants survive rebuilds.

---

## Multi-Account Setup (Optional)

By default, Fleet enables one account slot per CLI (`claude-1`, `codex`, `agy`) pointing at their standard directories (`~/.claude`, `~/.codex`, `~/.gemini/antigravity-cli`). Additional slots (`claude-2..4`, `codex-2`) are pre-defined and disabled until you enable them:

```sh
fleet accounts status
fleet accounts enable claude-2
fleet accounts login claude-2
```

- **Claude accounts:** each slot gets its own `CLAUDE_CONFIG_DIR`.
- **Codex accounts:** each slot gets its own `CODEX_HOME`.
- **Antigravity accounts (`agy-2`, …):** add an entry in `~/.ip-fleet/accounts.json` with `config_dir` set to `<separate-home>/.gemini/antigravity-cli` and sign in **only** through `fleet accounts login agy-2` (which isolates `HOME` and sets `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` so the default macOS Keychain login is never touched).

If you install an additional CLI (`claude`, `codex`, or `agy`) after your first setup, re-run `./install.sh` (or `fleet accounts init`) so the `ip-fleet` MCP server is registered for it.

---

## Manual Step-by-Step Install

If you prefer to run every step yourself instead of `./install.sh`:

```sh
# 1. Link `fleet` into ~/.local/bin, register the `ip-fleet` MCP server, and seed ~/.ip-fleet/
./bin/fleet accounts init

# 2. Create a local self-signed Code Signing identity in ~/.ip-fleet/signing/ (one-time)
tools/launchd/ensure-fleetd-signing-identity.sh

# 3. Compile, sign, and install ~/Applications/Fleetd.app
tools/launchd/build-fleetd-app.sh --install

# 4. Install and start the permanent Seat Keeper (com.imaginativeprompting.fleet-seats) before fleetd
python3 tools/launchd/install-seatd.py --install

# 5. Preview, then install and start ~/Library/LaunchAgents/com.imaginativeprompting.fleetd.plist
python3 tools/launchd/install-fleetd.py
python3 tools/launchd/install-fleetd.py --install

# 6. Install and start the loopback One Tap LaunchAgent (127.0.0.1:7401)
python3 tools/launchd/install-one-tap.py > ~/Library/LaunchAgents/com.imaginativeprompting.fleet-one-tap.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.imaginativeprompting.fleet-one-tap.plist

# 7. Optional: build and install bundled Vault (requires Swift 6)
(cd vault && scripts/build.sh && scripts/install.sh)

# 8. Verify readiness
curl -fsS http://127.0.0.1:7399/health
fleet doctor
```

To keep your Mac awake while you step away, run `fleet trip on` (`fleet trip off` stops it).

---

## Uninstalling Cleanly

Everything `./install.sh` creates lives under `$HOME`:

```sh
# 1. Stop and remove Fleet's LaunchAgents
for label in com.imaginativeprompting.fleetd \
             com.imaginativeprompting.fleet-one-tap \
             com.imaginativeprompting.fleet-seats \
             com.imaginativeprompting.fleet-awake; do
  launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true
  rm -f "$HOME/Library/LaunchAgents/${label}.plist"
done

# 2. Optional: stop and remove bundled Vault (save your Recovery Kit / keys first!)
launchctl bootout "gui/$(id -u)/com.imaginative-prompting.vault" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/com.imaginative-prompting.vault.plist"
rm -rf "$HOME/Applications/Vault.app" "$HOME/.local/bin/vault"

# 3. Remove Fleetd.app, the CLI symlink, and local Fleet state (omit ~/.ip-fleet to keep settings/logs)
rm -rf "$HOME/Applications/Fleetd.app" "$HOME/.local/bin/fleet" "$HOME/.ip-fleet"
```

If you configured Tailscale Serve, reset the route with `tailscale serve reset`. Vault's encrypted database under `~/Library/Application Support/Vault/` is intentionally left untouched by the commands above so you never lose keys by accident.

---

## Windows & Linux Note

Fleet is built and tested for **macOS** (`launchd`, `Fleetd.app` Mach-O launcher, XNU `proc_pidinfo` peer verification, Keychain/Touch ID in bundled Vault). The core Python server (`fleetd/`), web UI (`web/`), and local resource queue are pure stdlib Python + vanilla ES modules, so Linux/WSL ports are feasible if you replace the macOS service supervisor, kernel PID inspection (`SO_PEERCRED` on Linux), and Keychain/Vault pieces — see [`SETUP.md`](../SETUP.md) for the exact porting checklist.
