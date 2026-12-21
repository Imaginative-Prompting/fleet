# Troubleshooting

Start with a full diagnostic snapshot on your Mac:

```sh
fleet doctor
```

Warnings for optional tools you haven't installed (for example Codex CLI, Antigravity CLI, iTerm2, or Tailscale on a local-only install) are normal and harmless.

---

## Installer (`./install.sh`)

### "`install.sh` refused because an existing install points at another checkout"
By design, `./install.sh` refuses to silently take over LaunchAgents, `~/Applications/Fleetd.app`, or ports `7399`/`7401` belonging to a different checkout. Read the path it printed; if you intentionally want this checkout to take over, run:

```sh
./install.sh --reinstall
```

### "`install.sh` refused because `$HOME` doesn't match my user home"
`launchd`'s `gui/$UID` domain is per macOS user, not per `$HOME`, so a fake `HOME` cannot isolate a live install. Run `./install.sh` with your normal user `$HOME`.

### `fleet: command not found` after install
Add `~/.local/bin` to your shell `PATH`:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

Add that line to `~/.zshrc` and open a new terminal.

---

## macOS Permissions & Terminals

### Sessions can't read workspace files or transcripts
Grant `~/Applications/Fleetd.app` **Full Disk Access** in **System Settings → Privacy & Security → Full Disk Access**, then restart `fleetd`:

```sh
launchctl kickstart -k "gui/$(id -u)/com.imaginativeprompting.fleetd"
```

*(Restarting `fleetd` does **not** kill managed sessions supervised by the permanent Seat Keeper `com.imaginativeprompting.fleet-seats`.)*

### Interactive iTerm2 tabs fail to open
Allow **System Settings → Privacy & Security → Automation → Fleetd → iTerm** and test with:

```sh
fleet test-tab --daemon
```

Headless sessions work without iTerm2.

---

## Tailscale, Pairing & Face ID

### Phone cannot open `https://<your-mac>.<your-tailnet>.ts.net`
1. Confirm Tailscale is signed in on **both** your Mac and your iPhone under the same tailnet.
2. Confirm **MagicDNS** and **HTTPS Certificates** are enabled in the Tailscale admin console.
3. Re-run:

```sh
fleet devices trust-self
fleet https setup
tailscale serve status
```

### "Waiting to be let in" / `403` on a new device
Open Fleet Deck on your Mac (`http://127.0.0.1:7399`), go to **Settings → Waiting to be let in**, and approve the device.

### One Tap says Face ID setup is required (`403 passkey_setup_required`)
One Tap fails closed until at least one passkey is registered. Open Fleet Deck on your iPhone over Tailscale HTTPS, open **Settings → Face ID → Set up**, and complete Face ID.

---

## Vault

### Phone Face ID approval is refused by Vault ("no phone passkey is trusted yet")
Vault pins trusted phone passkeys separately from Fleet's state directory. After registering your passkey in Fleet Deck, open **Settings → Face ID → Trust for Vault**, copy the command shown there, run it in Terminal on your Mac, and confirm with Touch ID or your Mac password.

### Vault wasn't built during `./install.sh`
Vault requires Swift 6+ (`xcode-select --install`). Once installed, re-run `./install.sh` (or `(cd vault && scripts/build.sh && scripts/install.sh)`).

---

## One Tap

### Typing says "Tap the box you want to type in first"
Tap directly inside the input field on the live image first so the page gives it focus, wait for the refreshed frame, then enter text in **Type here** (up to 200 characters) and press Send.

### `409` "The page changed. Refreshing…"
The browser tab navigated or reloaded after your last frame. Wait for the updated frame and tap or type again.

### Checkpoint expired
Requests expire automatically after 3 minutes (180 seconds). Ask the session to run `fleet browser tap-request` again if you still need it.

---

## Accounts, Usage & Login Expiry

### `Account claude-1` shows `LOGGED OUT` or login-expiry warnings
Sign in again on your Mac:

```sh
fleet accounts login claude-1
```

If you have a second Claude account enabled (`claude-2`), Fleet stops placing new sessions on an account in its last 2 hours before OAuth expiry and automatically moves sessions to another healthy Claude account within 1 hour of expiry.

### `Account identity` check warns of duplicate accounts
Two enabled slots are signed into the same underlying account email/UUID. Fleet merges their usage meters into one pool so estimates stay honest; sign one slot into a distinct account or disable the duplicate slot with `fleet accounts status`.

---

## Phone Alerts (Web Push)

See [Troubleshooting Phone Alerts](push-alerts.md#troubleshooting-phone-alerts).

---

## Inspecting Logs & Services

```sh
# Check all four LaunchAgents
launchctl print "gui/$(id -u)/com.imaginativeprompting.fleet-seats" | head -n 20
launchctl print "gui/$(id -u)/com.imaginativeprompting.fleetd" | head -n 20
launchctl print "gui/$(id -u)/com.imaginativeprompting.fleet-one-tap" | head -n 20
launchctl print "gui/$(id -u)/com.imaginative-prompting.vault" | head -n 20

# Daemon logs
tail -n 100 ~/.ip-fleet/logs/fleetd.err.log
```
