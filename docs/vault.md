# Vault Integration (Bundled in `vault/`)

**Vault** is a native Swift 6 macOS menu-bar app and CLI shipped inside [`vault/`](../vault/README.md) under the same MIT license. It keeps API keys and deploy secrets encrypted on your Mac (with its master key in your macOS Keychain) so coding agents can **use** approved keys without Vault or Fleet ever showing them a secret's value.

Fleet runs cleanly without Vault. When Swift 6+ is present, `./install.sh` builds and installs Vault automatically (`~/Applications/Vault.app`, `~/.local/bin/vault`, and LaunchAgent `com.imaginative-prompting.vault`).

---

## Installing or Updating Vault Later

If you ran `./install.sh --no-vault` or installed Xcode Command Line Tools afterward, either re-run `./install.sh` or build Vault directly:

```sh
cd vault
scripts/build.sh
scripts/install.sh
```

For an update, approve the build first: `vault release request $PWD/build/Vault.app` (Face ID on the phone or Touch ID on the Mac), then run `scripts/install.sh`.

Verify Vault is responding:

```sh
~/.local/bin/vault status
```

---

## Save Your Recovery Kit First

Right after Vault is installed:

1. Click the **Vault** menu-bar icon on your Mac.
2. Choose **Recovery Kit…** and save the recovery code **off this Mac** (for example in a password manager or printed backup).

Vault's encrypted store lives under `~/Library/Application Support/Vault/` (backed up to iCloud Drive → Vault Backups when iCloud Drive is on) and is never deleted by Fleet's uninstall commands.

---

## Trust Your iPhone Passkey in Vault

Vault enforces its own trust boundary separate from Fleet's files on disk, so even after you register a Face ID passkey in Fleet Deck, your Mac must explicitly tell Vault to trust that passkey:

1. Register your Face ID passkey in Fleet Deck on your iPhone (**Settings → Face ID → Set up**).
2. In Fleet Deck (on your phone or Mac), open **Settings → Face ID → Trust for Vault**.
3. Copy the ready-made command it shows, run it in Terminal on your Mac, and confirm with Touch ID or your Mac password. It looks like:

```sh
~/.local/bin/vault passkey trust --from-fleet <ID> --rp-id <your Fleet Deck host name>
```

Once trusted, new Vault requests appear in Fleet Deck's **Vault** tab as plain-language cards (key name + destination, never values) that you approve or deny with Face ID. Vault itself verifies the WebAuthn signature bound to the approval ID, action, and summary SHA-256.

---

## Everyday Controls in Fleet Deck

- **Approve / Deny (Face ID):** approve a one-time use or scoped allow rule without ever revealing the secret.
- **Freeze / Unfreeze:** one tap makes Vault refuse every session's requests at once (no Face ID needed); background jobs you approved keep running; unfreezing takes Face ID.
- **Agent Mode:** optionally lets a designated trusted session approve routine low-risk requests up to a configured limit — off in one tap, back on with Face ID.

---

## Fleet–Vault Contract & Deep Docs

When both Fleet and Vault run on the same Mac, Vault automatically recognizes:
- Fleet LaunchAgents under the `com.imaginativeprompting.` prefix.
- Managed sessions via `-m fleetd.pty_host --name <session>` matched against `host_pid` in `~/.ip-fleet/sessions/<name>.json`.
- Fleet Deck via `fleetd.server` in its parent process arguments.

For Vault's full documentation, see:
- [`vault/README.md`](../vault/README.md) — Vault overview, quickstart, and Claude Code secret-read hooks (`vault/hooks/deny-secret-reads.py`)
- [`vault/docs/USING.md`](../vault/docs/USING.md) — day-to-day CLI & app usage
- [`vault/docs/DESIGN.md`](../vault/docs/DESIGN.md) — enforced-vs-trust threat model and cryptography
- [`vault/docs/protocol.md`](../vault/docs/protocol.md) — Fleet–Vault JSON protocol
- [`vault/SECURITY.md`](../vault/SECURITY.md) — Vault security scope
