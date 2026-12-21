# Vault

**Your agents use your API keys. They never get shown one.**

Vault is a key manager for a Mac where AI agents (Claude Code, Codex and others) do the work. You copy
a new key, press one hotkey, and it is saved and wiped from the clipboard. From then on an agent asks
Vault to *use* the key: run a command with it, make an API call with it, or send it to your server.
Vault does that and hands back the result, with the key taken out of it.

Anything that matters waits for you. You approve with Touch ID on the Mac, or with Face ID on your phone
through [Fleet](#vault-and-fleet).

Vault is a menu-bar app plus a `vault` command. It is free, MIT licensed, has no dependencies outside
macOS, and sends nothing anywhere except the pushes and calls you allow. (It is not related to
HashiCorp Vault.)

## What it does for you

- **Save:** copy a key → **⌃⌥⌘V** → Return. Vault recognises common key shapes and fills in the name.
- **Use:** `vault run -k shop/STRIPE_KEY -- npm test` runs a command with the key in its environment.
  If the command prints the key, its output shows `«vault:shop/STRIPE_KEY»` instead.
- **Call:** `vault http shop/OPENROUTER_API_KEY https://openrouter.ai/api/v1/key` makes the request
  itself, only to hosts that key is meant for. The key never enters the agent's process.
- **Push:** `vault push shop/STRIPE_KEY --to shop-live` sends it to a Cloudflare Worker, a Pages project
  or a GitHub repository. The first push of a key to a new place waits for your approval.
- **Replace:** `vault rotate shop/STRIPE_KEY` opens the provider's page. Copy the new key there, and Vault
  puts it everywhere the old one was.
- **Stop:** `vault freeze` shuts every agent out at once. Only you can unfreeze it.
- **Look back:** every use, request and answer is in a log that shows if anyone edits it.

## What it protects you from, and what it doesn't

Every agent on your Mac runs as you. It can read your files, so a key in a `.env` file is a key every
agent has. Vault's answer is to never hand a value out:

- The keys are in one encrypted file. Only Vault can open it, and only a build of Vault you approved.
- No command, flag or identity makes Vault show a value to an agent. That operation does not exist. (The key list
  shows the last four characters of a long key, so you can tell two apart.)
- Copying a key out, deleting one, or changing who may use what needs your fingerprint, Face ID or Mac
  password.

Some things are still on you:

- **`vault run` gives the key to a command the agent chose.** A command that wants to write the key to
  a file can. Use `vault http` where you can, and keep important keys *push-only* (the default for
  deploy secrets): then no agent can run anything with them unless you allow it for a while.
- **A key pushed to a server is as safe as that server's code.** An agent that can deploy there could
  deploy code that prints it.
- **The clipboard is readable by everything** for the second or so before you press the hotkey.

[docs/DESIGN.md](docs/DESIGN.md) has the whole threat model, including what is enforced and what is trust.

## Install

You need:

- a Mac with macOS 14 or newer, and Touch ID or your login password;
- Apple's command line tools with Swift 6: `xcode-select --install`.

Vault is the `vault` folder of Fleet's repository, and installs without the rest of Fleet. In your clone:

```
cd fleet/vault
scripts/build.sh
scripts/install.sh
```

That builds Vault on your Mac and starts it; a small vault appears in the menu bar. It goes in:

| What | Where |
|---|---|
| The app | `~/Applications/Vault.app` |
| The command | `~/.local/bin/vault` (the installer tells you if that folder is not on your `PATH`) |
| Your keys, encrypted | `~/Library/Application Support/Vault/` |
| What opens them | one item in your login Keychain |
| Starting at login | `~/Library/LaunchAgents/com.imaginative-prompting.vault.plist` |

**Then do this once:** Vault menu → **Recovery Kit…**, and keep the code somewhere that isn't this Mac,
such as your password manager. Vault writes an encrypted backup after every change (to iCloud Drive if you use it).
Without that code nobody can open the backups, including you.

## First key

1. Copy any API key.
2. Press **⌃⌥⌘V**, check the name (`project/NAME`, such as `demo/OPENROUTER_API_KEY`) and press Return.
   The clipboard is wiped.
3. In a terminal:

```
vault ls
vault run -k demo/OPENROUTER_API_KEY -- sh -c 'echo "the key is $OPENROUTER_API_KEY"'
```

Vault asks for Touch ID, says what will run, and then prints `the key is «vault:demo/OPENROUTER_API_KEY»`.

Already have keys lying around? `vault sweep ~/code` finds them in your files and lists where they are, never what
they are. [Cleaning up old keys](docs/USING.md#cleaning-up-old-keys) moves them in.

## Tell your agents

Put this in your `CLAUDE.md` or `AGENTS.md`:

```
API keys live in Vault. `vault ls` shows their names.
Use one with `vault run -k project/NAME -- <command>` or `vault http project/NAME <url>`.
Never ask me to paste a key, and never read one from a file, the Keychain or the clipboard.
Exit code 3 means it is waiting for my approval: don't run it again, Vault carries it out.
```

For Claude Code there is also a hook that refuses the usual ways around Vault (reading Keychain values, the
clipboard, or other programs' environments). Add it to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "/path/to/fleet/vault/hooks/deny-secret-reads.py" }] }
    ]
  }
}
```

## Vault and Fleet

Vault works on its own: an agent in a terminal asks, and you get a Touch ID prompt that says which
program is asking and what it wants to do.

With [Fleet](../README.md), Vault knows *which session* is asking, from
the Mac's own process list. That gets you:

- **Rights per session.** You name a session the director of a project
  (`vault directors shop "shop director"`). It uses and pushes that project's keys, can lend them to its own
  workers for a while, and can't touch another project's.
- **Your phone.** Approvals arrive in Fleet Deck and you answer with Face ID. Vault checks the signature
  itself: it is tied to the exact words you read, works once, and lasts two minutes.
- **Agent mode.** A session you pick answers everyday requests for you, up to a limit per hour. Anyone can turn it off; only you can turn it on.

A new Vault trusts no session. You decide who gets what.

## Update

```
git pull
scripts/build.sh
vault release request "$PWD/build/Vault.app"     # you approve this exact build
scripts/install.sh                               # refuses a build you didn't approve
```

`scripts/rollback.sh` goes back to the build before. Both restart Vault, which stops any command
`vault run` has running.

A Mac **password** dialog about Vault is not part of an update. If you see one you didn't cause, click Deny.

## Uninstall

Your keys go with it, so copy out what you still need first (Vault menu → Copy a Key to the Clipboard…).

```
launchctl bootout gui/$UID/com.imaginative-prompting.vault
rm ~/Library/LaunchAgents/com.imaginative-prompting.vault.plist ~/.local/bin/vault
```

Then move `~/Applications/Vault.app` and `~/Library/Application Support/Vault` to the Trash. In Keychain Access, search
for `com.imaginative-prompting.vault` and delete the one item it finds ("Vault — unlock with your Mac login password").
What stays until you remove it: the encrypted backups (iCloud Drive → Vault Backups) and `~/Library/Logs/Vault.log`,
which has no keys in it.

## More

- [docs/USING.md](docs/USING.md): everything you and your agents can do
- [docs/DESIGN.md](docs/DESIGN.md): how it works and what it can't stop
- [docs/protocol.md](docs/protocol.md): the socket, for building on top of it
- [SECURITY.md](SECURITY.md): reporting a problem
- [AGENTS.md](AGENTS.md): rules for agents working on this code

MIT © 2026 Imaginative Prompting
