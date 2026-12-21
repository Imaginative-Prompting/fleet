# Vault: instructions for agents working on this code

Read [docs/DESIGN.md](docs/DESIGN.md) first: it says what Vault promises and what it openly can't stop. Every rule here
protects one of those promises.

## Never

- **Never put a key's value anywhere:** not in a file, a log, a test fixture, a commit, a message, an error or a command
  line. Tests make their values at run time. When you look at an env file or a Keychain item, print names only.
- **Never add a way to read a value.** No read operation, no debug dump, no "verbose" that prints one. A value leaves Vault
  only through a push to a fixed destination, `vault run` (output scrubbed), `vault http`, or the Vault menu's Copy and View
  (Touch ID, inside the app, never reachable over the socket).
- **Never add a bypass** (an environment variable, a flag, a test hook) that skips an approval in the app people run. The one
  switch is `VAULT_TEST_HOME`, which moves *everything* to a throwaway folder with a file key and can't touch a
  real store.
- **Never widen `Broker.delegableKinds` or shrink `Broker.macOnlyKinds`** as part of another change. Those two sets are the
  owner's power; a change to them is its own proposal, with its reasons.
- **Never answer an approval for the owner,** and never write `approved-builds.json` or touch the keyholder by hand.

## Always

- Values travel on stdin or inside Vault's own HTTPS calls, never in arguments: `ps` shows arguments to every process.
- What the owner approves is exactly what happens. Text from a caller goes through `Broker.approvalText`. Anything that could
  change between the question and the answer is captured when it is asked.
- A refusal says what to do instead, in plain words. The owner is "you" in text they read and "the owner" in text agents read.
- Text macOS shows for Vault (Keychain labels, Touch ID reasons) says what the person types or confirms: "your Mac login
  password", never "master key".

## Building and testing

```
swift test                          # the core: store, policy, identity, scrubbing, text
scripts/build.sh                    # build/Vault.app, signed, hardened runtime
scripts/e2e.sh                      # the real app and CLI in test mode (E2E_NET=1 adds real HTTPS calls)
scripts/e2e.sh phone agent          # only some parts
scripts/e2e-cloudflare.sh           # a real push to a throwaway Worker; needs wrangler signed in
```

`scripts/e2e.sh` runs its parts side by side, each with its own Vault in its own test home. It never touches your real Vault
and needs no Touch ID. One part starts a real LaunchAgent and removes it again. Both `swift test` and `scripts/e2e.sh` must pass before a change goes in, and a
change in behaviour comes with a check that fails without it.

`scripts/install.sh` replaces the Vault you use: run it only for a build you mean to keep. It restarts Vault, which stops
every command `vault run` has running.

## Where things are

| | |
|---|---|
| `Sources/VaultCore/` | everything that isn't UI: `Broker*.swift` (one file per group of operations), `Policy`, `Identity`, `Crypto`, `Store`, `Audit`, `Releases`, `Redactor`, `Sweep`, `Providers` |
| `Sources/VaultApp/` | the menu-bar app; `TestHost.swift` is its stand-in without UI for test mode |
| `Sources/vault/` | the CLI |
| `Sources/vault-keyholder/` | the only program the Keychain item trusts. Keep it small: changing it costs every user a password dialog. |
| `Sources/vault-testkit/` | stand-ins for tests: session hosts, a phone with a passkey, a private clipboard. Never installed. |
| `hooks/` | the Claude Code hook that refuses the usual ways around Vault |

[docs/protocol.md](docs/protocol.md) is a contract with other programs (Fleet Deck among them): add to it, don't change
what is there.
