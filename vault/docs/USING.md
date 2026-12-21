# Using Vault

## You

**Save a key.** Copy it → **⌃⌥⌘V** (or ⌃⌥⇧V) → check the name and project → Return. Vault saves it and wipes the
clipboard. If an agent announced the key first (`vault expect`), the panel starts with that name and "Requested by …", and
warns if the clipboard doesn't look like what was asked for. Saving over a key you already have always asks a second
time.

**Saved over the wrong key?** `vault undo-replace <that key> --to <the right name>` moves the new value where it belongs and puts
the old one back.

**Mint one.** Vault menu → **Mint a Key…** (or `vault mint openrouter shop`). Vault opens the provider's page. When you
click Copy there, Vault saves the key by itself.

**Answer a request.** A panel pops up, and it also waits in the Vault menu and on your phone in Fleet Deck. Read the
text: that is exactly what will happen. Then Touch ID on the Mac, or Face ID on the phone.

**Put a key in a dashboard.** Vault menu → **Copy a Key to the Clipboard…** Touch ID first; wiped after 30 seconds.

**Stop everything.** `vault freeze`, or the button in Fleet Deck. `vault unfreeze` asks you before it opens again.

**Get your keys back on a new Mac.** Vault menu → **Recovery Kit…** once, now, and keep the code in your password
manager. On the new Mac, install Vault, then Vault menu → **Restore with Recovery Code…** and paste it. Vault brings
back the newest backup the code opens, from iCloud Drive → Vault Backups. If you don't use iCloud Drive, the backups are only on the
old Mac, in `~/Library/Application Support/Vault/backups`: copy the newest one over and choose it.

### Who may use what

A new Vault trusts no session. These are yours to set, each with Touch ID:

```
vault directors shop "shop director"     # this Fleet session runs the shop project's keys
vault all-keys lead                      # this one may use every key
vault set shop/API_KEY --agent-use on    # or off: push-only
vault policy                             # what is set now
```

Optional, also yours:

```
vault policy set batch 60                # what one session asks within 60 s becomes one request
vault policy set queue-outside on        # requests from outside Fleet wait in the list instead of raising Touch ID
vault policy set short-grants on         # directors may use their own push-only keys for up to 3 h unasked (logged)
```

### Your phone

Fleet Deck shows the requests; you answer with Face ID. Make a passkey in Fleet Deck on your phone, then trust it in Vault,
at the Mac:

```
vault passkey trust <id shown in Fleet Deck> --rp-id <the host name you open Fleet Deck on>
```

Trusting a new phone is the one thing you can't do from the phone.

### Agent mode

Let a session answer everyday requests for you:

```
vault agent-mode on --delegate lead --cap 30           # you approve; lead answers up to 30 an hour
vault agent-mode on --delegate "ops=machine,shop"      # only for these projects
vault agent-mode off                                   # anyone can
vault agent-mode on                                    # back on as it was; you approve
```

`vault digest` shows what was decided for you in the last day. `vault alerts` shows what looked odd.

## Agents

```
vault whoami                              # who Vault thinks you are, and what you may do
vault ls [project]                        # names, never values
vault run -k project/NAME -- <command>    # the key in the command's environment; output scrubbed
vault run --file project/DOC=VAR -- <command>   # a document (service account, private key) as a private file
vault http project/NAME https://…         # Vault makes the call; the key never reaches you
vault push project/NAME --to <dest>       # send it to a destination; a new place waits for the owner
vault expect project/NAME --kind <kind>   # announce a key before asking the owner for it (kinds: vault providers)
```

Directors also have:

```
vault dest kinds                          # what can be pushed to, and what each needs
vault dest add shop-live --kind cloudflare-worker --project shop --auth shop/CF_TOKEN account=… script=…
vault grant <session> shop --use --hours 24              # lend the project's keys to a worker
vault grant <session> shop/KEY --use --hours 2           # use of a push-only key (the owner approves)
vault grant <session> shop/KEY --use --standing          # the same with no end, for something always on
vault rotate shop/KEY                     # replace it everywhere it was pushed
vault mv shop/OLD shop/NEW
vault set shop/KEY --no-push "reason"     # block every push of it; only the owner lifts that
```

Things to know:

- **Exit code 3 means it waits for the owner.** Don't run it again: Vault carries it out when they say yes. The result is in
  `vault approvals --all`.
- **A refusal says what to do instead.** "push-only", for example, comes with the command that asks for a loan.
- **There is no way to see a value,** so don't look for one. Don't read keys from files, the Keychain or the
  clipboard either.
- **Add `--json`** to any command for output a program can read. With `--json` a waiting request exits 0 and has `pending` set.

### Background jobs

A LaunchAgent whose program is `vault run -k … -- <command>` can be approved once and then run without asking:

```
vault service add nightly-sync --label com.example.nightly-sync
```

The owner sees the command and the files it names. Vault pins all of them: if one changes, the job is refused and the owner is told, until they
approve it again. The command runs with a small fixed environment plus whatever its own plist sets.

### Pushing

| Kind | Sent by | Signs in with |
|---|---|---|
| `cloudflare-worker` | Vault, over HTTPS | a Cloudflare API token kept in Vault |
| `cloudflare-pages` | Vault, over HTTPS | the same |
| `wrangler` | your project's `wrangler`, on stdin | wrangler's own login, or a token kept in Vault |
| `github-actions` | `gh`, on stdin | gh's own login |

## Cleaning up old keys

```
vault sweep ~/code --plan plan.json     # finds keys in files and writes a plan: paths and names, never values
vault import --plan plan.json           # after you've read it and fixed the names
vault delete-copies --plan plan.json    # later: replaces each copy in those files with vault:project/NAME
vault rotation-report                   # what was lying around in plain text, so replace it
```

macOS may ask whether Vault may look in Documents, Desktop or Downloads; that is the sweep. To let it look everywhere, give
Vault.app Full Disk Access in System Settings. Run `scripts/signing-setup.sh` once and rebuild before you do, or macOS
forgets that permission at the next update.

Importing changes nothing on disk. Programs that read those files need the key from `vault run` before you run
`delete-copies`. To import a Keychain item, add `{"source": "keychain", "service": "…", "account": "…", "name": "project/NAME"}` to
the plan's `import` list.

The last one matters most: a key that was in a file every agent could read should be replaced, not just moved.
