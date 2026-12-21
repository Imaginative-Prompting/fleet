# How Vault works, and what it can't stop

## The problem

Every AI agent on a Mac runs as the Mac's user. That decides most of this design, because a process running as
you can already:

- read any file you own, so a `.env` file or a log is readable by every agent;
- read any Keychain item that trusts `/usr/bin/security`, which is how most scripts store them, with no prompt;
- see the environment of your other processes;
- read the clipboard at any moment;
- edit your files and start any program, including one that pretends to be something else.

So a file permission, a secret in an environment variable or a "please don't" in a prompt protects nothing here. Vault
leans on the three things a process running as you can't get past: the kernel, the Keychain's per-program access, and
your own fingerprint, face or password.

## The parts

```
 you: ⌃⌥⌘V, the menu, your phone              agents: the `vault` command
              │                                         │
              └───────────── Unix socket (0600) ────────┘
                                  │  kernel: which process is calling → which session is it
                        ┌─────────▼──────────┐
                        │ Vault.app          │  menu bar, hotkey, approvals,
                        │ (hardened runtime) │  every push, run and call
                        └───┬────────────┬───┘
       vault-keyholder ─────┘            └──── store.vault   encrypted: keys, rights, destinations
       gives the master key only               audit.jsonl   the log, names only
       to builds you approved                  backups       the same encrypted file
              │
       one Keychain item
```

- **Vault.app** owns every value. It runs in the menu bar, starts at login, and is the only thing that decrypts the
  store.
- **`vault`** is a thin client. It has no access to the keys. Before it sends anything it checks that the process
  on the socket is the Vault.app it came with.
- **vault-keyholder** is a small program, installed once, and the only one the Keychain item trusts.
- **The store** is one file, sealed with AES-256-GCM. Its key (the master key) is in your login Keychain.

A key is named `project/NAME`, such as `shop/STRIPE_KEY`. It carries its provider, its purpose, where it was pushed,
whether agents may use it directly, which hosts it may be sent to, and when to replace it.

## Enforced

These hold even against an agent that is trying.

1. **No value comes back.** The socket has no operation that returns one, whoever asks. Copy, view, the recovery code
   and restore exist only in Vault's own menu, behind Touch ID. What the key list does show is a hint, so you can tell
   keys apart: the provider's usual prefix and the last four characters, and only for values of 20 characters or more.
2. **Only builds you approved open the keys.** Vault.app never reads the Keychain itself. It starts the keyholder,
   which identifies the caller from the kernel's audit token, then checks its signature, its live code and its exact
   code hash against a list. The list is sealed with a key derived from the master key, so only a running,
   approved Vault can add to it, and it does that only after you approve a text naming the commit and the hash. A
   tampered or rebuilt Vault gets nothing.
3. **The app can't be opened up from outside.** It is signed with the hardened runtime: no debugger attaches and no library
   loads into it.
4. **Owner actions need you.** Deleting a key, changing who directs what, making a key usable by agents, approving
   anything: Touch ID or your Mac password at the Mac, or Face ID on a phone you trusted.
5. **An approval does what it says.** A background job, for example, is pinned when it is asked for: if its script changes
   before you answer, the approval fails instead of allowing something you didn't read. Text supplied by a caller can't add lines
   or hidden characters to what you read.
6. **A phone approval can't be faked or reused.** Vault makes a one-time challenge from the request's id, its exact text and
   your choice. Your passkey signs it, and Vault checks the signature itself. It works once, for two minutes. If the text
   changed, it is refused. Whatever carries it from the phone (Fleet Deck) can't approve anything on its own.
7. **Values never touch a command line or a log.** Pushes go through a pipe or an HTTPS call inside Vault. `vault run`
   output is scrubbed of each value in its raw, base64 and URL-encoded forms.
8. **The log shows tampering.** Every save, use, push, refusal and answer is chained with a key only Vault has.
   `vault audit --verify` finds any edit or removal.

## Enforced against mistakes

Vault works out who is calling from the kernel's process tree, never from anything the caller says. A session is a
process under Fleet's session host whose process id matches Fleet's own record of that session. Vault's own policy, inside
the encrypted store, then decides:

| Who | May |
|---|---|
| You (Touch ID, Face ID or password) | everything |
| A session you let use every key | use and push any key |
| The director of a project | use and push that project's keys, lend them to other sessions for up to 7 days |
| Any other session | list names; use what it was lent |
| A program outside Fleet | list names; everything else asks you, every time |
| A background job you approved | use exactly its keys, while its files are unchanged |

A new Vault names no directors and trusts nobody.

Two more limits apply whatever the rights are:

- **Push-only keys.** Deploy secrets start out push-only: no agent can run anything with one. A session can ask
  for a time-limited loan (2 hours by default, 24 at most) or, for something always on, a standing one. Both need you,
  with one exception you choose: the *short-grants* policy lets a director lend itself its own project's push-only keys for up to 3
  hours. While agent mode is on, it may lend them to its workers for that long too.
- **Do-not-push.** `vault set KEY --no-push "reason"` makes every push of that key fail until you lift it.

## Trust

Vault can't stop these. It makes them visible where it can.

- **A command can leak the key you let it use.** `vault run` puts the key in the environment of a command the agent chose.
  That command can write it to a file, and while it runs, other programs of yours can read its environment. `vault http`
  avoids this: Vault makes the call, only to the key's own hosts.
- **Scrubbing catches the key, not every disguise of it.** A command that prints it reversed or encrypted gets it past the
  scrubber, and values shorter than 8 characters aren't scrubbed at all.
- **A place you push to can leak it.** An agent that can deploy code to your server can deploy code that prints the
  server's secrets.
- **A determined agent could pose as another session,** by starting its own fake session host and editing Fleet's
  record. If two live hosts claim one name, Vault refuses both and alerts you. Even a successful impostor
  gets only *use*, never a value from Vault itself.
- **A tampered Fleet Deck could show you the wrong request.** Face ID signs the text Vault sent, but the Deck's page is what
  puts it on your phone. A Deck someone changed could show you one request and have you sign another. It still needs your
  Face ID each time, and Vault's log has the text you really signed. At the Mac, Vault shows you the text itself.
- **The clipboard** is readable by everything between the moment you copy a key and the moment Vault wipes it.
- **Approving a build gives it every key.** The text names the exact commit and hash. Approve only an update you expected.
- **An older, genuine list of approved builds could be put back.** That only readmits builds you once approved.
- **A background job's pin covers the files its command names.** Code those files load is not covered.
- **A password dialog.** Replacing the keyholder, or Vault's own *Repair*, makes macOS ask for your login password.
  Never type it into one you didn't cause.
- **Old copies.** A key that was in a `.env` before Vault is still there until you remove it, and may already be in an agent's
  transcript. `vault sweep` finds copies, and `vault rotation-report` lists what to replace.

## Agent mode

For a Mac you mostly use from elsewhere, you can let a session you name (a delegate) answer everyday requests for you:
loans, runs, calls, pushes and background jobs. It is off until you turn it on, and the approval text lists everything it
allows.

It is on the trust side of the line: an agent that poses as the delegate while the delegate is down gets the delegate's
power. What limits it:

- a delegate can be held to certain projects;
- it decides only background jobs with Fleet's name (their launchd label starts with `com.imaginativeprompting.`), and
  every other job waits for you. A name is no proof: any program can use that prefix;
- there is a cap per hour (30 by default) for all delegates together; past it, requests come to you again;
- every decision is in the log and the daily digest;
- anyone, including any agent, can turn it off or freeze Vault. Only you can undo either.

Delegates never decide builds, passkeys, agent mode itself, unfreezing, deleting or renaming keys, who directs what,
or anything that shows a value.

## Freeze

`vault freeze` (or the button in Fleet Deck) refuses every request from every session and turns agent mode off. Two
things go on: commands that had already started, and background jobs you approved by name. Unfreezing needs you.

Separately, Vault refuses a session that uses keys more than 120 times in an hour, and alerts you when one touches more than 8 different
keys in an hour.

## When Vault stops

A command started by `vault run` holds a key, so it doesn't outlive the thing responsible for it. If the program that
asked goes away, or Vault quits, the command and any helpers it started are told to stop and then made to. If Vault
itself is killed, its next start stops what was left.

## Losing things

- **Every change** updates that day's encrypted backup, and 45 days of them are kept. With iCloud Drive they survive the
  Mac. The last 40 versions of the store are also kept beside it.
- **The recovery code** is the master key, written as letters and digits. It opens the backups on a new Mac: install Vault, then Vault
  menu → Restore with Recovery Code… The recovered key takes the place of the one the install made. Keys saved there before
  the restore are set aside, sealed so that the same code opens them, and the log starts again beside the old one.
- **Without the code and without the Mac's Keychain, the keys are gone.** Nobody can open the backups.

## What Vault is not

- It doesn't sync between Macs, and there is no server.
- It isn't a password manager for people: no autofill, no sharing.
- It doesn't protect keys from someone who can log in as you and answer Touch ID.
