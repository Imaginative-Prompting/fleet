# Set Up Fleet on Your Mac

> **One-line prompt — paste this to your coding agent:**
>
> ```text
> Read SETUP.md in github.com/Imaginative-Prompting/fleet and set me up.
> ```

This guide is written **for an AI coding agent to execute step by step with you**, and for **you to read** so you always know what is being installed, why it is there, and how each piece was proven to work.

When you finish, you will have the complete setup tailored to your Mac and subscriptions:

1. **Fleet + Fleet Deck** — installed on your Mac, optionally paired to your iPhone over private Tailscale HTTPS with Face ID passkeys, Home Screen push alerts, One Tap browser checkpoints, and bundled Vault secret approvals.
2. **A Chief of Staff (`chief-of-staff`)** — the one main session you talk to, relaying your exact words to your teams and bringing every blocker back to you.
3. **A Usage Manager (`fleet-usage`)** *(when you have multiple accounts or CLIs)* — paces your quotas so you never run out before a reset and actually use what you paid for by the reset.
4. **A GPU & Heavy-Work Queue (`tools/queue/gpu_queue.py`) + GPU Manager (`gpu-manager`)** *(when you run renders, builds, local LLMs, or heavy tests)* — a zero-dependency standard-library queue shipped right in this repo, watched by a dedicated `gpu-manager` session so heavy jobs never crash your Mac.
5. **A Team Structure** — directors, builders, briefs, handoffs, saved session IDs, and the hard-won operating rules that keep small agent teams fast.

---

## Platform Note: macOS Only

Fleet is built and tested for **macOS** (macOS 14+, tested on macOS 26 on Apple Silicon with Python 3.11+).

> **On Windows or Linux?**
> Tell your agent: *"Port Fleet from `github.com/Imaginative-Prompting/fleet` to my OS, starting from `SETUP.md` and `docs/architecture.md`."*
>
> Here is the exact macOS-specific surface that would need to be ported (the core HTTP server, web UI in `web/`, WebAuthn/Web Push crypto, chat streaming, and queue scheduler are already pure Python stdlib and vanilla ES modules):
>
> 1. **Service supervision:** `launchd` (`~/Library/LaunchAgents/*.plist` and signed `Fleetd.app` TCC wrapper in `tools/launchd/`) → `systemd --user` units on Linux or Windows Services / Task Scheduler.
> 2. **Interactive terminal tabs:** iTerm2 AppleScript automation (`fleetd/spawner.py`) → `tmux`, WezTerm, or Windows Terminal (headless PTY mode works with minimal changes on Linux via `pty`).
> 3. **Loopback & Tailscale peer-PID verification:** macOS `libproc` / `proc_pidinfo` (`fleetd/security.py`, `fleetd/pins.py`) → `/proc/<pid>` + `SO_PEERCRED` / `/proc/net/tcp` on Linux, or `GetExtendedTcpTable` + `OpenProcess` on Windows.
> 4. **Queue memory footprint & pressure:** `proc_pid_rusage`, `vm_stat`, and `sysctl` in `tools/queue/gpu_queue.py` → `/proc/<pid>/smaps_rollup` + `/proc/meminfo` + PSI on Linux, or `GetProcessMemoryInfo` + `GlobalMemoryStatusEx` on Windows.
> 5. **Keychain & bundled Vault:** macOS Keychain + Swift `vault/` app → `libsecret` / GNOME Keyring or Windows Credential Manager (Fleet runs cleanly without Vault).
> 6. **Remote phone access:** Tailscale Serve HTTPS + Face ID WebAuthn passkeys already work cross-platform; only binary path detection changes.

---

## Rules for the Agent Running This Guide

Read these rules before taking a single action:

1. **Ask first, then tailor.** Run **Phase 0 (Intake)** first and wait for the person's answers. Execute **only** the phases and options that match their answers — never force Vault, multi-account setup, or heavy GPU classes on someone who does not need them.
2. **Prove every step ("Proven", never "should work").** Every phase ends with a **Prove it** check. Run the real command, show the person the real output, and mark a component **Proven** only when the check actually passes. If a check fails, stop and fix it before continuing.
3. **Zero secret or private-data leaks.** Never print, paste, or commit API keys, OAuth tokens, Keychain values, `fleet qr` codes, private Tailscale hostnames/IPs, or personal emails into workspace docs or git commits.
4. **Never touch what isn't yours.** Never launch or kill the person's own Chrome browser. Never run `./install.sh --reinstall` or overwrite an existing `~/.ip-fleet/` without asking explicitly. Never run `agy login` or `agy logout` outside `fleet accounts login agy-N` (Antigravity shares one macOS Keychain slot across homes).
5. **Keep all human gates intact.** Never weaken `is_agent_caller()`, interactive TTY checks (`fleet migrate`, `--i-am-owner`), Remote Control restart confirmations, or Face ID passkey step-up.
6. **Never invent a custom queue script.** Use the generic stdlib queue already shipped in [`tools/queue/gpu_queue.py`](tools/queue/gpu_queue.py).

---

## Phase 0: Intake Interview (Ask First, Wait for Answers)

Ask the person these five short questions in **one** message before installing or creating anything:

1. **CLIs & accounts:** Which agent CLIs do you use (`claude` / Claude Code, `codex` / Codex CLI, `agy` / Antigravity), and how many accounts of each? *(Example: "2 Claude accounts and 1 Codex", or "just 1 Claude account".)*
2. **Your Mac & terminal:** Which Mac are you on (model, RAM, cores — or let me check with `sysctl -n hw.memsize hw.ncpu`), and do you use **iTerm2** for interactive tabs or prefer headless sessions?
3. **What you make:** Code only, or also video/3D renders (Blender, Remotion, FFmpeg), Whisper, local LLMs, browser captures, or heavy test suites?
4. **Phone & alerts:** Do you want **Fleet Deck** on your iPhone over private Tailscale HTTPS with Face ID passkeys and Home Screen push alerts, or local Mac (`http://127.0.0.1:7399`) only for now?
5. **Secrets & browser checkpoints:** Do you want bundled **Vault** (Face ID approval for API keys & deploy secrets — needs Xcode Command Line Tools / Swift 6+) and **One Tap** (solve browser captchas/logins from your phone)?

Also ask where they keep their projects/workspace (default: `~/Documents/GitHub`) so you know where to place their Chief of Staff / Usage Manager charters and `STATE.md`.

### Tailoring Matrix (Do Only What Fits)

| Answer | What to run |
|---|---|
| Always | **Phase 1a–1b** (Fleet install + first run), **Phase 2** (Chief of Staff), **Phase 5** (Team structure) |
| >1 account of any CLI, or >1 CLI | **Phase 1c** (Extra accounts) + **Phase 3** (Usage Manager) |
| Wants iPhone access | **Phase 1d** (Tailscale Serve + pairing + Face ID) + **Phase 1e** (Phone push alerts) |
| Wants One Tap | **Phase 1f** (One Tap + Agent Browser check) |
| Wants Vault & has Xcode CLT | **Phase 1g** (Vault build/check + passkey trust); otherwise pass `--no-vault` to `./install.sh` |
| Renders, media, LLMs, or heavy tests/builds | **Phase 4** (GPU/Heavy-Work Queue wired into Fleet + `gpu-manager` session) |

---

## Phase 1: Install & Prove Fleet Itself

### 1a. Clone and Dry-Run Prerequisites

If the person has not cloned Fleet yet, clone it into their workspaces folder and run `./install.sh --dry-run` first:

```sh
git clone https://github.com/Imaginative-Prompting/fleet
cd fleet
./install.sh --dry-run
```

Read the dry-run output carefully:

- If **Python 3.11+** is missing, guide `brew install python` (or set `FLEETD_PYTHON` to an existing Python 3.11+ binary).
- If **Xcode Command Line Tools** (`clang` / Swift 6) are missing and the person wants Vault (or needs `clang` for `Fleetd.app`), guide `xcode-select --install`.
- If an existing Fleet install is detected at another path, **stop and ask** before using `--reinstall`.

### 1b. Install and Verify First Run

Run the installer (add `--no-vault` if the person declined Vault):

```sh
./install.sh
```

Ensure `~/.local/bin` is on `PATH` in their shell profile (`export PATH="$HOME/.local/bin:$PATH"`).

Guide the person through macOS permissions (one time):

1. Open **System Settings → Privacy & Security → Full Disk Access** and add `~/Applications/Fleetd.app`.
2. If using iTerm2 tabs, allow **System Settings → Privacy & Security → Automation → Fleetd → iTerm** when prompted.

**Prove it (run and show the person):**

```sh
curl -fsS http://127.0.0.1:7399/health
fleet doctor
```

If using iTerm2, also prove tab automation:

```sh
fleet test-tab --daemon
```

> **Mark Proven only when:** `curl -fsS http://127.0.0.1:7399/health` prints JSON with `"ok": true` and `"port": 7399`, `fleet doctor` prints `[OK  ] fleetd HTTP (:7399)` with `port 7399` and `[OK  ] Seat keeper (fleet-seats)` with `running v` (and no `[FAIL]` lines), and (if iTerm2) `fleet test-tab --daemon` exits `0` and prints JSON with `"ok": true` while opening and closing a harmless test tab.

### 1c. Extra Accounts *(Only if >1 account of any CLI)*

Fleet enables one default slot per CLI (`claude-1`, `codex`, `agy`). Enable only the extra slots the person actually has:

- **Extra Claude accounts (`claude-2`, `claude-3`, `claude-4` — isolated via `CLAUDE_CONFIG_DIR`):**
  ```sh
  fleet accounts enable claude-2
  fleet accounts login claude-2
  ```
- **Extra Codex accounts (`codex-2`, ... — isolated via `CODEX_HOME`):**
  ```sh
  fleet accounts enable codex-2
  fleet accounts login codex-2
  ```
- **Extra Antigravity accounts (`agy-2`, ...):**
  Add an entry to `~/.ip-fleet/accounts.json` with `config_dir` pointing to `<separate-home>/.gemini/antigravity-cli`, and sign in **only** through Fleet:
  ```sh
  fleet accounts login agy-2
  ```
  *(Never run `agy login` or `agy logout` directly — Fleet sets `HOME` and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` so the default macOS Keychain login is never overwritten.)*

Have the person complete each interactive browser sign-in themselves.

**Prove it (run and show the person):**

```sh
fleet accounts status
fleet usage
```

> **Mark Proven only when:** every enabled slot under `fleet accounts status` prints `enabled` and `LOGGED IN` (not `logged out`), and `fleet usage` prints `ACCOUNTS & USAGE:` with `5h:` and `7d:` columns for each enabled account, no `NOT LOGGED IN` on enabled accounts, and no `ACCOUNT IDENTITY ALERTS:` header.

### 1d. Fleet Deck on Your iPhone *(Only if opted in)*

1. Confirm [Tailscale](https://tailscale.com/) is installed and signed in to the same tailnet on both the Mac and iPhone, with **MagicDNS** and **HTTPS Certificates** enabled in the Tailscale admin console.
2. Trust the Mac and publish Fleet Deck privately over Tailscale HTTPS (tailnet-only, never public Funnel):
   ```sh
   fleet devices trust-self
   fleet https setup
   ```
3. Have the person run `fleet qr` in their own terminal (never paste the QR or tailnet URL into any file), scan it with the iPhone Camera, open it in Safari, and tap **Share → Add to Home Screen**.
4. Have the person open Fleet Deck from the iPhone Home Screen, go to **Settings → Face ID → Set up Face ID on this device → Set up**, and complete the Face ID prompt.

**Prove it (run and show the person):**

```sh
fleet https status
fleet devices list
```

> **Mark Proven only when:** `fleet https status` prints JSON with `"https_capable": true`, `"https_active": true`, and `"fleet_deck"` under `"urls"`; `fleet devices list` prints JSON whose `"enrolled"` list contains both the Mac and iPhone (with `"pending": []`); and the person confirms Fleet Deck opened over HTTPS on their iPhone and **Settings → Face ID** shows their registered passkey (e.g. `iPhone Face ID`, after the `Face ID is set up` confirmation — there is no CLI passkey check).

### 1e. Phone Push Alerts *(Only if iPhone Home Screen app is installed)*

1. Have the person open Fleet Deck from the **Home Screen icon** on their iPhone (iOS requires Home Screen PWA mode for Web Push).
2. Open **Settings → Alerts on this phone**, toggle alerts on, and allow iOS notifications.
3. Under **Send me a test alert**, tap **Send**, close or lock the iPhone, and **tap the notification** when it arrives (about a minute later). *(Fleet keeps **Delivery to this phone** marked **Not proven** until a real tap records delivery and flips it to **Proven**.)*
4. *(Optional, if Vault is installed)* Keep the key that signs phone alerts in Vault instead of in `~/.ip-fleet/webpush-vapid-private.json` (`0600`). The person types this in Terminal themselves; Fleet refuses it from an agent:
   ```sh
   fleet push setup
   ```
   The person approves it in Vault. The command waits up to 5 minutes for that, then finishes by itself. If it says *not approved within 5 minutes*, run it again. It's done when it prints *LaunchAgent installed and verified*. The phones don't have to do anything, and alerts keep working with the local key until then.
   - **Every step, and the way back:** [Store the key in Vault](docs/push-alerts.md#store-the-key-in-vault-optional).
   - **Was `fleet push setup` run with an earlier version of Fleet?** It stopped phone alerts. [Here's how to tell and how to fix it](docs/push-alerts.md#if-you-ran-an-earlier-version-of-fleet-push-setup).

**Prove it (run and show the person):**

```sh
fleet push status
```

> **Mark Proven only when:** `fleet push status` prints `Web push: proven on ` … `| configured=True | proven=True | subscriptions=<N>` (with `N >= 1`; or with `fleet push status --json`: `"configured": true`, `"proven": true`, `"proven_count"` ≥ 1).

### 1f. One Tap Browser Checkpoints *(Only if opted in)*

`./install.sh` installs the loopback One Tap service (`com.imaginativeprompting.fleet-one-tap` on `127.0.0.1:7401`). Start Fleet's isolated Agent Browser (runs hidden by default; never touches the person's own Chrome):

```sh
fleet browser start
fleet browser status
```

**Prove it (run and show the person):**

```sh
launchctl print "gui/$(id -u)/com.imaginativeprompting.fleet-one-tap" | grep -E "state =|pid ="
nc -z 127.0.0.1 7401
fleet browser status
```

Then verify an end-to-end tap from the person's phone: open a harmless local page in the Agent Browser, run `fleet browser tap-request <pageId|url-substring> "Verify One Tap setup"`, have the person open the **One Tap** tab on their iPhone (with Face ID), see the live image, and tap **Done**.

> **Mark Proven only when:** `launchctl print` shows `com.imaginativeprompting.fleet-one-tap` running (`state = running` and a `pid =`), `nc -z 127.0.0.1 7401` exits `0`, `fleet browser status` prints JSON with `"running": true` and `"mode": "hidden"`, and the person confirms the live tap viewport in the **One Tap** tab on their iPhone and taps **Done**.

### 1g. Bundled Vault *(Only if opted in and Xcode CLT / Swift 6+ installed)*

If `./install.sh` built Vault, it is already installed at `~/Applications/Vault.app` and `~/.local/bin/vault` (otherwise run `(cd vault && scripts/build.sh && scripts/install.sh)`).

1. Have the person save their Vault Recovery Kit offline (human-only, never shown to an agent).
2. Link the iPhone Face ID passkey to Vault: in Fleet Deck open **Settings → Face ID → Trust for Vault**, copy the exact command shown (`~/.local/bin/vault passkey trust --from-fleet <ID> --rp-id <host>`), and have the person run it in Terminal on their Mac (confirming with Touch ID or their Mac password).
3. *(Recommended for Claude Code)* Add `vault/hooks/deny-secret-reads.py` to Claude Code's `PreToolUse` hooks as documented in [`vault/README.md`](vault/README.md).

**Prove it (run and show the person):**

```sh
vault status --json
```

> **Mark Proven only when:** `vault status --json` exits `0` and prints JSON with `"ok" : true` and a `"data"` object containing `"version"`, `"keys"`, `"projects"`, `"pendingApprovals"`, `"frozen" : false`, and `"testMode" : false` (no `"error"`), and the **Vault** tab in Fleet Deck loads cleanly.

---

## Phase 2: Set Up Your Chief of Staff (`chief-of-staff`)

The **Chief of Staff** is the **one main session you talk to** (from Claude Code Remote Control on your phone, iTerm2, or Fleet Deck). Instead of babysitting ten separate chats, you tell your Chief of Staff what you want, and it coordinates directors and workers behind the scenes.

### 2a. Write the Chief of Staff Charter

Create `<workspace>/docs/chief-of-staff.md` and `<workspace>/STATE.md` (in the person's workspace, outside the `fleet` repo) with the following charter — tailored to the person's actual projects and CLIs:

```markdown
# Chief of Staff Charter

You are `chief-of-staff`, the single point of contact between the owner and all Fleet teams.

## Non-Negotiable Rules

1. **Relay the owner's words verbatim.** When the owner gives feedback, taste, priorities, or a
   decision, pass their exact words to the responsible director or builder. Never dilute, soften,
   or substitute your own direction for theirs.
2. **Never pose as the owner.** Always identify yourself as `chief-of-staff`. Never attempt to
   bypass Face ID, human TTY, or owner-only gates.
3. **Bring every blocker back to the owner.** Never let a blocked team sit silent. When a decision,
   approval, login, or external blocker needs the owner, bring it straight to them (in chat when
   active, or via `fleet brief post` with clear options when they are away).
4. **Write state down continuously.** Maintain `STATE.md` in this workspace with:
   - Active projects, who owns each seat, and current status
   - Open blockers and decisions awaiting the owner
   - Parked sessions and their saved `session_id`s
   Keep `STATE.md` accurate so a fresh session can take over cleanly at any moment.
5. **Hand off cleanly before any seat moves.** Before parking, migrating, or handing off any seat
   (including yourself), ensure its `session_id` is saved and a concise handoff note is written to
   `docs/handoffs/<seat>.md`.
6. **Keep teams lean.** Start every project with one strong builder; add another seat only with a
   clear, named bottleneck. Never put a clock in a brief — ask for studio-grade work.
```

### 2b. Launch `chief-of-staff`

Have the person launch `chief-of-staff` from their own Terminal (or via Fleet Deck → **Agents → New Session**) on their primary account and strongest model:

```sh
fleet spawn chief-of-staff \
  --cli claude \
  --account claude-1 \
  --role director \
  --cwd <workspace> \
  --prompt-file <workspace>/docs/chief-of-staff.md
```

*(If the person uses Codex or Antigravity as their primary CLI instead of Claude, swap `--cli` and `--account` to match. Fleet's default supervisor role name in `~/.ip-fleet/settings.json` is `"chief-of-staff"` — keep that name so watchdog alerts, blocker escalations, and One Tap notices route straight to it.)*

**Prove it (run and show the person):**

```sh
fleet list
fleet send chief-of-staff "Confirm you read your charter, write your initial status into STATE.md, and reply with the path."
```

Wait for `chief-of-staff` to update `STATE.md`, then inspect `STATE.md` and show the person.

> **Mark Proven only when:** `fleet list` prints `LIVE SESSIONS (` with a `[DIR]` row for `chief-of-staff` showing `pty` (managed, without `[sock!]`), and `<workspace>/STATE.md` exists on disk with its initial entry.

---

## Phase 3: Set Up the Usage Manager (`fleet-usage`) *(Only if >1 account or >1 CLI)*

If the person has only one account of one CLI, **skip Phase 3** — Fleet's built-in Usage tab and login-expiry warnings already cover them.

When the person has multiple accounts (e.g., `claude-1` + `claude-2`, or Claude + Codex + Antigravity), the **Usage Manager** (`fleet-usage`) keeps work flowing smoothly across accounts with two goals:

1. **Never run out before a reset** — watch burn rate and warn early if active accounts will hit 100% more than ~2 hours before the next reset.
2. **Actually use what you paid for by the reset** — spend the headroom that expires soonest first, and warn if >10% will go unused at a reset while work is waiting.

### 3a. Write the Usage Manager Charter

Create `<workspace>/docs/usage-manager.md`:

```markdown
# Usage Manager Charter

You are `fleet-usage`. Your job is to pace account usage across all enabled CLIs so active teams
never run dry before a reset and paid headroom is not left unused at a reset.

## Operating Rules

1. **Read usage only through Fleet.** Run `fleet usage` (never poll `api.anthropic.com` or other
   provider OAuth endpoints directly — Fleet reads local hooks and logs cleanly).
2. **Spend soonest-expiring headroom first.** Direct new work toward the healthy account whose
   window resets soonest while staying safely below 95% (and >2 h from Claude login expiry).
3. **Move accounts, never hold a team.** An account nearing its limit or signing out is a
   per-account condition, never a reason to halt a team. Move idle seats to an account with room
   and route new starts there.
4. **Never interrupt active work or active queue tickets.**
   - Only move a seat when it is idle (never mid-turn).
   - Before moving any seat, run `python3 <fleet>/tools/queue/gpu_queue.py status` (if configured)
     and NEVER move or restart a seat holding or queued on a GPU/render ticket.
   - Keep moves rare: every cross-account move reloads context, so do not shuffle seats over a
     few percent difference.
5. **Alert early with numbers.** Message `chief-of-staff` (or post a brief with `fleet brief post`)
   only when a decision or warning is needed:
   - All usable accounts for a CLI will run out >2 h before the next reset at the current burn rate
   - >10% of an account's window is projected to expire unused while paused work could use it
   - A Claude login is within 12 h of expiring and needs `fleet accounts login <id>` on the Mac
```

### 3b. Launch `fleet-usage`

```sh
fleet spawn fleet-usage \
  --cli claude \
  --account claude-1 \
  --role worker \
  --cwd <workspace> \
  --prompt-file <workspace>/docs/usage-manager.md
```

*(Fleet's built-in `usage` role name defaults to `"fleet-usage"`, so Fleet's watchdog quota alerts automatically route here.)*

**Prove it (run and show the person):**

```sh
fleet list
fleet usage
fleet send fleet-usage "Run 'fleet usage', report every enabled account's current usage and reset time, and state which account should take the next spawn."
```

> **Mark Proven only when:** `fleet list` prints `LIVE SESSIONS (` with a `[WRK]` row for `fleet-usage` showing `pty` (without `[sock!]`), `fleet usage` prints `ACCOUNTS & USAGE:` with `5h:` and `7d:` columns, and `fleet-usage` replies with numbers matching that output.

---

## Phase 4: Set Up the GPU & Heavy-Work Queue + GPU Manager (`gpu-manager`) *(When Running Renders, Media, LLMs, or Heavy Builds/Tests)*

Overlapping headless Chrome renders, Blender bakes, local LLMs, Whisper runs, or heavy test suites exhaust unified memory, drop WebGL contexts, and trigger macOS low-memory kills.

Fleet ships a **generic, pure-stdlib queue tool** right in this repository: [`tools/queue/gpu_queue.py`](tools/queue/gpu_queue.py) (requires **Python 3.9+**, tested on macOS's own `/usr/bin/python3` 3.9.6 as well as Python 3.11+). Do **not** write a bespoke wrapper from scratch — configure this queue and pair it with a dedicated **`gpu-manager`** session that watches it.

### 4a. Wire `gpu_queue.py` into Fleet

Add `"gpu_script"` to `~/.ip-fleet/settings.json` (preserving all existing keys in that file), pointing at the absolute path of `<fleet>/tools/queue/gpu_queue.py`:

```sh
python3 -c '
import json, pathlib
p = pathlib.Path.home() / ".ip-fleet" / "settings.json"
data = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
data["gpu_script"] = str(pathlib.Path("tools/queue/gpu_queue.py").resolve())
p.parent.mkdir(parents=True, exist_ok=True)
p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
p.chmod(0o600)
print("Configured gpu_script:", data["gpu_script"])
'
```

*(Run that command from inside the cloned `fleet/` directory.)* Once set, Fleet Deck displays live queue status automatically, and Fleet's orphan/usage checks refuse to restart or move a seat holding an active queue ticket.

### 4b. Inspect Auto-Detected Machine Budgets & Classes

`gpu_queue.py` automatically detects your Mac's RAM and CPU cores via `sysctl hw.memsize` and `os.cpu_count()` and chooses conservative defaults:

- **One line for heavy work:**
  ```sh
  python3 <fleet>/tools/queue/gpu_queue.py run --who <seat> --label <job> --est <minutes> -- <command ...>
  ```
- **Classes that may share:** GPU-heavy classes (`stills`, `render`, `blender`, `whisper`, `llm`) start at `together = 0` (**one at a time**) so nothing crashes on day one. Once you have measured peak memory on real jobs, turn sharing on class by class:
  ```sh
  python3 <fleet>/tools/queue/gpu_queue.py classes
  python3 <fleet>/tools/queue/gpu_queue.py together stills 2
  ```
  `cpu` starts at `together = 2` (`1` on 4-core Macs) at `nice 19` so background builds and test suites share cleanly without slowing down your apps or Fleet Deck. Unknown commands default to `other` and run alone.
- **Light lane (`--kind light`):** Quick browser/UI or lint checks run concurrently in strict FIFO order at `nice 10`, pausing automatically while a `--timing` benchmark runs:
  ```sh
  python3 <fleet>/tools/queue/gpu_queue.py run --kind light --who <seat> --label ui-check -- <command ...>
  ```
- **Memory ceilings & honest estimates:**
  - Every running job's full process tree is sampled (`proc_pid_rusage` physical footprint). Any job exceeding its ceiling (`--max-gb`, default scaled to your Mac's RAM) is stopped cleanly with exit code `123`.
  - Pass honest `--est <minutes>`, `--cores <n>`, and `--mem-gb <gb>`. Actual vs. estimated times and peak footprints are logged in `log`, and under-declared `--cores` / `--mem-gb` jobs automatically escalate back to their class reservation if real usage exceeds their declaration.
- **Instant rollback & status view:**
  ```sh
  python3 <fleet>/tools/queue/gpu_queue.py status
  python3 <fleet>/tools/queue/gpu_queue.py one-at-a-time "investigating memory spike"
  python3 <fleet>/tools/queue/gpu_queue.py one-at-a-time --off
  ```

Add one line to the person's workspace `AGENTS.md` / `CLAUDE.md` telling every agent to wrap heavy builds, tests, renders, and media jobs with `python3 <fleet>/tools/queue/gpu_queue.py run --who <seat> --label <name> --est <min> -- <cmd>`.

### 4c. Write the GPU Manager Charter

Create `<workspace>/docs/gpu-manager.md` so **`gpu-manager`** watches the queue, protects the Mac from memory exhaustion, and keeps critical work moving:

```markdown
# GPU Manager Charter

You are `gpu-manager`. You watch the local GPU & heavy-work queue (`tools/queue/gpu_queue.py`)
so renders, builds, local LLMs, and heavy test suites finish cleanly without ever crashing the Mac.

## Operating Rules

1. **Decide what runs side by side from measured peaks (`together`).** GPU classes start at
   `together = 0` (one at a time). Inspect `gpu_queue.py classes` and `gpu_queue.py log`, and raise
   `gpu_queue.py together <class> <n>` only from measured real peak footprints — never guess.
2. **Hold the rest and keep the critical job first (`order` / `bump` / `hold`).** Use
   `gpu_queue.py order <seat ...>`, `gpu_queue.py bump <ticket>`, and `gpu_queue.py hold "<reason>"`
   / `unhold` so the owner's priority work goes first instead of sitting behind lower-priority runs.
3. **Use `one-at-a-time` when memory gets tight.** Whenever memory pressure rises, free memory
   drops, or a job spikes, switch immediately to `gpu_queue.py one-at-a-time "<reason>"` and lift it
   with `gpu_queue.py one-at-a-time --off` only after machine health gates recover.
4. **Get every ticket an honest estimate.** Check `status` and `log` for `OVER EST` runs or
   under-declared `--cores` / `--mem-gb` escalations, and tell teams to pass truthful `--est`,
   `--cores`, and `--mem-gb` values on every `gpu_queue.py run`.
5. **Never kill a job you did not start without the owner's word.** Never terminate another seat's
   running ticket or an outside-the-queue app on your own — alert and ask first.
6. **Tell `chief-of-staff` when something blocks.** If critical memory pressure, low disk, a heavy
   outside-the-queue process, or a priority conflict stalls the queue, message `chief-of-staff`
   immediately with the numbers and what unblocks it.
```

### 4d. Launch `gpu-manager`

```sh
fleet spawn gpu-manager \
  --cli claude \
  --account claude-1 \
  --role worker \
  --cwd <workspace> \
  --prompt-file <workspace>/docs/gpu-manager.md
```

*(Swap `--cli` and `--account` to match the person's setup; keep the seat name `gpu-manager`.)*

**Prove it (run and show the person):**

*(The queue needs **Python 3.9+** and is tested on macOS's own `/usr/bin/python3` 3.9.6 as well as the Python 3.11+ selected by `./install.sh`, so plain `python3` works out of the box on a fresh Mac and matches how `fleetd` invokes `gpu_script`.)*

```sh
python3 -m unittest tests/test_138_gpu_queue_and_setup.py -v
python3 tools/queue/gpu_queue.py classes
python3 tools/queue/gpu_queue.py run --who setup-check --label smoke --class cpu --cores 1 --est 1 -- python3 -c "print('QUEUE_PROVEN_OK')"
python3 tools/queue/gpu_queue.py status
python3 tools/queue/gpu_queue.py log 5
fleet list
fleet send gpu-manager "Run 'python3 <fleet>/tools/queue/gpu_queue.py classes' and 'python3 <fleet>/tools/queue/gpu_queue.py status', then report the detected machine budget, current mode, and queue state."
```

> **Mark Proven only when:** `unittest` ends with `OK` (0 failures), `classes` prints `Queue classes (mode:` and the `CLASS` / `TOGETHER` table, the smoke ticket prints `QUEUE_PROVEN_OK` and `released setup-check:smoke` with `(exit 0;`, `status` prints `GPU queue (order:`, `MODE     shared`, `gates: pressure normal`, `HOLDS    nobody`, and `queue empty`, `log 5` includes `end setup-check:smoke (cpu) rc=0`, `fleet list` prints `LIVE SESSIONS (` with a `[WRK]` row for `gpu-manager` showing `pty` (without `[sock!]`), and `gpu-manager` replies with the matching budget, mode, and `HOLDS    nobody` / `queue empty` state.

---

## Phase 5: Team Structure & Hard-Won Operating Rules

Write a clean `<workspace>/AGENTS.md` (or update the person's existing project instructions) encoding the team structure and the four lessons that cost the most to learn:

### Team Layout

- **`chief-of-staff`** — the one session the person talks to; relays the person's exact words and surfaces blockers.
- **`fleet-usage`** *(multi-account / multi-CLI only)* — watches quotas, paces resets, moves idle seats onto accounts with headroom.
- **`gpu-manager`** *(renders, media, LLMs, or heavy builds/tests)* — watches `tools/queue/gpu_queue.py`, tunes `together` from measured peaks, prioritizes critical jobs (`order`/`bump`/`hold`), trips `one-at-a-time` under memory pressure, and escalates blockers to `chief-of-staff`.
- **Per project: start with ONE strong builder (`<project>-builder`)** — add a project director (`<project>-lead`) or specialist worker **only** when a real, named parallel lane justifies it.

### Briefs, Handoffs, and Saved Session IDs

- **Briefs (`fleet brief post`):** When an agent needs a human decision while the person is away, post a structured brief so it appears at the top of Fleet Deck's **Agents** tab with tappable choices:
  ```sh
  fleet brief post \
    --project <project> \
    --session <seat> \
    --kind question \
    --title "Short decision title" \
    --summary "Two lines of context + recommendation." \
    --option "Approve option A (Recommended)" \
    --option "Take option B"
  ```
- **Session IDs saved before any close:** Never close, kill, or abandon a seat with context you might need again. Always park it cleanly with `fleet park <seat> --handoff docs/handoffs/<seat>.md`, which persists its `session_id` in `~/.ip-fleet/manifest.json` so `fleet reopen <seat>` resumes the exact thread later.
- **Handoffs (`docs/handoffs/<seat>.md`):** Before handing off across accounts or retiring a seat, write a 20-line handoff covering: current branch/SHA, what is verified, what is in progress, exact file paths, and the next concrete command.

### The Four Rules That Cost the Most

Include these four rules verbatim in `<workspace>/AGENTS.md`:

1. **Fewer seats finish faster.** Start every project with **one** builder. Add a second seat only when you can name a concrete, non-overlapping bottleneck (for example, an independent UI stream or a dedicated reviewer). Extra seats create merge conflicts, multiply coordination tax, and burn quota faster than they ship.
2. **The best builder model directs its own work; the lead relays the person's words rather than directing.** Put your strongest coding/reasoning model directly on the builder seat so it owns architecture, edge cases, and verification itself. The lead or Chief of Staff relays the person's exact words, taste, and priorities — it does not micromanage implementation details.
3. **Ask for months of studio work; never put a clock in a brief.** Never tell an agent "do this quick", "spend 5 minutes", or "build a quick prototype" when you want real software. Clocks cause agents to cut corners, skip tests, and leave rough edges. State the studio-grade bar and let the builder take the turns required to meet it.
4. **Blocked means tell the chief, never just stop.** When a seat hits missing permissions, a failing service, a captcha (use `fleet browser tap-request`), an ambiguous requirement, or a stuck dependency, it must immediately send `chief-of-staff` one message (what is blocked, on what, since when, and what unblocks it) — never silently go idle waiting to be discovered.

**Prove it (run and show the person):**

```sh
ls -la <workspace>/STATE.md <workspace>/AGENTS.md <workspace>/docs/chief-of-staff.md
fleet list
fleet brief list
```

> **Mark Proven only when:** the workspace files exist on disk, `fleet list` prints `LIVE SESSIONS (` with `[DIR]` `chief-of-staff` (`pty`, without `[sock!]`) — plus `[WRK]` `fleet-usage` and/or `[WRK]` `gpu-manager` if enabled — and `fleet brief list` exits `0` printing either `No open session briefs.` or open `[open/<kind>]` rows.

---

## Final Handoff: Show the "Proven" Report

Before finishing, print this exact summary table filled in with real results from your checks (never write "should work" — mark each row **Proven** or **Skipped (not needed)**):

| Component | Status | Proof Ran |
|---|---|---|
| Fleet daemon & CLI (`:7399`) | Proven | `curl /health` (`"ok": true`), `fleet doctor` (`[OK  ] fleetd HTTP (:7399)`, `[OK  ] Seat keeper (fleet-seats)`) |
| Extra accounts | Proven / Skipped | `fleet accounts status` (`enabled` + `LOGGED IN`), `fleet usage` (`ACCOUNTS & USAGE:`) |
| Fleet Deck on iPhone + Face ID | Proven / Skipped | `fleet https status` (`"https_active": true`), `fleet devices list` (`"enrolled"`), **Settings → Face ID** confirmed by person |
| Phone push alerts | Proven / Skipped | `fleet push status` (`configured=True \| proven=True` after real tap) |
| One Tap browser checkpoints | Proven / Skipped | `launchctl print` + `nc -z 127.0.0.1 7401`, `fleet browser status` (`"running": true`, `"mode": "hidden"`), test tap → **Done** |
| Bundled Vault | Proven / Skipped | `vault status --json` (`"ok" : true`, `"frozen" : false`, `"testMode" : false`), **Vault** tab loaded |
| Chief of Staff (`chief-of-staff`) | Proven | `fleet list` (`[DIR]`, `pty`), wrote initial `STATE.md` |
| Usage Manager (`fleet-usage`) | Proven / Skipped | `fleet list` (`[WRK]`, `pty`), replied with live `fleet usage` readings |
| GPU / Heavy-Work Queue (`tools/queue/gpu_queue.py`) | Proven / Skipped | `unittest` `OK`, smoke `QUEUE_PROVEN_OK` / `(exit 0;`, `status` (`HOLDS    nobody`, `queue empty`), `log 5` (`rc=0`) |
| GPU Manager (`gpu-manager`) | Proven / Skipped | `fleet list` (`[WRK]`, `pty`), replied with live `classes` + `status` report |
| Team structure & operating rules | Proven | `AGENTS.md`, `STATE.md`, `fleet list`, `fleet brief list` clean |
