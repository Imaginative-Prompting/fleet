# One-Shot Agent Setup Prompt (`SETUP.md`)

Instead of reading six docs and wiring up roles, scripts, and queues by hand, hand [`SETUP.md`](../SETUP.md) to your coding agent (Claude Code, Codex, or Antigravity) with one sentence:

```text
Read SETUP.md in github.com/Imaginative-Prompting/fleet and set me up.
```

---

## How It Works

[`SETUP.md`](../SETUP.md) is written both for an AI coding agent to execute step by step and for a person to read and audit at every turn.

1. **Interactive first — no blind changes.** Before installing or creating anything, the agent asks:
   - Which CLIs and accounts you have (Claude Code, Codex, Antigravity — and how many accounts of each)
   - What Mac you are running on (chip, unified memory, disk)
   - What you build (code, video, 3D renders, audio, etc.)
   It then executes **only** what matches your answers.
2. **Every piece is proven, not assumed.** Each stage includes a concrete check the agent runs and shows you (`Proven`, not "should work").

---

## What `SETUP.md` Sets Up

1. **Fleet itself:** installs Fleet via `./install.sh`, verifies `fleet doctor` and `/health`, walks you through Tailscale Serve HTTPS + Fleet Deck on your iPhone, Home Screen **Alerts on this phone** (proven with a test alert), **One Tap**, and bundled **Vault** (**Trust for Vault** + Recovery Kit).
2. **A Chief of Staff:** one main session you talk to directly. It relays your words to your team verbatim, never poses as you, brings every blocker back to you, writes down its state, and hands off cleanly when a seat moves.
3. **A GPU Manager + Local GPU / Render Queue:** sets up the bundled pure-stdlib queue at [`tools/queue/gpu_queue.py`](../tools/queue/gpu_queue.py) with your Mac's memory and core ceilings, wires it into `~/.ip-fleet/settings.json` (`gpu_script`), and configures a GPU Manager seat to watch heavy renders/builds, approve safe class concurrency (`together`), and prevent memory spikes from crashing the Mac.
4. **A Usage Manager:** reads Fleet's local usage meters, paces accounts so you neither hit rate limits early nor leave quota unused at reset, and moves work to an account with headroom without stalling the team.
5. **A Team Structure That Scales Cleanly:** directors, workers, briefs, clean handoffs, and hard-won operating rules:
   - Fewer seats finish faster — start with one builder and add another only with a clear reason.
   - Let the strongest builder direct its own work while the lead relays your words rather than micro-directing.
   - Write briefs around studio-grade quality without artificial clocks.
   - Save session IDs before closing seats, and treat "blocked" as reporting immediately to your Chief of Staff rather than stopping silently.

---

## macOS Only (With Porting Notes)

Fleet is built and tested for **macOS** (`launchd`, `Fleetd.app`, XNU kernel peer checks, Keychain/Touch ID in Vault). If you are on **Windows or Linux**, [`SETUP.md`](../SETUP.md) includes a dedicated section telling your agent exactly which macOS-specific pieces would need porting and how to approach them.
