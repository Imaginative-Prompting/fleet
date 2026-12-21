# Fleet GPU & Heavy-Work Queue (`tools/queue/gpu_queue.py`)

A pure Python 3 standard-library job queue that stops overlapping GPU renders, 3D bakes, local LLM runs, video encodes, and heavy test suites from crashing your Mac.

Zero third-party dependencies. Requires **Python 3.9+** (tested on macOS's stock `/usr/bin/python3` 3.9.6 as well as Python 3.11+) and auto-sizes default RAM, GPU, CPU core, and per-job memory ceilings from `sysctl hw.memsize` and `os.cpu_count()`.

## Core Commands

```sh
# 1. Run any heavy GPU/render/build job through the queue
python3 tools/queue/gpu_queue.py run --who builder-1 --label frame-pass --est 5 -- <command ...>

# 2. Run a quick browser or lint check in the concurrent FIFO light lane
python3 tools/queue/gpu_queue.py run --kind light --who qa-1 --label ui-smoke -- <command ...>

# 3. Inspect active jobs, queue order, machine health gates, and outside-queue warnings
python3 tools/queue/gpu_queue.py status
python3 tools/queue/gpu_queue.py status --json

# 4. Inspect classes, concurrency switches, and learned peak memory
python3 tools/queue/gpu_queue.py classes

# 5. Allow a proven class to share the machine (0 = run alone)
python3 tools/queue/gpu_queue.py together stills 2

# 6. Instant one-command rollback to strictly one heavy job at a time
python3 tools/queue/gpu_queue.py one-at-a-time "memory spike"
python3 tools/queue/gpu_queue.py one-at-a-time --off
```

## How It Protects Your Mac

- **One line for heavy work:** Every heavy job goes through `gpu_queue.py run`. Unknown commands default to class `other` and run alone so nothing overlaps by surprise.
- **Safe shared classes:** GPU classes (`stills`, `render`, `blender`, `whisper`, `llm`) start at `together: 0` (one at a time). Turn sharing on class-by-class with `together <class> <n>` once measured; `cpu` starts at `together: 2` (`1` on 4-core Macs) at `nice 19` so background builds and test suites share cleanly without slowing down your apps or Fleet Deck.
- **FIFO light lane (`--kind light` / `--kind parallel`):** Runs quick checks side by side at `nice 10` in strict submission order, pausing automatically during `--timing` benchmarks.
- **Hard memory ceilings (`--max-gb`):** Samples the entire child process tree's physical memory footprint (`proc_pid_rusage` on macOS, RSS fallback elsewhere). If a job exceeds its ceiling, its process group is terminated cleanly and `gpu_queue.py` exits `123`.
- **Live macOS health gates:** Checks `kern.memorystatus_vm_pressure_level`, `vm_stat` free memory, 1-minute load average, and free disk space before admitting shared jobs; critical memory pressure halts new starts and trips `one-at-a-time` automatically.
- **Honest estimates (`--est`) & declarations (`--cores`, `--mem-gb`):** Tracks actual vs. estimated time in `status` and `log`, flags `OVER EST` jobs, and escalates under-declared `--cores` or `--mem-gb` jobs back to their class default if real usage exceeds the declaration.

## Connecting to Fleet

Point Fleet at the queue script in `~/.ip-fleet/settings.json` (or via `FLEET_GPU_SCRIPT`):

```json
{
  "gpu_script": "/path/to/fleet/tools/queue/gpu_queue.py"
}
```

Once configured, Fleet reads `gpu_queue.py status` automatically so Fleet Deck displays live queue status and Fleet's orphan/usage checks never restart or move a session holding an active queue ticket.

## Environment Variables

- `GPU_QUEUE_STATE` (or `FLEET_QUEUE_STATE`): Override queue state directory (default: `~/.ip-fleet/queue`, or `$FLEET_STATE_DIR/queue`).
- `FLEET_SESSION_NAME`: Default value for `--who` when running inside a Fleet session.
