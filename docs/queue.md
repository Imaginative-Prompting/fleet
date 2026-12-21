# Local GPU & Render Queue (`tools/queue/gpu_queue.py`)

When multiple coding agents build apps, run test suites, transcribe audio, or render video on the same Mac at once, unbounded parallel jobs quickly exhaust unified memory and stall or crash the machine.

Fleet ships a generic, **pure Python 3 standard-library** local resource queue at [`tools/queue/gpu_queue.py`](../tools/queue/gpu_queue.py) (with companion reference at [`tools/queue/README.md`](../tools/queue/README.md)). It coordinates heavy GPU, render, and CPU work across all local agents with one line per command.

---

## Quick Start

Wrap any heavy command with `gpu_queue.py run`:

```sh
python3 tools/queue/gpu_queue.py run \
  --who builder-1 \
  --label "swift-test" \
  --class cpu \
  --cores 2 \
  --est 2 \
  -- swift test
```

Inspect active tickets, waiting queue, memory budget, and recent runs:

```sh
python3 tools/queue/gpu_queue.py status
python3 tools/queue/gpu_queue.py status --json
python3 tools/queue/gpu_queue.py classes
python3 tools/queue/gpu_queue.py log 10
```

---

## Key Concepts

- **Classes that may share:** declare what kind of workload a command is with `--class` (`stills`, `render`, `blender`, `whisper`, `llm`, `cpu`, `cpu-heavy`, `other`, `exclusive`, `timing`) and `--kind` (`heavy`, `light`, `parallel`), or `--solo` / `--timing` when a benchmark or render needs the machine to itself.
- **Honest estimates (`--est MIN`):** tell the queue roughly how long a job will take so waiting agents and status views stay accurate.
- **Resource & memory ceilings:** declare `--cores N`, `--mem-gb GB`, `--max-gb GB` (hard RSS guard — exits **`123`** if a runaway job crosses its ceiling), and `--timeout MIN` (exits **`124`** on timeout).
- **Live queue controls:**
  - `together <class> <n> [--proven M --proof NOTE]` — set concurrency per job class after proving it safely on your Mac.
  - `budget [--ram-gb X --gpu-gb Y --cores Z --max-gb W --light-slots N --reset]` — inspect or tune machine budgets.
  - `one-at-a-time [reason] [--off]`, `pause [reason] [--off]`, `hold <reason>`, `unhold` — temporarily serialize or pause dispatch without killing running jobs.
  - `order [who...] [--clear]` and `bump <target...>` — prioritize urgent seats or tickets.
  - `wait <target...> [--who W] [--all] [--timeout S]` — wait cleanly for another ticket to finish without polling loops.

---

## Environment & Fleet Integration

| Variable / Setting | Purpose | Default |
|---|---|---|
| `GPU_QUEUE_STATE` / `FLEET_QUEUE_STATE` | Queue state & log directory | `$FLEET_STATE_DIR/queue` (or `~/.ip-fleet/queue`) |
| `FLEET_SESSION_NAME` | Default `--who` seat identifier | *(required via `--who` if unset)* |
| `settings.json["gpu_script"]` / `FLEET_GPU_SCRIPT` | Wire `gpu_queue.py` into Fleet so Fleet Deck and watchdog see live queue status and active ticket holders | *(unset)* |

To connect the queue directly to Fleet, point `gpu_script` in `~/.ip-fleet/settings.json` to your clone's `tools/queue/gpu_queue.py`:

```json
{
  "gpu_script": "/path/to/fleet/tools/queue/gpu_queue.py"
}
```

Fleet's usage and orphan-protection logic parses `gpu_queue.py status` directly so seats holding active queue tickets are recognized as working.

---

## Running the Queue Tests

```sh
python3 -m unittest tests/test_138_gpu_queue_and_setup.py -v
```

See [`tools/queue/README.md`](../tools/queue/README.md) for the complete flag reference and [`SETUP.md`](../SETUP.md) for how your agent configures budgets for your Mac automatically.
