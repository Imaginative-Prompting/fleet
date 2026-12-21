#!/usr/bin/env python3
"""Generic, zero-dependency GPU/render & heavy-work queue for macOS agent fleets.

Pure Python 3 standard library. Keeps heavy GPU, render, 3D, local-LLM, media, and
CPU-intensive jobs from overlapping and crashing a Mac, while letting proven classes
share safely within measured memory, GPU, and core budgets.

Quick start:
    python3 tools/queue/gpu_queue.py run --who worker-1 --label render-pass --est 5 -- <command ...>
    python3 tools/queue/gpu_queue.py run --kind light --who qa-1 --label ui-check -- <command ...>
    python3 tools/queue/gpu_queue.py status
    python3 tools/queue/gpu_queue.py classes
    python3 tools/queue/gpu_queue.py together stills 2
    python3 tools/queue/gpu_queue.py one-at-a-time "investigating memory spike"
    python3 tools/queue/gpu_queue.py one-at-a-time --off

Integrates with Fleet (`~/.ip-fleet/settings.json` -> `"gpu_script"` or `FLEET_GPU_SCRIPT`)
so Fleet Deck shows live queue state and Fleet never auto-restarts a seat holding a ticket.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import fcntl
import json
import math
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Constants & exit codes
# ---------------------------------------------------------------------------

MEMORY_CEILING_EXIT = 123
TIMEOUT_EXIT = 124

SHARED_CLASSES: tuple[str, ...] = (
    "stills",
    "render",
    "blender",
    "whisper",
    "llm",
    "cpu",
    "cpu-heavy",
)
CPU_CLASSES: tuple[str, ...] = ("cpu", "cpu-heavy")
MEM_DECL_CLASSES: tuple[str, ...] = ("cpu", "cpu-heavy", "llm", "blender")
ALONE_CLASSES: tuple[str, ...] = ("other", "exclusive", "timing")
ALL_CLASSES: tuple[str, ...] = SHARED_CLASSES + ALONE_CLASSES

LIGHT_NICE = 10
CPU_NICE = 19
GPU_SHARED_NICE = 10

PRESSURE_LEVELS: dict[int, str] = {1: "normal", 2: "warning", 4: "critical"}

# Starvation patience (seconds): exclusive/render work rises to the head after waiting this long
PATIENCE_SEC: dict[str, float] = {
    "exclusive": 120.0,
    "timing": 300.0,
    "other": 300.0,
    "render": 900.0,
}

DEFAULT_POLL_SEC = 1.5
DEFAULT_SAMPLE_SEC = 2.0
DEFAULT_GATE_CACHE_SEC = 5.0
DEFAULT_LIGHT_STALE_SEC = 20.0
DEFAULT_LOG_TAIL_BYTES = 256 * 1024
PEAK_HISTORY_LIMIT = 30

_LIBC: Any = None


# ---------------------------------------------------------------------------
# State directory layout
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QueuePaths:
    root: Path

    @property
    def queue_dir(self) -> Path:
        return self.root / "queue"

    @property
    def running_dir(self) -> Path:
        return self.root / "running"

    @property
    def light_dir(self) -> Path:
        return self.root / "light"

    @property
    def light_line_dir(self) -> Path:
        return self.light_dir / "line"

    @property
    def light_slots_dir(self) -> Path:
        return self.light_dir / "slots"

    @property
    def detached_dir(self) -> Path:
        return self.root / "detached"

    @property
    def gpu_lock(self) -> Path:
        return self.root / "gpu.lock"

    @property
    def admit_lock(self) -> Path:
        return self.root / "admit.lock"

    @property
    def config_file(self) -> Path:
        return self.root / "config.json"

    @property
    def order_file(self) -> Path:
        return self.root / "order.json"

    @property
    def hold_file(self) -> Path:
        return self.root / "hold.json"

    @property
    def pause_file(self) -> Path:
        return self.root / "PAUSE"

    @property
    def one_at_a_time_file(self) -> Path:
        return self.root / "ONE-AT-A-TIME"

    @property
    def timing_hold_file(self) -> Path:
        return self.root / "timing-hold.json"

    @property
    def gates_file(self) -> Path:
        return self.root / "gates.json"

    @property
    def peaks_file(self) -> Path:
        return self.root / "peaks.json"

    @property
    def events_file(self) -> Path:
        return self.root / "events.jsonl"

    @property
    def admit_state_file(self) -> Path:
        return self.root / "admit.json"

    def ensure(self) -> None:
        for d in (
            self.root,
            self.queue_dir,
            self.running_dir,
            self.light_dir,
            self.light_line_dir,
            self.light_slots_dir,
            self.detached_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass


def resolve_state_dir(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_dir = (os.environ.get("GPU_QUEUE_STATE") or os.environ.get("FLEET_QUEUE_STATE") or "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    fleet_state = (os.environ.get("FLEET_STATE_DIR") or "").strip()
    if fleet_state:
        return (Path(fleet_state).expanduser() / "queue").resolve()
    return (Path.home() / ".ip-fleet" / "queue").resolve()


# ---------------------------------------------------------------------------
# Atomic JSON & bounded log helpers
# ---------------------------------------------------------------------------


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        raw = path.read_bytes()
        if len(raw) > 2 * 1024 * 1024:
            return default
        return json.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        return default


def _write_json_atomic(path: Path, data: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        payload = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
        os.write(fd, payload)
        os.fchmod(fd, mode)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(path))
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _append_event(paths: QueuePaths, event: str, **fields: Any) -> None:
    rec = {
        "t": round(time.time(), 3),
        "at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "event": event,
        **fields,
    }
    line = (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8")
    paths.ensure()
    try:
        fd = os.open(str(paths.events_file), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError:
        pass


def read_recent_events(
    paths: QueuePaths,
    *,
    limit: int = 20,
    max_bytes: int = DEFAULT_LOG_TAIL_BYTES,
) -> list[dict[str, Any]]:
    """Read up to the last `limit` events from events.jsonl using a bounded backward seek."""
    p = paths.events_file
    if not p.is_file():
        return []
    try:
        with p.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            start = max(0, size - max(4096, int(max_bytes)))
            fh.seek(start)
            chunk = fh.read(max(4096, int(max_bytes)))
    except OSError:
        return []
    if start > 0:
        nl = chunk.find(b"\n")
        if nl >= 0:
            chunk = chunk[nl + 1 :]
    events: list[dict[str, Any]] = []
    for raw_line in chunk.splitlines():
        if not raw_line.strip():
            continue
        try:
            obj = json.loads(raw_line.decode("utf-8", errors="replace"))
            if isinstance(obj, dict):
                events.append(obj)
        except ValueError:
            continue
    return events[-max(1, int(limit)) :]


# ---------------------------------------------------------------------------
# Machine auto-sizing & configuration
# ---------------------------------------------------------------------------


def _sysctl_int(name: str) -> int | None:
    try:
        r = subprocess.run(
            ["/usr/sbin/sysctl", "-n", name],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if r.returncode == 0 and r.stdout.strip():
            return int(r.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def _floor_tenth(val: float, minimum: float = 0.5) -> float:
    return max(minimum, math.floor((val + 1e-9) * 10.0) / 10.0)


def profile_for_machine(total_ram_gb: float, total_cores: int) -> dict[str, Any]:
    """Compute default RAM, GPU, core, and gate budgets for a Mac with the given RAM and logical cores."""
    ram = max(4.0, round(float(total_ram_gb), 1))
    cores = max(2, int(total_cores))

    ram_budget = max(4.0, round(ram * 0.55, 1))
    gpu_budget = max(3.0, round(ram * 0.40, 1))
    core_reserve = max(2, cores // 6)
    core_budget = max(2, cores - core_reserve)
    default_max_gb = max(4.0, min(48.0, round(ram * 0.35, 1)))
    light_slots = max(2, min(12, cores - 2))
    load1_cap = round(max(12.0, cores * 1.5), 1)
    outside_warn_gb = max(4.0, min(16.0, round(ram * 0.15, 1)))

    return {
        "total_ram_gb": ram,
        "total_cores": cores,
        "ram_budget_gb": ram_budget,
        "gpu_budget_gb": gpu_budget,
        "core_budget": core_budget,
        "max_gb": default_max_gb,
        "light_slots": light_slots,
        "load1_cap": load1_cap,
        "outside_warn_gb": outside_warn_gb,
    }


def detect_machine_profile() -> dict[str, Any]:
    """Detect total RAM (GB) and logical cores on this Mac so defaults fit any Apple Silicon or Intel Mac."""
    mem_bytes = _sysctl_int("hw.memsize")
    total_ram_gb = round(mem_bytes / (1024**3), 1) if (mem_bytes and mem_bytes > 0) else 32.0
    total_cores = int(os.cpu_count() or 8)
    return profile_for_machine(total_ram_gb, total_cores)


def build_default_config(profile: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build conservative, clean-Mac defaults scaled so every class's `proven` slots fit inside budgets.

    GPU-heavy classes start at `together: 0` (one at a time) until the operator switches
    sharing on with `gpu_queue.py together <class> <n>`. `cpu` starts at `together: 2`
    (`1` on 4-core machines) at `nice 19` so lightweight CPU tasks and tests share safely.
    """
    prof = profile or detect_machine_profile()
    ram_b = float(prof["ram_budget_gb"])
    gpu_b = float(prof["gpu_budget_gb"])
    cores_b = max(1, int(prof["core_budget"]))
    max_gb = float(prof["max_gb"])
    light_slots = int(prof["light_slots"])
    cpu_together = 2 if cores_b >= 4 else 1

    # (name, target_proven, target_ram, ram_frac, target_gpu, gpu_frac, target_cores, nice, start_together)
    class_specs = (
        ("stills",    4,  6.0, 0.25,  6.0, 0.25,  3, GPU_SHARED_NICE, 0),
        ("render",    3, 12.0, 0.40,  8.0, 0.35,  6, GPU_SHARED_NICE, 0),
        ("blender",   3, 12.0, 0.40, 10.0, 0.40,  4, GPU_SHARED_NICE, 0),
        ("whisper",   3,  6.0, 0.25,  4.0, 0.25,  2, GPU_SHARED_NICE, 0),
        ("llm",       2, 12.0, 0.45, 10.0, 0.45,  4, GPU_SHARED_NICE, 0),
        ("cpu",       4,  4.0, 0.20,  0.0, 0.00,  8, CPU_NICE,        cpu_together),
        ("cpu-heavy", 2, 16.0, 0.45,  0.0, 0.00, 10, CPU_NICE,        0),
    )

    classes: dict[str, dict[str, Any]] = {}
    for name, target_proven, target_ram, ram_frac, target_gpu, gpu_frac, target_cores, nice, start_tog in class_specs:
        # Cap `proven` at `cores_b` (each job reserves >= 1 core) and scale per-job cores/RAM/GPU
        # down so `proven` concurrent jobs always fit within the machine's default budgets.
        proven = max(1, min(target_proven, cores_b))
        c_cores = max(1, min(target_cores, cores_b // proven))
        c_ram = min(target_ram, _floor_tenth(ram_b * ram_frac), _floor_tenth(ram_b / proven))
        c_gpu = 0.0 if target_gpu <= 0.0 else min(target_gpu, _floor_tenth(gpu_b * gpu_frac), _floor_tenth(gpu_b / proven))
        classes[name] = {
            "together": min(start_tog, proven),
            "proven": proven,
            "ram_gb": c_ram,
            "gpu_gb": c_gpu,
            "cores": c_cores,
            "nice": nice,
            "max_gb": max_gb,
        }

    return {
        "version": 1,
        "machine": {
            "total_ram_gb": prof["total_ram_gb"],
            "total_cores": prof["total_cores"],
        },
        "budget": {
            "ram_gb": ram_b,
            "gpu_gb": gpu_b,
            "cores": cores_b,
            "max_gb": max_gb,
            "light_slots": light_slots,
            "outside_warn_gb": float(prof["outside_warn_gb"]),
        },
        "gates": {
            "free_pct": 35.0,
            "load1": float(prof["load1_cap"]),
            "disk_free_gb": 10.0,
            "admit_gap_s": 2.0,
        },
        "classes": classes,
    }


def load_config(paths: QueuePaths) -> dict[str, Any]:
    base = build_default_config()
    saved = _read_json(paths.config_file, None)
    if not isinstance(saved, dict):
        return base
    merged = json.loads(json.dumps(base))
    if isinstance(saved.get("machine"), dict):
        merged["machine"].update(saved["machine"])
    if isinstance(saved.get("budget"), dict):
        merged["budget"].update(saved["budget"])
    if isinstance(saved.get("gates"), dict):
        merged["gates"].update(saved["gates"])
    if isinstance(saved.get("classes"), dict):
        for cls_name, cls_cfg in saved["classes"].items():
            if cls_name in merged["classes"] and isinstance(cls_cfg, dict):
                merged["classes"][cls_name].update(cls_cfg)
    return merged


def save_config(paths: QueuePaths, cfg: dict[str, Any]) -> None:
    paths.ensure()
    _write_json_atomic(paths.config_file, cfg, mode=0o600)


# ---------------------------------------------------------------------------
# Command classification & reservations
# ---------------------------------------------------------------------------


def classify_command(
    command: list[str],
    *,
    given_class: str | None = None,
    solo: bool = False,
    timing: bool = False,
) -> str:
    """Classify a job from explicit flags or generic command heuristics; unknown runs alone (`other`)."""
    if timing:
        return "timing"
    if solo:
        return "exclusive"
    if given_class:
        c = str(given_class).strip().lower()
        if c in ALL_CLASSES:
            return c
        raise ValueError(f"Unknown class '{given_class}'; expected one of: {', '.join(ALL_CLASSES)}")

    joined = " ".join(command).lower()
    if re.search(r"\bblender\b|\.blend\b", joined):
        return "blender"
    if re.search(r"\bwhisper\b|faster-whisper|mlx_whisper", joined):
        return "whisper"
    if re.search(r"\b(?:ollama|llama-cli|llama-server|mlx_lm|vllm)\b", joined):
        return "llm"
    if re.search(r"\b(?:remotion\s+still|still(?:s)?\b.*--frames?)", joined):
        return "stills"
    if re.search(r"\b(?:remotion\s+render|ffmpeg\b|handbrakecli\b|npm\s+run\s+render\b)", joined):
        return "render"
    if re.search(r"\b(?:pytest|unittest|cargo\s+(?:test|build)|go\s+test|npm\s+test|node\s+--test)\b", joined):
        return "cpu"
    return "other"


def _p90(values: list[float]) -> float:
    if not values:
        return 0.0
    s = sorted(float(v) for v in values)
    idx = min(len(s) - 1, int(round(0.9 * (len(s) - 1))))
    return s[idx]


def load_peaks(paths: QueuePaths) -> dict[str, Any]:
    raw = _read_json(paths.peaks_file, None)
    return raw if isinstance(raw, dict) else {"classes": {}}


def record_peak(paths: QueuePaths, cls: str, *, peak_gb: float, cores_avg: float) -> None:
    if cls not in SHARED_CLASSES:
        return
    data = load_peaks(paths)
    cmap = data.setdefault("classes", {})
    row = cmap.setdefault(cls, {"ram_gb": [], "cores": []})
    ram_hist = list(row.get("ram_gb") or [])
    ram_hist.append(round(max(0.0, float(peak_gb)), 2))
    row["ram_gb"] = ram_hist[-PEAK_HISTORY_LIMIT:]
    cores_hist = list(row.get("cores") or [])
    cores_hist.append(round(max(0.0, float(cores_avg)), 2))
    row["cores"] = cores_hist[-PEAK_HISTORY_LIMIT:]
    _write_json_atomic(paths.peaks_file, data, mode=0o600)


def ticket_reservation(ticket: dict[str, Any], cfg: dict[str, Any], peaks: dict[str, Any]) -> dict[str, float]:
    """Compute RAM GB, GPU GB, and core reservation for a ticket, respecting honest declarations and peaks."""
    cls = str(ticket.get("class") or "other")
    c_cfg = (cfg.get("classes") or {}).get(cls) or {}
    default_ram = float(c_cfg.get("ram_gb", cfg["budget"]["ram_gb"]))
    default_gpu = float(c_cfg.get("gpu_gb", 0.0 if cls in CPU_CLASSES else cfg["budget"]["gpu_gb"]))
    default_cores = float(c_cfg.get("cores", cfg["budget"]["cores"]))

    cls_peaks = ((peaks.get("classes") or {}).get(cls) or {}) if isinstance(peaks, dict) else {}
    ram_hist = cls_peaks.get("ram_gb") or []
    learned_ram = _p90(ram_hist) * 1.15 if len(ram_hist) >= 3 else 0.0
    ram_gb = max(default_ram, round(learned_ram, 2))
    max_ceiling = float(ticket.get("max_gb") or c_cfg.get("max_gb") or cfg["budget"]["max_gb"])
    ram_gb = min(ram_gb, max_ceiling)

    # Respect lower declared --mem-gb unless escalated during run
    decl_mem = ticket.get("mem_gb")
    if (
        cls in MEM_DECL_CLASSES
        and isinstance(decl_mem, (int, float))
        and float(decl_mem) > 0
        and not ticket.get("mem_escalated")
    ):
        ram_gb = min(ram_gb, float(decl_mem))

    # Respect lower declared --cores on CPU classes unless escalated during run
    cores = default_cores
    decl_cores = ticket.get("cores")
    if (
        cls in CPU_CLASSES
        and isinstance(decl_cores, (int, float))
        and float(decl_cores) > 0
        and not ticket.get("cores_escalated")
    ):
        cores = min(cores, float(decl_cores))

    return {
        "ram_gb": round(max(0.25, ram_gb), 2),
        "gpu_gb": round(max(0.0, default_gpu), 2),
        "cores": round(max(0.5, cores), 2),
    }


def _fmt_num(val: float) -> str:
    return str(int(round(val))) if abs(val - round(val)) < 1e-6 else f"{val:g}"


def class_budget_capacity(
    cls: str,
    cfg: dict[str, Any],
    peaks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute how many default-sized jobs of `cls` fit concurrently inside RAM, GPU, and core budgets."""
    budget = cfg.get("budget") or {}
    ram_cap = float(budget.get("ram_gb", 32.0))
    gpu_cap = float(budget.get("gpu_gb", 24.0))
    cores_cap = float(budget.get("cores", 8.0))
    res = ticket_reservation({"class": cls}, cfg, peaks or {"classes": {}})
    per_ram = float(res["ram_gb"])
    per_gpu = float(res["gpu_gb"])
    per_cores = float(res["cores"])

    ram_slots = int(math.floor((ram_cap + 1e-6) / per_ram)) if per_ram > 0 else 999
    gpu_slots = int(math.floor((gpu_cap + 1e-6) / per_gpu)) if per_gpu > 0 else 999
    core_slots = int(math.floor((cores_cap + 1e-6) / per_cores)) if per_cores > 0 else 999
    max_fit = max(1, min(ram_slots, gpu_slots, core_slots))
    return {
        "max_fit": max_fit,
        "per_job": res,
        "budget": {"ram_gb": ram_cap, "gpu_gb": gpu_cap, "cores": cores_cap},
        "ram_slots": ram_slots,
        "gpu_slots": gpu_slots if per_gpu > 0 else None,
        "core_slots": core_slots,
    }


def format_budget_limit_reason(cls: str, want_n: int, cap: dict[str, Any]) -> tuple[str, str]:
    """Return plain-English limiting budget details and suggested `budget` flags when `want_n > max_fit`."""
    res = cap["per_job"]
    bud = cap["budget"]
    items: list[tuple[int, str, str]] = []
    if cap["core_slots"] < want_n:
        need_cores = int(math.ceil(want_n * float(res["cores"]) - 1e-6))
        items.append((
            int(cap["core_slots"]),
            f"cores ({_fmt_num(float(bud['cores']))} in budget, {_fmt_num(float(res['cores']))} per {cls} job)",
            f"--cores {need_cores}",
        ))
    if cap["ram_slots"] < want_n:
        need_ram = round(want_n * float(res["ram_gb"]), 1)
        items.append((
            int(cap["ram_slots"]),
            f"RAM ({_fmt_num(float(bud['ram_gb']))} GB in budget, {_fmt_num(float(res['ram_gb']))} GB per {cls} job)",
            f"--ram-gb {_fmt_num(need_ram)}",
        ))
    if cap["gpu_slots"] is not None and cap["gpu_slots"] < want_n:
        need_gpu = round(want_n * float(res["gpu_gb"]), 1)
        items.append((
            int(cap["gpu_slots"]),
            f"GPU ({_fmt_num(float(bud['gpu_gb']))} GB in budget, {_fmt_num(float(res['gpu_gb']))} GB per {cls} job)",
            f"--gpu-gb {_fmt_num(need_gpu)}",
        ))
    items.sort(key=lambda x: x[0])
    reasons = "; ".join(x[1] for x in items)
    flags = " ".join(x[2] for x in items)
    return reasons, flags


def ticket_ceiling_gb(ticket: dict[str, Any], cfg: dict[str, Any]) -> float:
    if isinstance(ticket.get("max_gb"), (int, float)) and float(ticket["max_gb"]) > 0:
        return float(ticket["max_gb"])
    cls = str(ticket.get("class") or "other")
    c_cfg = (cfg.get("classes") or {}).get(cls) or {}
    return float(c_cfg.get("max_gb") or cfg["budget"]["max_gb"])


# ---------------------------------------------------------------------------
# Process tree & macOS health inspection
# ---------------------------------------------------------------------------


def _pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _phys_footprint_bytes(pid: int) -> int | None:
    """Read macOS `rusage_info_v0.ri_phys_footprint` via libproc/libc, or None if unavailable."""
    global _LIBC
    if sys.platform != "darwin":
        return None
    try:
        if _LIBC is None:
            lib_name = ctypes.util.find_library("c")
            if not lib_name:
                return None
            _LIBC = ctypes.CDLL(lib_name, use_errno=True)
        buf = ctypes.create_string_buffer(512)
        if _LIBC.proc_pid_rusage(ctypes.c_int(pid), ctypes.c_int(0), buf) != 0:
            return None
        return int.from_bytes(buf.raw[72:80], "little")
    except (OSError, AttributeError, ValueError):
        return None


def _ps_table() -> list[tuple[int, int, int, float, str]]:
    """Return list of `(pid, ppid, rss_kib, pcpu, comm)` from a single `ps` invocation."""
    try:
        r = subprocess.run(
            ["/bin/ps", "-axo", "pid=,ppid=,rss=,%cpu=,comm="],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        if r.returncode != 0:
            return []
    except (OSError, subprocess.SubprocessError):
        return []
    rows: list[tuple[int, int, int, float, str]] = []
    for line in r.stdout.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 5:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            rss_kib = int(parts[2])
            pcpu = float(parts[3])
            comm = parts[4].strip()
        except ValueError:
            continue
        rows.append((pid, ppid, rss_kib, pcpu, comm))
    return rows


def sample_process_tree(root_pid: int) -> dict[str, Any]:
    """Measure physical memory (GB) and CPU cores across `root_pid` and all live descendants."""
    rows = _ps_table()
    children_by_ppid: dict[int, list[int]] = {}
    info_by_pid: dict[int, tuple[int, float, str]] = {}
    for pid, ppid, rss_kib, pcpu, comm in rows:
        children_by_ppid.setdefault(ppid, []).append(pid)
        info_by_pid[pid] = (rss_kib, pcpu, comm)

    tree_pids: list[int] = []
    stack = [int(root_pid)]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        if cur in info_by_pid:
            tree_pids.append(cur)
            stack.extend(children_by_ppid.get(cur, ()))

    total_bytes = 0
    total_pcpu = 0.0
    for pid in tree_pids:
        rss_kib, pcpu, _comm = info_by_pid[pid]
        fp = _phys_footprint_bytes(pid)
        total_bytes += fp if (fp is not None and fp > 0) else (rss_kib * 1024)
        total_pcpu += pcpu

    return {
        "pids": tree_pids,
        "mem_gb": round(total_bytes / (1024**3), 3),
        "cores": round(total_pcpu / 100.0, 2),
    }


def detect_outside_heavy(
    managed_root_pids: set[int],
    *,
    warn_gb: float = 8.0,
) -> list[dict[str, Any]]:
    """Find heavy processes outside every active queue ticket (advisory only; never kills)."""
    rows = _ps_table()
    children_by_ppid: dict[int, list[int]] = {}
    for pid, ppid, _rss, _pcpu, _comm in rows:
        children_by_ppid.setdefault(ppid, []).append(pid)

    managed_all: set[int] = set()
    stack = list(managed_root_pids)
    while stack:
        cur = stack.pop()
        if cur in managed_all:
            continue
        managed_all.add(cur)
        stack.extend(children_by_ppid.get(cur, ()))

    # Ignore system / kernel / WindowServer / launchd processes
    ignore_comms = {"WindowServer", "kernel_task", "launchd", "mds_stores"}
    heavy: list[dict[str, Any]] = []
    threshold_kib = int(warn_gb * 1024 * 1024 * 0.5)  # pre-filter before calling proc_pid_rusage
    for pid, _ppid, rss_kib, _pcpu, comm in rows:
        if pid in managed_all or pid <= 1:
            continue
        base = os.path.basename(comm)
        if base in ignore_comms:
            continue
        if rss_kib < threshold_kib:
            continue
        fp = _phys_footprint_bytes(pid)
        gb = (fp / (1024**3)) if (fp is not None and fp > 0) else (rss_kib / (1024 * 1024))
        if gb >= warn_gb:
            heavy.append({"pid": pid, "comm": base, "mem_gb": round(gb, 1)})
    heavy.sort(key=lambda x: (-x["mem_gb"], x["pid"]))
    return heavy[:8]


def _read_vm_free_pct(total_ram_gb: float) -> float | None:
    try:
        r = subprocess.run(["/usr/bin/vm_stat"], capture_output=True, text=True, timeout=3.0)
        if r.returncode != 0:
            return None
        txt = r.stdout
        m_ps = re.search(r"page size of (\d+) bytes", txt)
        page_sz = int(m_ps.group(1)) if m_ps else 16384
        pages: dict[str, int] = {}
        for line in txt.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            digits = re.sub(r"[^0-9]", "", v)
            if digits:
                pages[k.strip().lower()] = int(digits)
        avail_pages = (
            pages.get("pages free", 0)
            + pages.get("pages speculative", 0)
            + pages.get("pages purgeable", 0)
            + pages.get("pages inactive", 0)
        )
        avail_gb = (avail_pages * page_sz) / (1024**3)
        if total_ram_gb <= 0:
            return None
        return round(min(100.0, max(0.0, (avail_gb / total_ram_gb) * 100.0)), 1)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def _read_disk_free_gb(path: str = "/") -> float | None:
    try:
        st = os.statvfs(path)
        return round((st.f_bavail * st.f_frsize) / (1024**3), 1)
    except OSError:
        return None


def read_health_gates(
    paths: QueuePaths,
    cfg: dict[str, Any],
    *,
    force: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Read macOS health gates (pressure, free RAM %, load1, disk free GB), cached briefly."""
    t_now = time.time() if now_ts is None else float(now_ts)
    if not force:
        cached = _read_json(paths.gates_file, None)
        if isinstance(cached, dict) and isinstance(cached.get("ts"), (int, float)):
            if (t_now - float(cached["ts"])) < DEFAULT_GATE_CACHE_SEC:
                return cached

    p_raw = _sysctl_int("kern.memorystatus_vm_pressure_level")
    pressure = PRESSURE_LEVELS.get(p_raw or 1, "normal")
    total_ram = float((cfg.get("machine") or {}).get("total_ram_gb") or 32.0)
    free_pct = _read_vm_free_pct(total_ram)
    try:
        load1 = round(float(os.getloadavg()[0]), 2)
    except OSError:
        load1 = 0.0
    disk_free = _read_disk_free_gb("/")

    out = {
        "ts": round(t_now, 3),
        "pressure": pressure,
        "free_pct": free_pct,
        "load1": load1,
        "disk_free_gb": disk_free,
    }
    try:
        _write_json_atomic(paths.gates_file, out, mode=0o600)
    except OSError:
        pass
    return out


def gate_problem(
    cfg: dict[str, Any],
    gates: dict[str, Any],
    *,
    empty_machine: bool = False,
) -> str | None:
    """Return a plain reason if a health gate blocks starting a new ticket, else None."""
    g_cfg = cfg.get("gates") or {}
    pressure = str(gates.get("pressure") or "normal").lower()
    if pressure == "critical":
        return "memory pressure is critical"
    disk_free = gates.get("disk_free_gb")
    disk_floor = float(g_cfg.get("disk_free_gb", 10.0))
    if isinstance(disk_free, (int, float)) and float(disk_free) < disk_floor:
        return f"disk free {disk_free:.1f} GB < {disk_floor:.1f} GB floor"
    if empty_machine:
        # First job on an idle queue is always admitted unless pressure is critical or disk is full
        return None
    if pressure == "warning":
        return "memory pressure is warning"
    free_pct = gates.get("free_pct")
    free_floor = float(g_cfg.get("free_pct", 35.0))
    if isinstance(free_pct, (int, float)) and float(free_pct) < free_floor:
        return f"free memory {free_pct:.0f}% < {free_floor:.0f}% floor"
    load1 = gates.get("load1")
    load_cap = float(g_cfg.get("load1", 24.0))
    if isinstance(load1, (int, float)) and float(load1) > load_cap:
        return f"1m load {load1:.1f} > {load_cap:.1f} ceiling"
    return None


# ---------------------------------------------------------------------------
# Queue & state sweeps
# ---------------------------------------------------------------------------


def _list_live_tickets(directory: Path, *, sweep_dead: bool = True) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not directory.is_dir():
        return out
    for p in sorted(directory.glob("*.json")):
        rec = _read_json(p, None)
        if not isinstance(rec, dict):
            if sweep_dead:
                try:
                    p.unlink()
                except OSError:
                    pass
            continue
        pid = rec.get("pid")
        if sweep_dead and isinstance(pid, int) and not _pid_alive(pid):
            try:
                p.unlink()
            except OSError:
                pass
            continue
        rec["_file"] = str(p)
        out.append(rec)
    return out


def is_paused(paths: QueuePaths) -> dict[str, Any] | None:
    if not paths.pause_file.exists():
        return None
    data = _read_json(paths.pause_file, None)
    if isinstance(data, dict):
        return data
    return {"reason": "paused", "since": ""}


def is_held(paths: QueuePaths) -> dict[str, Any] | None:
    data = _read_json(paths.hold_file, None)
    return data if isinstance(data, dict) and data.get("reason") else None


def is_one_at_a_time(paths: QueuePaths) -> dict[str, Any] | None:
    if not paths.one_at_a_time_file.exists():
        return None
    data = _read_json(paths.one_at_a_time_file, None)
    if isinstance(data, dict):
        return data
    return {"reason": "one-at-a-time enabled"}


def active_timing_hold(paths: QueuePaths) -> dict[str, Any] | None:
    data = _read_json(paths.timing_hold_file, None)
    if not isinstance(data, dict):
        return None
    pid = data.get("pid")
    if isinstance(pid, int) and not _pid_alive(pid):
        try:
            paths.timing_hold_file.unlink()
        except OSError:
            pass
        return None
    return data


def load_order(paths: QueuePaths) -> list[str]:
    data = _read_json(paths.order_file, None)
    if isinstance(data, dict) and isinstance(data.get("order"), list):
        return [str(x).strip() for x in data["order"] if str(x).strip()]
    return []


def _class_can_share(cls: str, cfg: dict[str, Any], one_at_a_time: bool) -> bool:
    if one_at_a_time or cls in ALONE_CLASSES:
        return False
    c_cfg = (cfg.get("classes") or {}).get(cls) or {}
    return int(c_cfg.get("together") or 0) > 0


def sort_waiting_queue(
    queue: list[dict[str, Any]],
    order: list[str],
    now_ts: float,
) -> list[dict[str, Any]]:
    """Order waiting tickets: bumped first, starved exclusive/render next, stills ahead of renders, director order, FIFO."""
    order_idx = {who.lower(): i for i, who in enumerate(order)}

    def _key(t: dict[str, Any]) -> tuple[Any, ...]:
        created = float(t.get("created") or 0.0)
        waited = max(0.0, now_ts - created)
        cls = str(t.get("class") or "other")
        bumped = t.get("bumped")
        bump_rank = (0, float(bumped)) if isinstance(bumped, (int, float)) else (1, 0.0)
        patience = PATIENCE_SEC.get(cls)
        starved = 0 if (patience is not None and waited >= patience) else 1
        stills_rank = 0 if cls == "stills" else 1
        who_rank = order_idx.get(str(t.get("who") or "").lower(), len(order_idx) + 1)
        return (bump_rank, starved, stills_rank, who_rank, created, str(t.get("ticket") or ""))

    return sorted(queue, key=_key)


def plan_admission(
    queue: list[dict[str, Any]],
    running: list[dict[str, Any]],
    cfg: dict[str, Any],
    peaks: dict[str, Any],
    gates: dict[str, Any],
    *,
    order: list[str],
    paused_info: dict[str, Any] | None,
    hold_info: dict[str, Any] | None,
    one_mode: dict[str, Any] | None,
    last_admit_ts: float = 0.0,
    now_ts: float | None = None,
) -> dict[str, dict[str, Any]]:
    """Decide for each waiting ticket whether it can start now (`admit=True`) or why it waits."""
    t_now = time.time() if now_ts is None else float(now_ts)
    ordered = sort_waiting_queue(queue, order, t_now)
    decisions: dict[str, dict[str, Any]] = {}

    if paused_info is not None:
        why = f"paused: {paused_info.get('reason') or 'nothing new starts'}"
        return {str(t["ticket"]): {"admit": False, "shared": False, "reason": why} for t in ordered}
    if hold_info is not None:
        why = f"on hold: {hold_info.get('reason') or 'held'}"
        return {str(t["ticket"]): {"admit": False, "shared": False, "reason": why} for t in ordered}

    one_flag = one_mode is not None
    budget = cfg.get("budget") or {}
    ram_cap = float(budget.get("ram_gb", 32.0))
    gpu_cap = float(budget.get("gpu_gb", 24.0))
    cores_cap = float(budget.get("cores", 8.0))
    admit_gap_s = float((cfg.get("gates") or {}).get("admit_gap_s", 2.0))

    # Current usage across running tickets
    used_ram = 0.0
    used_gpu = 0.0
    used_cores = 0.0
    by_class_count: dict[str, int] = {}
    running_alone = False
    running_alone_name = ""
    for r in running:
        r_cls = str(r.get("class") or "other")
        by_class_count[r_cls] = by_class_count.get(r_cls, 0) + 1
        res = ticket_reservation(r, cfg, peaks)
        used_ram += res["ram_gb"]
        used_gpu += res["gpu_gb"]
        used_cores += res["cores"]
        if not bool(r.get("shared")) or r_cls in ALONE_CLASSES:
            running_alone = True
            running_alone_name = f"{r.get('who')}:{r.get('label')}"

    draining_for: str | None = None
    for idx, t in enumerate(ordered):
        tid = str(t["ticket"])
        cls = str(t.get("class") or "other")
        can_share = _class_can_share(cls, cfg, one_flag)
        empty = len(running) == 0

        g_prob = gate_problem(cfg, gates, empty_machine=empty)
        if g_prob is not None:
            decisions[tid] = {"admit": False, "shared": can_share, "reason": f"gate: {g_prob}"}
            continue

        if running_alone:
            decisions[tid] = {
                "admit": False,
                "shared": can_share,
                "reason": f"{running_alone_name} runs alone",
            }
            continue

        if draining_for is not None:
            decisions[tid] = {
                "admit": False,
                "shared": can_share,
                "reason": f"draining for {draining_for}",
            }
            continue

        # Exclusive / alone ticket (or class switched to together=0 / one-at-a-time)
        if not can_share:
            if empty:
                if idx == 0:
                    decisions[tid] = {"admit": True, "shared": False, "reason": ""}
                    draining_for = f"{t.get('who')}:{t.get('label')}"
                else:
                    decisions[tid] = {"admit": False, "shared": False, "reason": "waiting for turn"}
            else:
                decisions[tid] = {
                    "admit": False,
                    "shared": False,
                    "reason": "runs alone: waiting for active work to finish",
                }
                # If this exclusive ticket is head of the line (bumped, timing, or past patience), drain!
                if idx == 0:
                    draining_for = f"{t.get('who')}:{t.get('label')}"
            continue

        # Shared ticket admission checks
        c_cfg = (cfg.get("classes") or {}).get(cls) or {}
        cls_limit = int(c_cfg.get("together") or 0)
        if by_class_count.get(cls, 0) >= cls_limit:
            decisions[tid] = {
                "admit": False,
                "shared": True,
                "reason": f"{cls} limit ({cls_limit} at once already)",
            }
            continue

        if not empty and admit_gap_s > 0 and last_admit_ts > 0 and (t_now - last_admit_ts) < admit_gap_s:
            rem = max(0.1, admit_gap_s - (t_now - last_admit_ts))
            decisions[tid] = {
                "admit": False,
                "shared": True,
                "reason": f"spacing starts ({rem:.1f}s)",
            }
            continue

        res = ticket_reservation(t, cfg, peaks)
        if not empty:
            if used_ram + res["ram_gb"] > ram_cap + 1e-6:
                decisions[tid] = {
                    "admit": False,
                    "shared": True,
                    "reason": f"budget: RAM {used_ram + res['ram_gb']:.1f}/{ram_cap:.1f} GB",
                }
                continue
            if res["gpu_gb"] > 0 and used_gpu + res["gpu_gb"] > gpu_cap + 1e-6:
                decisions[tid] = {
                    "admit": False,
                    "shared": True,
                    "reason": f"budget: GPU {used_gpu + res['gpu_gb']:.1f}/{gpu_cap:.1f} GB",
                }
                continue
            if used_cores + res["cores"] > cores_cap + 1e-6:
                decisions[tid] = {
                    "admit": False,
                    "shared": True,
                    "reason": f"budget: cores {used_cores + res['cores']:.1f}/{cores_cap:.1f}",
                }
                continue

        # Admitted! Only admit one ticket per pass so start spacing and lock hand-off stay ordered.
        decisions[tid] = {"admit": True, "shared": True, "reason": ""}
        break

    # Any remaining tickets after the admitted one wait for the next pass
    for t in ordered:
        tid = str(t["ticket"])
        if tid not in decisions:
            decisions[tid] = {"admit": False, "shared": _class_can_share(str(t.get("class") or "other"), cfg, one_flag), "reason": "queued"}
    return decisions


# ---------------------------------------------------------------------------
# Child execution, nice lowering, and memory-ceiling watchdog
# ---------------------------------------------------------------------------


def _kill_process_group(pid: int, grace_s: float = 3.0) -> None:
    try:
        pgid = os.getpgid(pid)
    except OSError:
        pgid = pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return
    deadline = time.monotonic() + max(0.2, grace_s)
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return
        time.sleep(0.1)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _make_preexec(nice_level: int | None) -> Callable[[], None]:
    def _setup() -> None:
        os.setsid()
        if nice_level is not None:
            try:
                if os.getpriority(os.PRIO_PROCESS, 0) < nice_level:
                    os.setpriority(os.PRIO_PROCESS, 0, nice_level)
            except OSError:
                pass

    return _setup


def _run_monitored_child(
    command: list[str],
    *,
    running_file: Path,
    running_rec: dict[str, Any],
    max_gb: float,
    nice_level: int | None,
    est_min: float | None,
    timeout_min: float | None,
    sample_s: float,
    sample_fn: Callable[[int], dict[str, Any]] = sample_process_tree,
) -> tuple[int, dict[str, Any]]:
    """Run command in its own process group, monitoring tree memory & CPU until exit or ceiling."""
    t0 = time.time()
    proc = subprocess.Popen(command, preexec_fn=_make_preexec(nice_level))
    running_rec["child_pid"] = proc.pid
    running_rec["since"] = round(t0, 3)
    _write_json_atomic(running_file, running_rec, mode=0o600)

    peak_gb = 0.0
    cpu_samples: list[float] = []
    killed_reason: str | None = None
    forced_rc: int | None = None
    est_sec = (float(est_min) * 60.0) if (est_min is not None and est_min > 0) else None
    timeout_sec = (float(timeout_min) * 60.0) if (timeout_min is not None and timeout_min > 0) else None
    decl_mem = running_rec.get("mem_gb")
    decl_cores = running_rec.get("cores")

    prev_sigterm = signal.getsignal(signal.SIGTERM)
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _forward_signal(signum: int, _frame: Any) -> None:
        _kill_process_group(proc.pid, grace_s=1.0)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _forward_signal)
    signal.signal(signal.SIGINT, _forward_signal)

    try:
        next_sample = time.monotonic()
        while True:
            rc = proc.poll()
            if rc is not None:
                break
            now_m = time.monotonic()
            if now_m >= next_sample:
                next_sample = now_m + max(0.05, sample_s)
                snap = sample_fn(proc.pid)
                cur_gb = float(snap.get("mem_gb") or 0.0)
                cur_cores = float(snap.get("cores") or 0.0)
                if cur_gb > peak_gb:
                    peak_gb = cur_gb
                cpu_samples.append(cur_cores)
                elapsed = time.time() - t0

                # Escalate declared --mem-gb / --cores if actual usage significantly exceeds declaration
                if (
                    isinstance(decl_mem, (int, float))
                    and float(decl_mem) > 0
                    and not running_rec.get("mem_escalated")
                    and peak_gb > (1.5 * float(decl_mem) + 2.0)
                ):
                    running_rec["mem_escalated"] = True
                if (
                    isinstance(decl_cores, (int, float))
                    and float(decl_cores) > 0
                    and not running_rec.get("cores_escalated")
                    and len(cpu_samples) >= 2
                    and (sum(cpu_samples[-2:]) / 2.0) > (1.5 * float(decl_cores) + 0.5)
                ):
                    running_rec["cores_escalated"] = True

                running_rec["cur_gb"] = round(cur_gb, 2)
                running_rec["peak_gb"] = round(peak_gb, 2)
                running_rec["cores_avg"] = round(sum(cpu_samples) / len(cpu_samples), 2)
                if est_sec is not None and elapsed > (1.5 * est_sec):
                    running_rec["over_est"] = True
                _write_json_atomic(running_file, running_rec, mode=0o600)

                if max_gb > 0 and cur_gb > max_gb:
                    killed_reason = f"memory ceiling exceeded ({cur_gb:.2f} GB > {max_gb:.2f} GB limit)"
                    forced_rc = MEMORY_CEILING_EXIT
                    sys.stderr.write(f"[queue {_hms()}] STOPPED {running_rec['who']}:{running_rec['label']}: {killed_reason}\n")
                    sys.stderr.flush()
                    _kill_process_group(proc.pid, grace_s=3.0)
                    proc.wait(timeout=5.0)
                    break

                if timeout_sec is not None and elapsed > timeout_sec:
                    killed_reason = f"timeout exceeded ({elapsed / 60.0:.1f}m > {timeout_min:.1f}m)"
                    forced_rc = TIMEOUT_EXIT
                    sys.stderr.write(f"[queue {_hms()}] STOPPED {running_rec['who']}:{running_rec['label']}: {killed_reason}\n")
                    sys.stderr.flush()
                    _kill_process_group(proc.pid, grace_s=3.0)
                    proc.wait(timeout=5.0)
                    break
            time.sleep(min(0.1, max(0.02, sample_s / 4.0)))
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)
        if proc.poll() is None:
            _kill_process_group(proc.pid, grace_s=1.0)
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                pass

    took_s = round(max(0.0, time.time() - t0), 2)
    final_rc = forced_rc if forced_rc is not None else int(proc.returncode or 0)
    cores_avg = round(sum(cpu_samples) / len(cpu_samples), 2) if cpu_samples else 0.0
    stats = {
        "rc": final_rc,
        "took_s": took_s,
        "peak_gb": round(peak_gb, 3),
        "cores_avg": cores_avg,
        "killed_reason": killed_reason,
        "est_ratio": round((took_s / 60.0) / float(est_min), 2) if (est_min and est_min > 0) else None,
    }
    return final_rc, stats


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def _hms(ts: float | None = None) -> str:
    dt = datetime.now() if ts is None else datetime.fromtimestamp(float(ts))
    return dt.strftime("%H:%M:%S")


def _fmt_dur(seconds: float) -> str:
    sec = max(0, int(round(seconds)))
    if sec < 60:
        return f"{sec}s"
    m, s = divmod(sec, 60)
    if m < 60:
        return f"{m}m {s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h {m:02d}m"


def _make_ticket_id(who: str, label: str) -> str:
    safe_who = re.sub(r"[^A-Za-z0-9._-]+", "-", str(who).strip())[:24] or "job"
    safe_lbl = re.sub(r"[^A-Za-z0-9._-]+", "-", str(label).strip())[:32] or "work"
    return f"{int(time.time() * 1000)}-{os.getpid()}-{safe_who}-{safe_lbl}"


# ---------------------------------------------------------------------------
# Light lane (FIFO concurrent lane for quick checks)
# ---------------------------------------------------------------------------


def _run_light_lane(
    paths: QueuePaths,
    args: argparse.Namespace,
    command: list[str],
    *,
    sample_fn: Callable[[int], dict[str, Any]] = sample_process_tree,
) -> int:
    paths.ensure()
    cfg = load_config(paths)
    max_slots = max(1, int((cfg.get("budget") or {}).get("light_slots") or 4))
    max_gb = float(args.max_gb) if args.max_gb else float((cfg.get("budget") or {}).get("max_gb") or 16.0)
    poll_s = float(os.environ.get("GPU_QUEUE_POLL_S") or 0.4)
    sample_s = float(os.environ.get("GPU_QUEUE_SAMPLE_S") or DEFAULT_SAMPLE_SEC)

    tid = _make_ticket_id(args.who, args.label)
    line_file = paths.light_line_dir / f"{tid}.json"
    created = time.time()
    line_rec = {
        "ticket": tid,
        "who": args.who,
        "label": args.label,
        "pid": os.getpid(),
        "created": round(created, 3),
        "touched": round(created, 3),
        "kind": "light",
        "est": args.est,
        "command": command,
    }
    _write_json_atomic(line_file, line_rec, mode=0o600)

    slot_lock_fh = None
    slot_meta_file: Path | None = None
    try:
        announced = False
        while True:
            t_now = time.time()
            line_rec["touched"] = round(t_now, 3)
            _write_json_atomic(line_file, line_rec, mode=0o600)

            # Sweep dead / stale waiters in the FIFO light line
            waiters = _list_live_tickets(paths.light_line_dir, sweep_dead=True)
            active_waiters = [
                w
                for w in waiters
                if (t_now - float(w.get("touched") or w.get("created") or t_now)) <= DEFAULT_LIGHT_STALE_SEC
                or str(w.get("ticket")) == tid
            ]
            active_waiters.sort(key=lambda w: (float(w.get("created") or 0.0), str(w.get("ticket") or "")))
            my_pos = next((i for i, w in enumerate(active_waiters) if str(w.get("ticket")) == tid), 0)

            paused_info = is_paused(paths)
            timing_info = active_timing_hold(paths)
            if paused_info is None and timing_info is None and my_pos < max_slots:
                # Try acquiring a free slot lock non-blocking
                for slot_idx in range(max_slots):
                    lpath = paths.light_slots_dir / f"slot-{slot_idx}.lock"
                    fh = open(lpath, "a+")
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        slot_lock_fh = fh
                        slot_meta_file = paths.light_slots_dir / f"slot-{slot_idx}.json"
                        break
                    except BlockingIOError:
                        fh.close()
                if slot_lock_fh is not None:
                    break

            if not announced:
                why = (
                    f"paused ({paused_info.get('reason')})"
                    if paused_info
                    else (f"timing check active ({timing_info.get('who')}:{timing_info.get('label')})" if timing_info else f"light line #{my_pos + 1} (max {max_slots})")
                )
                sys.stderr.write(f"[queue {_hms()}] waiting in light lane: {args.who}:{args.label} — {why}\n")
                sys.stderr.flush()
                announced = True
            time.sleep(poll_s)

        # Remove from waiting line once slot is acquired
        try:
            line_file.unlink()
        except OSError:
            pass

        wait_s = round(max(0.0, time.time() - created), 2)
        run_rec = {
            "ticket": tid,
            "who": args.who,
            "label": args.label,
            "class": "light",
            "kind": "light",
            "pid": os.getpid(),
            "created": round(created, 3),
            "since": round(time.time(), 3),
            "est": args.est,
            "max_gb": max_gb,
            "command": command,
        }
        assert slot_meta_file is not None
        _write_json_atomic(slot_meta_file, run_rec, mode=0o600)
        _append_event(paths, "start", ticket=tid, who=args.who, label=args.label, cls="light", wait_s=wait_s, est_min=args.est)
        sys.stderr.write(f"[queue {_hms()}] started light {args.who}:{args.label} (waited {_fmt_dur(wait_s)}; nice {LIGHT_NICE})\n")
        sys.stderr.flush()

        rc, stats = _run_monitored_child(
            command,
            running_file=slot_meta_file,
            running_rec=run_rec,
            max_gb=max_gb,
            nice_level=LIGHT_NICE,
            est_min=args.est,
            timeout_min=args.timeout,
            sample_s=sample_s,
            sample_fn=sample_fn,
        )
        _append_event(
            paths,
            "memory-kill" if stats["killed_reason"] and rc == MEMORY_CEILING_EXIT else "end",
            ticket=tid,
            who=args.who,
            label=args.label,
            cls="light",
            rc=rc,
            took_s=stats["took_s"],
            est_min=args.est,
            est_ratio=stats["est_ratio"],
            peak_gb=stats["peak_gb"],
            cores_avg=stats["cores_avg"],
            killed_reason=stats["killed_reason"],
        )
        sys.stderr.write(
            f"[queue {_hms()}] released light {args.who}:{args.label} after {_fmt_dur(stats['took_s'])} "
            f"(exit {rc}; peak {stats['peak_gb']:.2f} GB)\n"
        )
        sys.stderr.flush()
        return rc
    finally:
        for fp in (line_file, slot_meta_file):
            if fp is not None:
                try:
                    fp.unlink()
                except OSError:
                    pass
        if slot_lock_fh is not None:
            try:
                fcntl.flock(slot_lock_fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                slot_lock_fh.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Heavy queue run
# ---------------------------------------------------------------------------


def _run_heavy_queue(
    paths: QueuePaths,
    args: argparse.Namespace,
    command: list[str],
    *,
    sample_fn: Callable[[int], dict[str, Any]] = sample_process_tree,
    gates_fn: Callable[[QueuePaths, dict[str, Any]], dict[str, Any]] | None = None,
) -> int:
    paths.ensure()
    cls = classify_command(command, given_class=args.cls, solo=args.solo, timing=args.timing)
    poll_s = float(os.environ.get("GPU_QUEUE_POLL_S") or DEFAULT_POLL_SEC)
    sample_s = float(os.environ.get("GPU_QUEUE_SAMPLE_S") or DEFAULT_SAMPLE_SEC)

    tid = _make_ticket_id(args.who, args.label)
    q_file = paths.queue_dir / f"{tid}.json"
    run_file = paths.running_dir / f"{tid}.json"
    created = time.time()

    ticket: dict[str, Any] = {
        "ticket": tid,
        "who": args.who,
        "label": args.label,
        "class": cls,
        "pid": os.getpid(),
        "created": round(created, 3),
        "est": args.est,
        "cores": args.cores,
        "mem_gb": args.mem_gb,
        "max_gb": args.max_gb,
        "command": command,
    }
    _write_json_atomic(q_file, ticket, mode=0o600)

    gpu_lock_fh = None
    wrote_timing_hold = False
    shared_admitted = False
    try:
        last_reason_printed = ""
        while True:
            t_now = time.time()
            with open(paths.admit_lock, "a+") as afh:
                fcntl.flock(afh.fileno(), fcntl.LOCK_EX)
                try:
                    cfg = load_config(paths)
                    peaks = load_peaks(paths)
                    gates = gates_fn(paths, cfg) if gates_fn is not None else read_health_gates(paths, cfg, now_ts=t_now)

                    # Auto-trip one-at-a-time if macOS memory pressure hits critical
                    if str(gates.get("pressure") or "").lower() == "critical" and not paths.one_at_a_time_file.exists():
                        _write_json_atomic(
                            paths.one_at_a_time_file,
                            {"reason": "memory pressure critical (auto)", "by": "gpu_queue", "since": datetime.now().strftime("%Y-%m-%d %H:%M:%S")},
                            mode=0o600,
                        )
                        _append_event(paths, "one-at-a-time-auto", reason="memory pressure critical")

                    queue = _list_live_tickets(paths.queue_dir, sweep_dead=True)
                    running = _list_live_tickets(paths.running_dir, sweep_dead=True)
                    admit_st = _read_json(paths.admit_state_file, {}) or {}
                    last_admit_ts = float(admit_st.get("last_admit_ts") or 0.0)

                    # Refresh our ticket from disk in case `bump` updated it
                    my_disk = next((x for x in queue if str(x.get("ticket")) == tid), None)
                    if my_disk is not None:
                        ticket = {k: v for k, v in my_disk.items() if k != "_file"}

                    decisions = plan_admission(
                        queue,
                        running,
                        cfg,
                        peaks,
                        gates,
                        order=load_order(paths),
                        paused_info=is_paused(paths),
                        hold_info=is_held(paths),
                        one_mode=is_one_at_a_time(paths),
                        last_admit_ts=last_admit_ts,
                        now_ts=t_now,
                    )
                    dec = decisions.get(tid) or {"admit": False, "shared": False, "reason": "queued"}

                    # Timing checks also pause light-lane starts while waiting at head
                    if cls == "timing" and (dec["admit"] or (queue and str(sort_waiting_queue(queue, load_order(paths), t_now)[0]["ticket"]) == tid)):
                        _write_json_atomic(
                            paths.timing_hold_file,
                            {"ticket": tid, "who": args.who, "label": args.label, "pid": os.getpid(), "since": round(t_now, 3)},
                            mode=0o600,
                        )
                        wrote_timing_hold = True

                    if dec["admit"]:
                        # If timing check, also wait for active light-lane jobs to finish
                        if cls == "timing":
                            light_active = _list_live_tickets(paths.light_slots_dir, sweep_dead=True)
                            if light_active:
                                dec = {"admit": False, "shared": False, "reason": f"waiting for {len(light_active)} light-lane job(s) to finish"}

                    if dec["admit"]:
                        shared_admitted = bool(dec["shared"])
                        lock_mode = (fcntl.LOCK_SH if shared_admitted else fcntl.LOCK_EX) | fcntl.LOCK_NB
                        gfh = open(paths.gpu_lock, "a+")
                        try:
                            fcntl.flock(gfh.fileno(), lock_mode)
                        except BlockingIOError:
                            gfh.close()
                            dec = {"admit": False, "shared": shared_admitted, "reason": "waiting for OS lock release"}
                        else:
                            gpu_lock_fh = gfh
                            max_gb = ticket_ceiling_gb(ticket, cfg)
                            run_rec = {
                                **ticket,
                                "shared": shared_admitted,
                                "max_gb": max_gb,
                                "since": round(t_now, 3),
                                "cur_gb": 0.0,
                                "peak_gb": 0.0,
                                "cores_avg": 0.0,
                            }
                            _write_json_atomic(run_file, run_rec, mode=0o600)
                            try:
                                q_file.unlink()
                            except OSError:
                                pass
                            _write_json_atomic(paths.admit_state_file, {"last_admit_ts": round(t_now, 3), "ticket": tid}, mode=0o600)
                            break
                finally:
                    fcntl.flock(afh.fileno(), fcntl.LOCK_UN)

            reason = str(dec.get("reason") or "waiting")
            if reason != last_reason_printed:
                sys.stderr.write(f"[queue {_hms()}] queued {args.who}:{args.label} ({cls}): {reason}\n")
                sys.stderr.flush()
                last_reason_printed = reason
            time.sleep(poll_s)

        # Admitted: run child outside admit_lock while holding gpu_lock_fh
        cfg = load_config(paths)
        c_cfg = (cfg.get("classes") or {}).get(cls) or {}
        nice_level: int | None = int(c_cfg.get("nice", GPU_SHARED_NICE)) if shared_admitted else None
        max_gb = float(run_rec["max_gb"])
        wait_s = round(max(0.0, time.time() - created), 2)
        mode_label = f"shared, nice {nice_level}" if shared_admitted else "alone"
        _append_event(
            paths,
            "start",
            ticket=tid,
            who=args.who,
            label=args.label,
            cls=cls,
            shared=shared_admitted,
            wait_s=wait_s,
            est_min=args.est,
            max_gb=max_gb,
        )
        sys.stderr.write(
            f"[queue {_hms()}] started {args.who}:{args.label} ({cls}, {mode_label}; waited {_fmt_dur(wait_s)}; max {max_gb:.1f} GB)\n"
        )
        sys.stderr.flush()

        rc, stats = _run_monitored_child(
            command,
            running_file=run_file,
            running_rec=run_rec,
            max_gb=max_gb,
            nice_level=nice_level,
            est_min=args.est,
            timeout_min=args.timeout,
            sample_s=sample_s,
            sample_fn=sample_fn,
        )

        # Record learned peak on clean exits (or memory-kill so future reservations know it was heavy)
        if stats["peak_gb"] > 0 and (rc == 0 or rc == MEMORY_CEILING_EXIT):
            with open(paths.admit_lock, "a+") as afh:
                fcntl.flock(afh.fileno(), fcntl.LOCK_EX)
                try:
                    record_peak(paths, cls, peak_gb=stats["peak_gb"], cores_avg=stats["cores_avg"])
                finally:
                    fcntl.flock(afh.fileno(), fcntl.LOCK_UN)

        _append_event(
            paths,
            "memory-kill" if (stats["killed_reason"] and rc == MEMORY_CEILING_EXIT) else "end",
            ticket=tid,
            who=args.who,
            label=args.label,
            cls=cls,
            shared=shared_admitted,
            rc=rc,
            took_s=stats["took_s"],
            est_min=args.est,
            est_ratio=stats["est_ratio"],
            peak_gb=stats["peak_gb"],
            cores_avg=stats["cores_avg"],
            killed_reason=stats["killed_reason"],
        )
        est_note = ""
        if args.est and stats["est_ratio"] is not None:
            est_note = f", est {args.est:g}m ({stats['est_ratio']:.1f}x)"
        sys.stderr.write(
            f"[queue {_hms()}] released {args.who}:{args.label} after {_fmt_dur(stats['took_s'])} "
            f"(exit {rc}; peak {stats['peak_gb']:.2f} GB{est_note})\n"
        )
        sys.stderr.flush()
        return rc
    finally:
        for fp in (q_file, run_file):
            try:
                fp.unlink()
            except OSError:
                pass
        if wrote_timing_hold:
            cur_th = _read_json(paths.timing_hold_file, None)
            if isinstance(cur_th, dict) and str(cur_th.get("ticket")) == tid:
                try:
                    paths.timing_hold_file.unlink()
                except OSError:
                    pass
        if gpu_lock_fh is not None:
            try:
                fcntl.flock(gpu_lock_fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                gpu_lock_fh.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------


def cmd_run(args: argparse.Namespace, paths: QueuePaths) -> int:
    command = list(args.command or [])
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        sys.stderr.write("Error: missing command after `--`.\n")
        return 2
    if args.est is not None and float(args.est) <= 0:
        sys.stderr.write("Error: --est must be a positive number of minutes.\n")
        return 2
    if args.max_gb is not None and float(args.max_gb) <= 0:
        sys.stderr.write("Error: --max-gb must be > 0.\n")
        return 2

    if args.detach:
        paths.ensure()
        log_path = (
            Path(args.log_path).expanduser().resolve()
            if args.log_path
            else (paths.detached_dir / f"{_make_ticket_id(args.who, args.label)}.log")
        )
        log_path.parent.mkdir(parents=True, exist_ok=True)
        child_argv = [sys.executable, str(Path(__file__).resolve()), "--state-dir", str(paths.root), "run"]
        child_argv += ["--who", args.who, "--label", args.label, "--kind", args.kind]
        if args.cls:
            child_argv += ["--class", args.cls]
        if args.solo:
            child_argv.append("--solo")
        if args.timing:
            child_argv.append("--timing")
        if args.est is not None:
            child_argv += ["--est", str(args.est)]
        if args.cores is not None:
            child_argv += ["--cores", str(args.cores)]
        if args.mem_gb is not None:
            child_argv += ["--mem-gb", str(args.mem_gb)]
        if args.max_gb is not None:
            child_argv += ["--max-gb", str(args.max_gb)]
        if args.timeout is not None:
            child_argv += ["--timeout", str(args.timeout)]
        child_argv += ["--", *command]
        with open(log_path, "ab") as lf:
            proc = subprocess.Popen(
                child_argv,
                stdin=subprocess.DEVNULL,
                stdout=lf,
                stderr=lf,
                start_new_session=True,
                close_fds=True,
            )
        print(f"detached {args.who}:{args.label} pid={proc.pid} log={log_path}")
        return 0

    if args.kind in ("light", "parallel"):
        return _run_light_lane(paths, args, command)
    return _run_heavy_queue(paths, args, command)


def build_status_snapshot(
    paths: QueuePaths,
    *,
    check_outside: bool = True,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Build structured status snapshot (used by both `status` and `status --json`)."""
    t_now = time.time() if now_ts is None else float(now_ts)
    paths.ensure()
    cfg = load_config(paths)
    peaks = load_peaks(paths)
    gates = read_health_gates(paths, cfg, now_ts=t_now)
    order = load_order(paths)
    paused_info = is_paused(paths)
    hold_info = is_held(paths)
    one_info = is_one_at_a_time(paths)
    timing_info = active_timing_hold(paths)

    queue = _list_live_tickets(paths.queue_dir, sweep_dead=True)
    running = _list_live_tickets(paths.running_dir, sweep_dead=True)
    light_running = _list_live_tickets(paths.light_slots_dir, sweep_dead=True)
    light_waiting = _list_live_tickets(paths.light_line_dir, sweep_dead=True)
    light_waiting.sort(key=lambda w: (float(w.get("created") or 0.0), str(w.get("ticket") or "")))

    admit_st = _read_json(paths.admit_state_file, {}) or {}
    decisions = plan_admission(
        queue,
        running,
        cfg,
        peaks,
        gates,
        order=order,
        paused_info=paused_info,
        hold_info=hold_info,
        one_mode=one_info,
        last_admit_ts=float(admit_st.get("last_admit_ts") or 0.0),
        now_ts=t_now,
    )
    ordered_q = sort_waiting_queue(queue, order, t_now)

    used_ram = 0.0
    used_gpu = 0.0
    used_cores = 0.0
    running_rows: list[dict[str, Any]] = []
    managed_pids: set[int] = set()
    for r in sorted(running, key=lambda x: float(x.get("since") or 0.0)):
        res = ticket_reservation(r, cfg, peaks)
        used_ram += res["ram_gb"]
        used_gpu += res["gpu_gb"]
        used_cores += res["cores"]
        if isinstance(r.get("pid"), int):
            managed_pids.add(int(r["pid"]))
        if isinstance(r.get("child_pid"), int):
            managed_pids.add(int(r["child_pid"]))
        elapsed = max(0.0, t_now - float(r.get("since") or t_now))
        running_rows.append(
            {
                "ticket": r.get("ticket"),
                "who": r.get("who"),
                "label": r.get("label"),
                "class": r.get("class"),
                "shared": bool(r.get("shared")),
                "elapsed_s": round(elapsed, 1),
                "elapsed": _fmt_dur(elapsed),
                "est_min": r.get("est"),
                "over_est": bool(r.get("over_est")),
                "cur_gb": r.get("cur_gb", 0.0),
                "peak_gb": r.get("peak_gb", 0.0),
                "max_gb": r.get("max_gb"),
                "cores_avg": r.get("cores_avg", 0.0),
            }
        )

    for lr in light_running:
        if isinstance(lr.get("pid"), int):
            managed_pids.add(int(lr["pid"]))
        if isinstance(lr.get("child_pid"), int):
            managed_pids.add(int(lr["child_pid"]))

    queue_rows: list[dict[str, Any]] = []
    for idx, q in enumerate(ordered_q, 1):
        tid = str(q.get("ticket") or "")
        waited = max(0.0, t_now - float(q.get("created") or t_now))
        dec = decisions.get(tid) or {}
        queue_rows.append(
            {
                "pos": idx,
                "ticket": tid,
                "who": q.get("who"),
                "label": q.get("label"),
                "class": q.get("class"),
                "est_min": q.get("est"),
                "waiting_s": round(waited, 1),
                "waiting": _fmt_dur(waited),
                "reason": str(dec.get("reason") or ""),
            }
        )

    light_rows = [
        {
            "ticket": lr.get("ticket"),
            "who": lr.get("who"),
            "label": lr.get("label"),
            "elapsed_s": round(max(0.0, t_now - float(lr.get("since") or t_now)), 1),
            "elapsed": _fmt_dur(max(0.0, t_now - float(lr.get("since") or t_now))),
            "peak_gb": lr.get("peak_gb", 0.0),
        }
        for lr in light_running
    ]
    light_wait_rows = [
        {
            "pos": idx,
            "ticket": lw.get("ticket"),
            "who": lw.get("who"),
            "label": lw.get("label"),
            "waiting": _fmt_dur(max(0.0, t_now - float(lw.get("created") or t_now))),
        }
        for idx, lw in enumerate(light_waiting, 1)
    ]

    warn_gb = float((cfg.get("budget") or {}).get("outside_warn_gb") or 8.0)
    outside = detect_outside_heavy(managed_pids, warn_gb=warn_gb) if check_outside else []
    warnings: list[str] = []
    for o in outside:
        warnings.append(f"OUTSIDE THE QUEUE: {o['comm']} (pid {o['pid']}, {o['mem_gb']} GB)")

    exclusive_holder = (
        running_rows[0]
        if (len(running_rows) == 1 and not running_rows[0]["shared"])
        else None
    )

    mode = "paused" if paused_info else ("hold" if hold_info else ("one-at-a-time" if one_info else "shared"))
    return {
        "updated": _hms(t_now),
        "mode": mode,
        "order": order,
        "paused": paused_info,
        "hold": hold_info,
        "one_at_a_time": one_info,
        "timing_hold": timing_info,
        "budget": cfg.get("budget") or {},
        "used": {
            "ram_gb": round(used_ram, 2),
            "gpu_gb": round(used_gpu, 2),
            "cores": round(used_cores, 2),
        },
        "gates": gates,
        "holder": exclusive_holder,
        "running": running_rows,
        "queue": queue_rows,
        "parallel": {
            "max": int((cfg.get("budget") or {}).get("light_slots") or 4),
            "running": light_rows,
            "waiting": light_wait_rows,
        },
        "outside_heavy": outside,
        "warnings": warnings,
    }


def format_status_text(snap: dict[str, Any]) -> str:
    """Format status text cleanly for humans AND Fleet Deck's `_parse_gpu_status` parser."""
    order = snap.get("order") or []
    order_str = " > ".join(order) if order else "unset"
    lines: list[str] = [f"GPU queue (order: {order_str}), {snap['updated']}"]

    gates = snap.get("gates") or {}
    budget = snap.get("budget") or {}
    used = snap.get("used") or {}
    free_s = f"{gates['free_pct']:.0f}%" if isinstance(gates.get("free_pct"), (int, float)) else "?"
    disk_s = f"{gates['disk_free_gb']:.0f} GB" if isinstance(gates.get("disk_free_gb"), (int, float)) else "?"
    lines.append(
        f"MODE     {snap['mode']} "
        f"(budget: {budget.get('ram_gb')} GB RAM, {budget.get('gpu_gb')} GB GPU, {budget.get('cores')} cores; "
        f"gates: pressure {gates.get('pressure', 'normal')}, free {free_s}, load {gates.get('load1', 0)}, disk {disk_s} free)"
    )

    if snap.get("paused"):
        p = snap["paused"]
        lines.append(f"ON HOLD since {p.get('since') or snap['updated']}: PAUSED — {p.get('reason') or 'paused'} (nothing new starts)")
    elif snap.get("hold"):
        h = snap["hold"]
        lines.append(f"ON HOLD since {h.get('since') or snap['updated']}: {h.get('reason')} (nothing new starts; running work finishes)")
    elif snap.get("one_at_a_time"):
        o = snap["one_at_a_time"]
        lines.append(f"ONE-AT-A-TIME: {o.get('reason') or 'active'} (shared classes run one at a time)")

    for w in snap.get("warnings") or []:
        lines.append(w)

    holder = snap.get("holder")
    running = snap.get("running") or []
    if not running:
        lines.append("HOLDS    nobody")
    elif holder is not None:
        est_s = f", est {holder['est_min']:g}m" if holder.get("est_min") else ""
        over_s = " OVER EST" if holder.get("over_est") else ""
        lines.append(
            f"HOLDS    {holder['who']}:{holder['label']} ({holder['class']}) for {holder['elapsed']}{est_s}{over_s}"
        )
    else:
        lines.append(
            f"RUNNING  ({len(running)} active; RAM {used.get('ram_gb', 0)}/{budget.get('ram_gb')} GB, "
            f"GPU {used.get('gpu_gb', 0)}/{budget.get('gpu_gb')} GB, cores {used.get('cores', 0)}/{budget.get('cores')})"
        )
        for r in running:
            est_s = f", est {r['est_min']:g}m" if r.get("est_min") else ""
            over_s = " OVER EST" if r.get("over_est") else ""
            pk_s = f" peak {r['peak_gb']:.1f} GB" if r.get("peak_gb") else ""
            lines.append(f"  {r['who']}:{r['label']} ({r['class']}) for {r['elapsed']}{est_s}{over_s}{pk_s}")

    par = snap.get("parallel") or {}
    par_run = par.get("running") or []
    par_wait = par.get("waiting") or []
    if par_run or par_wait:
        lines.append(f"PARALLEL LANE (light checks, max {par.get('max', 4)} at a time)")
        for lr in par_run:
            lines.append(f"  {lr['who']}:{lr['label']} for {lr['elapsed']}")
        if par_wait:
            lines.append("PARALLEL LINE")
            for lw in par_wait:
                lines.append(f"  {lw['pos']}. {lw['who']}:{lw['label']} waiting {lw['waiting']}")

    queue = snap.get("queue") or []
    if not queue:
        lines.append("queue empty")
    else:
        for q in queue:
            est_s = f", est {q['est_min']:g}m" if q.get("est_min") else ""
            why_s = f" — {q['reason']}" if q.get("reason") else ""
            lines.append(f"{q['pos']}. {q['who']}:{q['label']} ({q['class']}{est_s}) waiting {q['waiting']}{why_s}")

    return "\n".join(lines)


def cmd_status(args: argparse.Namespace, paths: QueuePaths) -> int:
    snap = build_status_snapshot(paths, check_outside=not getattr(args, "no_outside", False))
    if args.json:
        print(json.dumps(snap, indent=2, sort_keys=True))
    else:
        print(format_status_text(snap))
    return 0


def cmd_classes(_args: argparse.Namespace, paths: QueuePaths) -> int:
    paths.ensure()
    cfg = load_config(paths)
    peaks = load_peaks(paths)
    one_info = is_one_at_a_time(paths)
    print(
        f"Queue classes (mode: {'one-at-a-time' if one_info else 'shared'}; "
        f"budget: {cfg['budget']['ram_gb']} GB RAM, {cfg['budget']['gpu_gb']} GB GPU, "
        f"{cfg['budget']['cores']} cores, ceiling {cfg['budget']['max_gb']} GB):"
    )
    print(f"  {'CLASS':<11} {'TOGETHER':<10} {'RAM GB':<8} {'GPU GB':<8} {'CORES':<7} {'NICE':<6} {'MAX GB':<8} {'LEARNED P90'}")
    for cls in SHARED_CLASSES:
        c = cfg["classes"][cls]
        ram_hist = ((peaks.get("classes") or {}).get(cls) or {}).get("ram_gb") or []
        p90_s = f"{_p90(ram_hist):.1f} GB (n={len(ram_hist)})" if ram_hist else "—"
        tog_s = f"{c['together']}/{c['proven']}"
        print(
            f"  {cls:<11} {tog_s:<10} {c['ram_gb']:<8} {c['gpu_gb']:<8} "
            f"{c['cores']:<7} {c['nice']:<6} {c['max_gb']:<8} {p90_s}"
        )
    print("  Exclusive classes (always run alone): other, exclusive, timing")
    print(f"  Light lane (--kind light): up to {cfg['budget']['light_slots']} concurrent FIFO checks at nice {LIGHT_NICE}")
    for cls in SHARED_CLASSES:
        c = cfg["classes"][cls]
        tog = int(c.get("together") or 0)
        if tog > 1:
            cap = class_budget_capacity(cls, cfg, peaks)
            if tog > cap["max_fit"]:
                reasons, _flags = format_budget_limit_reason(cls, tog, cap)
                print(
                    f"  Note: {cls} is set to {tog}, but current budgets only fit {cap['max_fit']} at once "
                    f"(limited by {reasons})."
                )
    return 0


def cmd_together(args: argparse.Namespace, paths: QueuePaths) -> int:
    cls = str(args.cls).strip().lower()
    if cls not in SHARED_CLASSES:
        sys.stderr.write(f"Error: '{cls}' cannot be shared; choose from: {', '.join(SHARED_CLASSES)}\n")
        return 2
    n = int(args.n)
    if n < 0:
        sys.stderr.write("Error: count must be >= 0.\n")
        return 2
    paths.ensure()
    with open(paths.admit_lock, "a+") as afh:
        fcntl.flock(afh.fileno(), fcntl.LOCK_EX)
        try:
            cfg = load_config(paths)
            peaks = load_peaks(paths)
            c = cfg["classes"][cls]
            if args.proven is not None:
                if not args.proof:
                    sys.stderr.write("Error: --proven requires --proof describing the measured run.\n")
                    return 2
                c["proven"] = max(1, int(args.proven))
            if n > int(c["proven"]):
                sys.stderr.write(
                    f"Error: {cls} count {n} exceeds proven limit {c['proven']} "
                    f"(pass --proven {n} --proof \"...\" after measuring).\n"
                )
                return 2
            c["together"] = n
            save_config(paths, cfg)
            _append_event(paths, "together", cls=cls, n=n, proven=c["proven"], proof=args.proof or "")
        finally:
            fcntl.flock(afh.fileno(), fcntl.LOCK_UN)
    if n == 0:
        print(f"class {cls}: off (runs alone) (proven limit {c['proven']})")
        return 0
    cap = class_budget_capacity(cls, cfg, peaks)
    max_fit = int(cap["max_fit"])
    if n > max_fit:
        reasons, flags = format_budget_limit_reason(cls, n, cap)
        if max_fit == 1:
            effect = "jobs will still run one at a time"
        else:
            effect = f"at most {max_fit} will run side by side"
        hint = f" Raise the budget with `gpu_queue.py budget {flags}` to run {n} side by side." if flags else ""
        print(
            f"class {cls}: cap set to {n} (proven limit {c['proven']}), but current budgets only fit {max_fit} at once "
            f"— {effect} (limited by {reasons}).{hint}"
        )
        return 0
    print(f"class {cls}: up to {n} at once (proven limit {c['proven']})")
    return 0


def cmd_budget(args: argparse.Namespace, paths: QueuePaths) -> int:
    paths.ensure()
    with open(paths.admit_lock, "a+") as afh:
        fcntl.flock(afh.fileno(), fcntl.LOCK_EX)
        try:
            cfg = build_default_config() if args.reset else load_config(paths)
            b = cfg["budget"]
            if args.ram_gb is not None:
                b["ram_gb"] = float(args.ram_gb)
            if args.gpu_gb is not None:
                b["gpu_gb"] = float(args.gpu_gb)
            if args.cores is not None:
                b["cores"] = int(args.cores)
            if args.max_gb is not None:
                b["max_gb"] = float(args.max_gb)
                for c in cfg["classes"].values():
                    c["max_gb"] = float(args.max_gb)
            if args.light_slots is not None:
                b["light_slots"] = max(1, int(args.light_slots))
            save_config(paths, cfg)
        finally:
            fcntl.flock(afh.fileno(), fcntl.LOCK_UN)
    print(json.dumps(cfg["budget"], indent=2, sort_keys=True))
    return 0


def cmd_one_at_a_time(args: argparse.Namespace, paths: QueuePaths) -> int:
    paths.ensure()
    if args.off:
        try:
            paths.one_at_a_time_file.unlink()
        except FileNotFoundError:
            pass
        _append_event(paths, "one-at-a-time-off", by=args.by or "")
        print("one-at-a-time lifted; shared classes may run together again.")
        return 0
    reason = str(args.reason or "manual rollback").strip()
    _write_json_atomic(
        paths.one_at_a_time_file,
        {"reason": reason, "by": args.by or "", "since": datetime.now().strftime("%Y-%m-%d %H:%M:%S")},
        mode=0o600,
    )
    _append_event(paths, "one-at-a-time-on", reason=reason, by=args.by or "")
    print(f"one-at-a-time enabled ({reason}); running jobs finish, new jobs run alone.")
    return 0


def cmd_pause(args: argparse.Namespace, paths: QueuePaths) -> int:
    paths.ensure()
    if args.off:
        try:
            paths.pause_file.unlink()
        except FileNotFoundError:
            pass
        _append_event(paths, "pause-off", by=args.by or "")
        print("queue resumed.")
        return 0
    reason = str(args.reason or "manual pause").strip()
    _write_json_atomic(
        paths.pause_file,
        {"reason": reason, "by": args.by or "", "since": datetime.now().strftime("%Y-%m-%d %H:%M:%S")},
        mode=0o600,
    )
    _append_event(paths, "pause-on", reason=reason, by=args.by or "")
    print(f"queue paused ({reason}); nothing new starts until `pause --off`.")
    return 0


def cmd_hold(args: argparse.Namespace, paths: QueuePaths) -> int:
    paths.ensure()
    reason = str(args.reason).strip()
    _write_json_atomic(
        paths.hold_file,
        {"reason": reason, "since": datetime.now().strftime("%Y-%m-%d %H:%M:%S")},
        mode=0o600,
    )
    _append_event(paths, "hold", reason=reason)
    print(f"queue on hold ({reason}); running jobs finish, nothing new starts.")
    return 0


def cmd_unhold(_args: argparse.Namespace, paths: QueuePaths) -> int:
    try:
        paths.hold_file.unlink()
    except FileNotFoundError:
        pass
    _append_event(paths, "unhold")
    print("hold lifted.")
    return 0


def cmd_order(args: argparse.Namespace, paths: QueuePaths) -> int:
    paths.ensure()
    if args.clear:
        try:
            paths.order_file.unlink()
        except FileNotFoundError:
            pass
        _append_event(paths, "order-clear")
        print("session order cleared.")
        return 0
    if not args.who:
        cur = load_order(paths)
        print("order: " + (" > ".join(cur) if cur else "unset"))
        return 0
    clean = [str(w).strip() for w in args.who if str(w).strip()]
    _write_json_atomic(paths.order_file, {"order": clean, "updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}, mode=0o600)
    _append_event(paths, "order", order=clean)
    print("order set: " + " > ".join(clean))
    return 0


def cmd_bump(args: argparse.Namespace, paths: QueuePaths) -> int:
    paths.ensure()
    bumped_names: list[str] = []
    with open(paths.admit_lock, "a+") as afh:
        fcntl.flock(afh.fileno(), fcntl.LOCK_EX)
        try:
            queue = _list_live_tickets(paths.queue_dir, sweep_dead=True)
            base_ts = time.time()
            for idx, target in enumerate(args.targets):
                needle = str(target).strip().lower()
                for q in queue:
                    hay = f"{q.get('ticket', '')} {q.get('who', '')}:{q.get('label', '')}".lower()
                    if needle in hay:
                        f_path = Path(q["_file"])
                        rec = {k: v for k, v in q.items() if k != "_file"}
                        rec["bumped"] = round(base_ts + idx * 0.001, 4)
                        _write_json_atomic(f_path, rec, mode=0o600)
                        bumped_names.append(f"{rec.get('who')}:{rec.get('label')}")
        finally:
            fcntl.flock(afh.fileno(), fcntl.LOCK_UN)
    if not bumped_names:
        print("no matching waiting tickets found.")
        return 1
    _append_event(paths, "bump", tickets=bumped_names)
    print("bumped to head: " + ", ".join(bumped_names))
    return 0


def cmd_log(args: argparse.Namespace, paths: QueuePaths) -> int:
    events = read_recent_events(paths, limit=int(args.n or 20))
    if not events:
        print("(no queue events yet)")
        return 0
    for e in events:
        at = e.get("at") or ""
        ev = e.get("event") or ""
        who_lbl = f"{e['who']}:{e['label']}" if e.get("who") else ""
        parts = [p for p in (at, ev, who_lbl) if p]
        if e.get("cls"):
            parts.append(f"({e['cls']})")
        if e.get("rc") is not None:
            parts.append(f"rc={e['rc']}")
        if e.get("took_s") is not None:
            parts.append(f"took={_fmt_dur(float(e['took_s']))}")
        if e.get("est_min") is not None:
            est_s = f"est={e['est_min']:g}m"
            if e.get("est_ratio") is not None:
                est_s += f" ({e['est_ratio']:.1f}x)"
            parts.append(est_s)
        if e.get("peak_gb") is not None:
            parts.append(f"peak={float(e['peak_gb']):.2f}GB")
        if e.get("reason") or e.get("killed_reason"):
            parts.append(f"— {e.get('killed_reason') or e.get('reason')}")
        print(" ".join(parts))
    return 0


def _target_matches(item: dict[str, Any], target: str, who_filter: str | None) -> bool:
    if who_filter and str(item.get("who") or "") != who_filter:
        return False
    if str(item.get("ticket") or "") == target:
        return True
    if ":" in target:
        w, _, lbl = target.partition(":")
        return str(item.get("who") or "") == w and str(item.get("label") or "") == lbl
    return str(item.get("label") or "") == target


def cmd_wait(args: argparse.Namespace, paths: QueuePaths) -> int:
    paths.ensure()
    targets = list(args.targets)
    who_filter = args.who
    poll_s = max(0.1, float(args.poll))
    grace_s = max(0.2, float(args.grace))
    timeout_s = float(args.timeout) if args.timeout is not None else None
    t0 = time.time()
    seen_live: dict[str, bool] = {}
    missing_since: dict[str, float] = {}
    done: dict[str, dict[str, Any]] = {}

    while len(done) < len(targets):
        t_now = time.time()
        running = _list_live_tickets(paths.running_dir, sweep_dead=True) + _list_live_tickets(paths.light_slots_dir, sweep_dead=True)
        waiting = _list_live_tickets(paths.queue_dir, sweep_dead=True) + _list_live_tickets(paths.light_line_dir, sweep_dead=True)
        tail = [e for e in read_recent_events(paths, limit=200) if e.get("event") in ("end", "memory-kill")]

        for want in targets:
            if want in done:
                continue
            if any(_target_matches(x, want, who_filter) for x in running + waiting):
                seen_live[want] = True
                missing_since.pop(want, None)
                continue
            matches = [e for e in reversed(tail) if _target_matches(e, want, who_filter)]
            if matches:
                ev = matches[0]
                if not seen_live.get(want) and float(ev.get("t") or 0.0) < t0 - 5.0 and (t_now - t0) < min(grace_s, 1.0):
                    continue
                done[want] = ev
                continue
            ms = missing_since.setdefault(want, t_now)
            if t_now - ms >= grace_s:
                done[want] = {"who": who_filter or "", "label": want, "rc": 2, "note": "not found"}

        if len(done) >= len(targets):
            break
        if not args.wait_all and any(int(d.get("rc") or 0) != 0 for d in done.values()):
            break
        if timeout_s is not None and (t_now - t0) >= timeout_s:
            for want in targets:
                if want not in done:
                    print(f"[queue {_hms()}] timeout waiting for {want}")
            return TIMEOUT_EXIT
        time.sleep(poll_s)

    exit_rc = 0
    for want in targets:
        d = done.get(want)
        if not d:
            continue
        rc = int(d.get("rc") or 0)
        if exit_rc == 0 and rc != 0:
            exit_rc = rc
        if d.get("note"):
            print(f"[queue {_hms()}] wait {want}: {d['note']}")
        else:
            print(
                f"[queue {_hms()}] done {d.get('who')}:{d.get('label')} rc={rc} "
                f"took={_fmt_dur(float(d.get('took_s') or 0.0))} peak={float(d.get('peak_gb') or 0.0):.2f}GB"
            )
    return exit_rc


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gpu_queue.py",
        description="Generic stdlib GPU/render & heavy-work queue for macOS agent fleets.",
    )
    p.add_argument("--state-dir", default=None, help="Queue state directory (default: $GPU_QUEUE_STATE or ~/.ip-fleet/queue)")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="Queue and run a heavy job or light check")
    r.add_argument("--who", default=os.environ.get("FLEET_SESSION_NAME") or "", help="Session or worker name")
    r.add_argument("--label", required=True, help="Short job label (e.g. build-frames)")
    r.add_argument("--kind", choices=["heavy", "light", "parallel"], default="heavy", help="heavy (default) or light/parallel lane")
    r.add_argument("--class", dest="cls", choices=list(ALL_CLASSES), default=None, help="Workload class (auto-detected if omitted)")
    r.add_argument("--solo", action="store_true", help="Run alone (nothing beside it)")
    r.add_argument("--timing", action="store_true", help="Benchmark/perf run: runs alone and pauses light-lane starts")
    r.add_argument("--est", type=float, default=None, help="Honest estimated duration in minutes")
    r.add_argument("--cores", type=float, default=None, help="Declared CPU cores for cpu/cpu-heavy jobs")
    r.add_argument("--mem-gb", dest="mem_gb", type=float, default=None, help="Declared expected peak memory in GB")
    r.add_argument("--max-gb", dest="max_gb", type=float, default=None, help="Hard per-job memory ceiling in GB (stops job with exit 123)")
    r.add_argument("--timeout", type=float, default=None, help="Optional hard timeout in minutes (exit 124)")
    r.add_argument("--detach", action="store_true", help="Launch detached in the background and exit 0")
    r.add_argument("--log", dest="log_path", default=None, help="Output file path when using --detach")
    r.add_argument("command", nargs=argparse.REMAINDER, help="Command after `--`")
    r.set_defaults(fn=cmd_run)

    s = sub.add_parser("status", help="Show active jobs, queue order, health gates, and warnings")
    s.add_argument("--json", action="store_true", help="Emit JSON for scripts or Fleet Deck")
    s.add_argument("--no-outside", action="store_true", help="Skip outside-the-queue heavy process scan")
    s.set_defaults(fn=cmd_status)

    cl = sub.add_parser("classes", help="Show every class's concurrency switch, reservations, and learned peaks")
    cl.set_defaults(fn=cmd_classes)

    tg = sub.add_parser("together", help="Enable or disable shared concurrency for a class")
    tg.add_argument("cls", metavar="class", help=f"One of: {', '.join(SHARED_CLASSES)}")
    tg.add_argument("n", type=int, help="Max concurrent jobs of this class (0 = run alone)")
    tg.add_argument("--proven", type=int, default=None, help="Raise the proven cap (requires --proof)")
    tg.add_argument("--proof", default=None, help="Note or path describing the measured test run")
    tg.set_defaults(fn=cmd_together)

    bg = sub.add_parser("budget", help="Inspect or adjust machine-wide RAM/GPU/core/ceiling budgets")
    bg.add_argument("--ram-gb", type=float, default=None)
    bg.add_argument("--gpu-gb", type=float, default=None)
    bg.add_argument("--cores", type=int, default=None)
    bg.add_argument("--max-gb", type=float, default=None)
    bg.add_argument("--light-slots", type=int, default=None)
    bg.add_argument("--reset", action="store_true", help="Reset budgets to auto-detected machine defaults")
    bg.set_defaults(fn=cmd_budget)

    oa = sub.add_parser("one-at-a-time", help="One-command rollback: run every new heavy job alone")
    oa.add_argument("reason", nargs="?", default=None)
    oa.add_argument("--off", action="store_true", help="Lift one-at-a-time mode")
    oa.add_argument("--by", default=None)
    oa.set_defaults(fn=cmd_one_at_a_time)

    pz = sub.add_parser("pause", help="Stop all new heavy and light starts (running jobs finish)")
    pz.add_argument("reason", nargs="?", default=None)
    pz.add_argument("--off", action="store_true", help="Resume starts")
    pz.add_argument("--by", default=None)
    pz.set_defaults(fn=cmd_pause)

    hd = sub.add_parser("hold", help="Hold new heavy starts with a reason")
    hd.add_argument("reason")
    hd.set_defaults(fn=cmd_hold)

    uh = sub.add_parser("unhold", help="Lift an active hold")
    uh.set_defaults(fn=cmd_unhold)

    od = sub.add_parser("order", help="Show, set, or clear session priority order")
    od.add_argument("who", nargs="*", help="Session names in priority order (first goes first)")
    od.add_argument("--clear", action="store_true")
    od.set_defaults(fn=cmd_order)

    bp = sub.add_parser("bump", help="Move waiting ticket(s) to the head of the queue")
    bp.add_argument("targets", nargs="+", help="Ticket ID, label, or who:label substring")
    bp.set_defaults(fn=cmd_bump)

    lg = sub.add_parser("log", help="Show the most recent queue events")
    lg.add_argument("n", nargs="?", type=int, default=20)
    lg.set_defaults(fn=cmd_log)

    wt = sub.add_parser("wait", help="Wait for detached or queued ticket(s) to finish")
    wt.add_argument("targets", nargs="+", help="Ticket ID, label, or who:label")
    wt.add_argument("--who", default=None, help="Match labels only for this session")
    wt.add_argument("--all", dest="wait_all", action="store_true", help="Wait for all targets even after a failure")
    wt.add_argument("--timeout", type=float, default=None, help="Timeout in seconds (exit 124)")
    wt.add_argument("--poll", type=float, default=0.5)
    wt.add_argument("--grace", type=float, default=2.0)
    wt.set_defaults(fn=cmd_wait)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "run" and not str(args.who or "").strip():
        parser.error("--who is required (or set FLEET_SESSION_NAME)")
    paths = QueuePaths(resolve_state_dir(args.state_dir))
    return int(args.fn(args, paths))


if __name__ == "__main__":
    raise SystemExit(main())
