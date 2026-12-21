"""Tests for the generic stdlib GPU/render queue (`tools/queue/gpu_queue.py`) and root `SETUP.md`."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

import tests._bootstrap  # noqa: F401
from fleetd import projects, usage
from fleetd.backend import FleetBackend
from fleetd.browser_tap import TAP_PORT

REPO_ROOT = Path(__file__).resolve().parent.parent
QUEUE_SCRIPT = REPO_ROOT / "tools" / "queue" / "gpu_queue.py"
QUEUE_README = REPO_ROOT / "tools" / "queue" / "README.md"
SETUP_MD = REPO_ROOT / "SETUP.md"
BIN_FLEET = REPO_ROOT / "bin" / "fleet"
INSTALL_SH = REPO_ROOT / "install.sh"


def _load_queue_module():
    spec = importlib.util.spec_from_file_location("fleet_gpu_queue", str(QUEUE_SCRIPT))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fleet_gpu_queue"] = mod
    spec.loader.exec_module(mod)
    return mod


gq = _load_queue_module()


class TestGpuQueueAndSetup(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-queue-test-")
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "queue-state"
        self.paths = gq.QueuePaths(self.state_dir)
        self.paths.ensure()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, *args: str, env_extra: dict[str, str] | None = None, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["GPU_QUEUE_STATE"] = str(self.state_dir)
        env["GPU_QUEUE_POLL_S"] = "0.08"
        env["GPU_QUEUE_SAMPLE_S"] = "0.1"
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(QUEUE_SCRIPT), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )

    def _spawn_cli(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.Popen[str]:
        env = dict(os.environ)
        env["GPU_QUEUE_STATE"] = str(self.state_dir)
        env["GPU_QUEUE_POLL_S"] = "0.08"
        env["GPU_QUEUE_SAMPLE_S"] = "0.1"
        if env_extra:
            env.update(env_extra)
        return subprocess.Popen(
            [sys.executable, str(QUEUE_SCRIPT), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

    def _pin_profile(
        self,
        total_ram_gb: float = 16.0,
        total_cores: int = 8,
        *,
        relax_gates: bool = False,
    ) -> dict[str, Any]:
        """Write a deterministic machine-profile config so tests never depend on host cores/RAM."""
        cfg = gq.build_default_config(gq.profile_for_machine(total_ram_gb, total_cores))
        if relax_gates:
            cfg["gates"]["admit_gap_s"] = 0.0
            cfg["gates"]["load1"] = 9999.0
            cfg["gates"]["free_pct"] = 0.0
            cfg["gates"]["disk_free_gb"] = 0.0
        gq.save_config(self.paths, cfg)
        return cfg

    def test_01_auto_sizing_and_command_classification(self) -> None:
        small = gq.build_default_config(gq.profile_for_machine(16.0, 8))
        for gpu_cls in ("stills", "render", "blender", "whisper", "llm"):
            self.assertEqual(small["classes"][gpu_cls]["together"], 0, f"{gpu_cls} must start exclusive (0)")
        self.assertEqual(small["classes"]["cpu"]["together"], 2)
        self.assertEqual(small["classes"]["cpu"]["gpu_gb"], 0.0)
        self.assertEqual(small["classes"]["cpu"]["nice"], gq.CPU_NICE)

        # Across every Mac tier — from 2/4-core VMs and older Intel Macs up to a 32-core Studio —
        # every shareable class's `proven` slots must fit inside default RAM, GPU, and core budgets
        # and `plan_admission` must actually admit up to `proven` concurrent jobs.
        good_gates = {"pressure": "normal", "free_pct": 60.0, "load1": 1.0, "disk_free_gb": 100.0}
        for total_ram, total_cores in (
            (4.0, 2),
            (8.0, 4),
            (16.0, 6),
            (16.0, 8),
            (24.0, 10),
            (32.0, 12),
            (64.0, 16),
            (128.0, 24),
            (256.0, 32),
        ):
            cfg_prof = gq.build_default_config(gq.profile_for_machine(total_ram, total_cores))
            cfg_prof["gates"]["admit_gap_s"] = 0.0
            b = cfg_prof["budget"]
            label = f"{total_cores}-core/{total_ram:g}GB"
            for cls_name in gq.SHARED_CLASSES:
                c = cfg_prof["classes"][cls_name]
                prov = int(c["proven"])
                self.assertGreaterEqual(prov, 2, f"{label} {cls_name} should allow >=2 proven slots")
                self.assertLessEqual(
                    c["cores"] * prov,
                    b["cores"],
                    f"{label} {cls_name}: {prov}x{c['cores']} cores exceeds core_budget={b['cores']}",
                )
                self.assertLessEqual(
                    c["ram_gb"] * prov,
                    b["ram_gb"] + 1e-6,
                    f"{label} {cls_name}: {prov}x{c['ram_gb']} GB exceeds ram_budget={b['ram_gb']}",
                )
                self.assertLessEqual(
                    c["gpu_gb"] * prov,
                    b["gpu_gb"] + 1e-6,
                    f"{label} {cls_name}: {prov}x{c['gpu_gb']} GB exceeds gpu_budget={b['gpu_gb']}",
                )
                cap = gq.class_budget_capacity(cls_name, cfg_prof)
                self.assertGreaterEqual(
                    cap["max_fit"],
                    prov,
                    f"{label} {cls_name}: max_fit={cap['max_fit']} < proven={prov}",
                )
                # Verify `plan_admission` actually admits the `proven`-th concurrent ticket
                cfg_test = json.loads(json.dumps(cfg_prof))
                cfg_test["classes"][cls_name]["together"] = prov
                running = [
                    {"ticket": f"r{i}", "who": f"w{i}", "label": f"l{i}", "class": cls_name, "shared": True}
                    for i in range(prov - 1)
                ]
                dec = gq.plan_admission(
                    [{"ticket": "q_last", "who": "w_last", "label": "last", "class": cls_name, "created": 100.0}],
                    running,
                    cfg_test,
                    {"classes": {}},
                    good_gates,
                    order=[],
                    paused_info=None,
                    hold_info=None,
                    one_mode=None,
                    now_ts=101.0,
                )
                self.assertTrue(
                    dec["q_last"]["admit"],
                    f"{label} {cls_name} failed to admit slot {prov}/{prov}: {dec['q_last']}",
                )

        self.assertEqual(gq.classify_command(["blender", "-b", "scene.blend", "-f", "1"]), "blender")
        self.assertEqual(gq.classify_command(["ffmpeg", "-i", "in.mov", "out.mp4"]), "render")
        self.assertEqual(gq.classify_command(["npx", "remotion", "still", "Comp"]), "stills")
        self.assertEqual(gq.classify_command(["whisper", "audio.wav"]), "whisper")
        self.assertEqual(gq.classify_command(["ollama", "run", "demo-model"]), "llm")
        self.assertEqual(gq.classify_command(["pytest", "-q"]), "cpu")
        self.assertEqual(gq.classify_command(["python3", "custom_script.py"]), "other")
        self.assertEqual(gq.classify_command(["blender", "-b", "x.blend"], solo=True), "exclusive")
        self.assertEqual(gq.classify_command(["pytest"], timing=True), "timing")
        self.assertEqual(gq.classify_command(["python3", "x.py"], given_class="cpu-heavy"), "cpu-heavy")
        with self.assertRaises(ValueError):
            gq.classify_command(["echo", "hi"], given_class="not-a-class")

    def test_02_exclusive_mutual_exclusion_and_honest_estimates(self) -> None:
        """Two default-exclusive `render` jobs never overlap; both exit 0 and record actual vs --est in log."""
        self._pin_profile(16.0, 8, relax_gates=True)
        trace = self.root / "exclusive-trace.jsonl"
        worker_py = (
            "import json, sys, time; "
            "p, tag, dur = sys.argv[1], sys.argv[2], float(sys.argv[3]); "
            "t0 = time.time(); time.sleep(dur); t1 = time.time(); "
            "open(p, 'a').write(json.dumps({'tag': tag, 't0': t0, 't1': t1}) + '\\n')"
        )
        p1 = self._spawn_cli("run", "--who", "builder-a", "--label", "clip-1", "--class", "render", "--est", "1", "--", sys.executable, "-c", worker_py, str(trace), "j1", "0.35")
        time.sleep(0.1)
        p2 = self._spawn_cli("run", "--who", "builder-b", "--label", "clip-2", "--class", "render", "--est", "2", "--", sys.executable, "-c", worker_py, str(trace), "j2", "0.25")
        o1, e1 = p1.communicate(timeout=20.0)
        o2, e2 = p2.communicate(timeout=20.0)
        self.assertEqual(p1.returncode, 0, f"p1 failed:\n{o1}\n{e1}")
        self.assertEqual(p2.returncode, 0, f"p2 failed:\n{o2}\n{e2}")

        rows = [json.loads(ln) for ln in trace.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 2, rows)
        rows.sort(key=lambda r: r["t0"])
        self.assertGreaterEqual(rows[1]["t0"], rows[0]["t1"] - 0.03, f"Exclusive jobs overlapped: {rows}")

        events = gq.read_recent_events(self.paths, limit=20)
        ends = [e for e in events if e.get("event") == "end"]
        self.assertEqual(len(ends), 2, ends)
        for ev in ends:
            self.assertEqual(ev["rc"], 0)
            self.assertIn(ev["est_min"], (1.0, 2.0))
            self.assertIsNotNone(ev["est_ratio"])

        log_r = self._run_cli("log", "10")
        self.assertEqual(log_r.returncode, 0, log_r.stderr)
        self.assertIn("builder-a:clip-1", log_r.stdout)
        self.assertIn("est=1m", log_r.stdout)

    def test_03_shared_classes_together_limits_and_one_at_a_time_rollback(self) -> None:
        """Switching `together stills 2` lets two stills overlap; `one-at-a-time` rolls back to strictly serial."""
        # Pin a fixed 8-core / 16 GB profile so this test never depends on the host's core count or load.
        self._pin_profile(16.0, 8, relax_gates=True)

        # Raising past proven limit fails without --proven + --proof
        bad = self._run_cli("together", "stills", "99")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("exceeds proven limit", bad.stderr)

        # Updating proven limit with --proof succeeds and states the truth when 2 fits inside budget
        ok_prov = self._run_cli("together", "stills", "2", "--proven", "5", "--proof", "measured 2x stills cleanly")
        self.assertEqual(ok_prov.returncode, 0, ok_prov.stderr)
        self.assertIn("up to 2 at once", ok_prov.stdout)

        trace_par = self.root / "shared-trace.jsonl"
        worker_py = (
            "import json, sys, time; "
            "p, tag, dur = sys.argv[1], sys.argv[2], float(sys.argv[3]); "
            "t0 = time.time(); time.sleep(dur); t1 = time.time(); "
            "open(p, 'a').write(json.dumps({'tag': tag, 't0': t0, 't1': t1}) + '\\n')"
        )
        p1 = self._spawn_cli("run", "--who", "s1", "--label", "st-1", "--class", "stills", "--est", "1", "--", sys.executable, "-c", worker_py, str(trace_par), "a", "0.65")
        p2 = self._spawn_cli("run", "--who", "s2", "--label", "st-2", "--class", "stills", "--est", "1", "--", sys.executable, "-c", worker_py, str(trace_par), "b", "0.65")
        o1, e1 = p1.communicate(timeout=20.0)
        o2, e2 = p2.communicate(timeout=20.0)
        self.assertEqual(p1.returncode, 0, f"{o1}\n{e1}")
        self.assertEqual(p2.returncode, 0, f"{o2}\n{e2}")
        rows = [json.loads(ln) for ln in trace_par.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 2)
        rows.sort(key=lambda r: r["t0"])
        self.assertLess(rows[1]["t0"], rows[0]["t1"], f"Shared stills=2 should have overlapped: {rows}")

        # One-command rollback: `one-at-a-time` serializes them again!
        oa_on = self._run_cli("one-at-a-time", "test rollback")
        self.assertEqual(oa_on.returncode, 0, oa_on.stderr)
        trace_ser = self.root / "serial-trace.jsonl"
        p3 = self._spawn_cli("run", "--who", "s1", "--label", "st-3", "--class", "stills", "--est", "1", "--", sys.executable, "-c", worker_py, str(trace_ser), "c", "0.35")
        time.sleep(0.08)
        p4 = self._spawn_cli("run", "--who", "s2", "--label", "st-4", "--class", "stills", "--est", "1", "--", sys.executable, "-c", worker_py, str(trace_ser), "d", "0.25")
        o3, e3 = p3.communicate(timeout=20.0)
        o4, e4 = p4.communicate(timeout=20.0)
        self.assertEqual(p3.returncode, 0, f"{o3}\n{e3}")
        self.assertEqual(p4.returncode, 0, f"{o4}\n{e4}")
        rows_ser = [json.loads(ln) for ln in trace_ser.read_text(encoding="utf-8").splitlines() if ln.strip()]
        rows_ser.sort(key=lambda r: r["t0"])
        self.assertGreaterEqual(rows_ser[1]["t0"], rows_ser[0]["t1"] - 0.03, f"one-at-a-time allowed overlap: {rows_ser}")

        oa_off = self._run_cli("one-at-a-time", "--off")
        self.assertEqual(oa_off.returncode, 0, oa_off.stderr)
        self.assertIsNone(gq.is_one_at_a_time(self.paths))

    def test_04_budget_health_gates_order_bump_and_starvation_planner(self) -> None:
        """Admission planner enforces budgets, critical/disk/load gates, pause/hold, order, bump, and starvation drain."""
        cfg = gq.build_default_config(
            {
                "total_ram_gb": 32.0,
                "total_cores": 10,
                "ram_budget_gb": 16.0,
                "gpu_budget_gb": 12.0,
                "core_budget": 8,
                "max_gb": 12.0,
                "light_slots": 4,
                "load1_cap": 15.0,
                "outside_warn_gb": 8.0,
            }
        )
        cfg["classes"]["stills"]["together"] = 3
        cfg["classes"]["stills"]["ram_gb"] = 10.0
        cfg["classes"]["stills"]["gpu_gb"] = 8.0
        cfg["classes"]["stills"]["cores"] = 2
        cfg["classes"]["cpu"]["together"] = 3
        cfg["classes"]["cpu"]["ram_gb"] = 4.0
        cfg["classes"]["cpu"]["cores"] = 2
        cfg["gates"]["admit_gap_s"] = 0.0

        good_gates = {"pressure": "normal", "free_pct": 60.0, "load1": 2.0, "disk_free_gb": 100.0}
        t0 = 1_800_000_000.0

        # 1. RAM budget blocks 2nd 10 GB stills job (10+10 > 16), while 4 GB CPU job (10+4 <= 16, gpu 0) fits!
        running = [{"ticket": "r1", "who": "w1", "label": "s1", "class": "stills", "shared": True}]
        waiting = [
            {"ticket": "q1", "who": "w2", "label": "s2", "class": "stills", "created": t0},
            {"ticket": "q2", "who": "w3", "label": "c1", "class": "cpu", "created": t0 + 1.0},
        ]
        dec = gq.plan_admission(waiting, running, cfg, {"classes": {}}, good_gates, order=[], paused_info=None, hold_info=None, one_mode=None, now_ts=t0 + 2.0)
        self.assertFalse(dec["q1"]["admit"])
        self.assertIn("RAM", dec["q1"]["reason"])
        self.assertTrue(dec["q2"]["admit"], dec)

        # 2. Critical memory pressure blocks EVEN on an empty machine
        crit_gates = {"pressure": "critical", "free_pct": 10.0, "load1": 2.0, "disk_free_gb": 100.0}
        dec_crit = gq.plan_admission([waiting[0]], [], cfg, {"classes": {}}, crit_gates, order=[], paused_info=None, hold_info=None, one_mode=None, now_ts=t0 + 2.0)
        self.assertFalse(dec_crit["q1"]["admit"])
        self.assertIn("critical", dec_crit["q1"]["reason"])

        # 3. Disk below floor blocks EVEN on an empty machine
        low_disk = {"pressure": "normal", "free_pct": 60.0, "load1": 2.0, "disk_free_gb": 3.0}
        dec_disk = gq.plan_admission([waiting[0]], [], cfg, {"classes": {}}, low_disk, order=[], paused_info=None, hold_info=None, one_mode=None, now_ts=t0 + 2.0)
        self.assertFalse(dec_disk["q1"]["admit"])
        self.assertIn("disk", dec_disk["q1"]["reason"])

        # 4. High load blocks a 2nd job, but first job on an empty queue still runs (no deadlock)
        high_load = {"pressure": "normal", "free_pct": 60.0, "load1": 25.0, "disk_free_gb": 100.0}
        dec_hl_busy = gq.plan_admission([waiting[1]], running, cfg, {"classes": {}}, high_load, order=[], paused_info=None, hold_info=None, one_mode=None, now_ts=t0 + 2.0)
        self.assertFalse(dec_hl_busy["q2"]["admit"])
        self.assertIn("load", dec_hl_busy["q2"]["reason"])
        dec_hl_empty = gq.plan_admission([waiting[1]], [], cfg, {"classes": {}}, high_load, order=[], paused_info=None, hold_info=None, one_mode=None, now_ts=t0 + 2.0)
        self.assertTrue(dec_hl_empty["q2"]["admit"])

        # 5. Pause & Hold block all starts
        dec_p = gq.plan_admission([waiting[0]], [], cfg, {"classes": {}}, good_gates, order=[], paused_info={"reason": "maint"}, hold_info=None, one_mode=None, now_ts=t0 + 2.0)
        self.assertFalse(dec_p["q1"]["admit"])
        self.assertIn("paused", dec_p["q1"]["reason"])
        dec_h = gq.plan_admission([waiting[0]], [], cfg, {"classes": {}}, good_gates, order=[], paused_info=None, hold_info={"reason": "broken build"}, one_mode=None, now_ts=t0 + 2.0)
        self.assertFalse(dec_h["q1"]["admit"])
        self.assertIn("broken build", dec_h["q1"]["reason"])

        # 6. Order & Bump control queue priority, and starved exclusive ticket drains!
        q_ord = [
            {"ticket": "qa", "who": "team-low", "label": "l1", "class": "cpu", "created": t0},
            {"ticket": "qb", "who": "team-high", "label": "h1", "class": "cpu", "created": t0 + 5.0},
            {"ticket": "qc", "who": "team-bump", "label": "b1", "class": "cpu", "created": t0 + 10.0, "bumped": t0 + 11.0},
        ]
        sorted_q = gq.sort_waiting_queue(q_ord, ["team-high", "team-low"], t0 + 20.0)
        self.assertEqual([x["ticket"] for x in sorted_q], ["qc", "qb", "qa"])

        starved_solo = {"ticket": "qs", "who": "w-solo", "label": "final", "class": "exclusive", "created": t0 - 200.0}
        fresh_cpu = {"ticket": "qc2", "who": "w-cpu", "label": "lint", "class": "cpu", "created": t0}
        dec_drain = gq.plan_admission([fresh_cpu, starved_solo], running, cfg, {"classes": {}}, good_gates, order=[], paused_info=None, hold_info=None, one_mode=None, now_ts=t0 + 1.0)
        self.assertFalse(dec_drain["qs"]["admit"])
        self.assertFalse(dec_drain["qc2"]["admit"])
        self.assertIn("draining", dec_drain["qc2"]["reason"])

    def test_05_light_lane_fifo_order_and_timing_pause(self) -> None:
        """Light lane enforces strict FIFO slot handoff and pauses new starts while a timing hold is active."""
        self._pin_profile(16.0, 8, relax_gates=True)
        r_b = self._run_cli("budget", "--light-slots", "1")
        self.assertEqual(r_b.returncode, 0, r_b.stderr)

        order_file = self.root / "light-order.txt"
        worker_py = "import sys, time; open(sys.argv[1], 'a').write(sys.argv[2] + '\\n'); time.sleep(float(sys.argv[3]))"
        p1 = self._spawn_cli("run", "--kind", "light", "--who", "qa-1", "--label", "chk-1", "--", sys.executable, "-c", worker_py, str(order_file), "1", "0.45")
        time.sleep(0.12)
        p2 = self._spawn_cli("run", "--kind", "light", "--who", "qa-2", "--label", "chk-2", "--", sys.executable, "-c", worker_py, str(order_file), "2", "0.25")
        time.sleep(0.12)
        p3 = self._spawn_cli("run", "--kind", "light", "--who", "qa-3", "--label", "chk-3", "--", sys.executable, "-c", worker_py, str(order_file), "3", "0.10")
        for p in (p1, p2, p3):
            out_p, err_p = p.communicate(timeout=20.0)
            self.assertEqual(p.returncode, 0, f"{out_p}\n{err_p}")
        self.assertEqual(order_file.read_text(encoding="utf-8").splitlines(), ["1", "2", "3"])

        # Active timing hold blocks light lane until released
        gq._write_json_atomic(
            self.paths.timing_hold_file,
            {"ticket": "fake-timing", "who": "bench", "label": "perf", "pid": os.getpid(), "since": time.time()},
        )
        t_start = time.time()
        p_light = self._spawn_cli("run", "--kind", "light", "--who", "qa-4", "--label", "after-timing", "--", sys.executable, "-c", "import time; print(time.time())")
        time.sleep(0.35)
        self.assertIsNone(p_light.poll(), "Light lane job must wait while timing-hold is active")
        self.paths.timing_hold_file.unlink()
        out_l, err_l = p_light.communicate(timeout=15.0)
        self.assertEqual(p_light.returncode, 0, err_l)
        self.assertGreaterEqual(float(out_l.strip()) - t_start, 0.30)

    def test_06_memory_ceiling_kill_123_timeout_124_escalation_and_dead_pid_sweep(self) -> None:
        """Exceeding --max-gb kills the process group with rc=123; --timeout exits 124; under-declared usage escalates; dead PIDs sweep."""
        self._pin_profile(32.0, 10, relax_gates=True)
        # 1. Hard memory ceiling kills child process group with rc=123
        run_file = self.paths.running_dir / "mem-kill-test.json"
        rec: dict[str, Any] = {
            "ticket": "mem-kill-test",
            "who": "worker-mem",
            "label": "oom-guard",
            "class": "cpu",
            "pid": os.getpid(),
            "mem_gb": 1.0,
            "cores": 1.0,
        }
        rc_mem, st_mem = gq._run_monitored_child(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            running_file=run_file,
            running_rec=rec,
            max_gb=2.0,
            nice_level=None,
            est_min=1.0,
            timeout_min=None,
            sample_s=0.05,
            sample_fn=lambda _pid: {"pids": [_pid], "mem_gb": 5.5, "cores": 4.0},
        )
        self.assertEqual(rc_mem, gq.MEMORY_CEILING_EXIT)
        self.assertIn("memory ceiling exceeded", st_mem["killed_reason"] or "")
        self.assertTrue(rec.get("mem_escalated"), "Peak 5.5 GB > 1.5*1.0 + 2.0 must escalate mem_gb")
        self.assertFalse(gq._pid_alive(int(rec["child_pid"])))

        # Verify escalated reservation falls back to class default (instead of trusting declared 1.0 GB)
        cfg = gq.load_config(self.paths)
        cfg["classes"]["cpu"]["ram_gb"] = 6.0
        res_esc = gq.ticket_reservation(rec, cfg, {"classes": {}})
        self.assertEqual(res_esc["ram_gb"], 6.0)

        # 2. Hard timeout kills child process group with rc=124
        rec_to: dict[str, Any] = {"ticket": "to-test", "who": "w", "label": "hang", "class": "cpu", "pid": os.getpid()}
        rc_to, st_to = gq._run_monitored_child(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            running_file=self.paths.running_dir / "to-test.json",
            running_rec=rec_to,
            max_gb=48.0,
            nice_level=None,
            est_min=None,
            timeout_min=0.003,  # ~0.18s
            sample_s=0.05,
            sample_fn=lambda _pid: {"pids": [_pid], "mem_gb": 0.1, "cores": 0.5},
        )
        self.assertEqual(rc_to, gq.TIMEOUT_EXIT)
        self.assertIn("timeout exceeded", st_to["killed_reason"] or "")
        self.assertFalse(gq._pid_alive(int(rec_to["child_pid"])))

        # 3. Dead-PID sweep clears stale queue/running files
        run_file.unlink(missing_ok=True)
        (self.paths.running_dir / "to-test.json").unlink(missing_ok=True)
        gq._write_json_atomic(self.paths.queue_dir / "dead-q.json", {"ticket": "dead-q", "who": "ghost", "label": "old", "pid": 999999})
        gq._write_json_atomic(self.paths.running_dir / "dead-r.json", {"ticket": "dead-r", "who": "ghost", "label": "old-r", "pid": 999998})
        snap = gq.build_status_snapshot(self.paths, check_outside=False)
        self.assertEqual(snap["queue"], [])
        self.assertEqual(snap["running"], [])
        self.assertFalse((self.paths.queue_dir / "dead-q.json").exists())
        self.assertFalse((self.paths.running_dir / "dead-r.json").exists())

    def test_07_detach_wait_bounded_log_and_fleet_status_parser_compatibility(self) -> None:
        """Detached jobs complete cleanly via `wait`, and `status` output parses in Fleet's `_parse_gpu_status` + `extract_gpu_ticket_holders`."""
        self._pin_profile(16.0, 8, relax_gates=True)
        # 1. Detach + wait end-to-end
        det = self._run_cli("run", "--detach", "--who", "det-worker", "--label", "bg-step", "--class", "cpu", "--cores", "1", "--est", "1", "--", sys.executable, "-c", "import time; time.sleep(0.2); print('DET_DONE')")
        self.assertEqual(det.returncode, 0, det.stderr)
        self.assertIn("detached det-worker:bg-step", det.stdout)
        wt = self._run_cli("wait", "bg-step", "--who", "det-worker", "--timeout", "15")
        self.assertEqual(wt.returncode, 0, f"wait failed:\n{wt.stdout}\n{wt.stderr}")
        self.assertIn("done det-worker:bg-step rc=0", wt.stdout)

        # 2. Fleet `_parse_gpu_status` + `extract_gpu_ticket_holders` compatibility on live running + queued status
        p_hold = self._spawn_cli("run", "--who", "video-lead", "--label", "scene-a", "--class", "render", "--est", "3", "--", sys.executable, "-c", "import time; time.sleep(1.5)")
        time.sleep(0.25)
        p_wait = self._spawn_cli("run", "--who", "qa-runner", "--label", "scene-b", "--class", "render", "--est", "2", "--", sys.executable, "-c", "import time; time.sleep(0.2)")
        time.sleep(0.25)
        try:
            st_txt = self._run_cli("status", "--no-outside")
            st_json = self._run_cli("status", "--json", "--no-outside")
            self.assertEqual(st_txt.returncode, 0, st_txt.stderr)
            self.assertEqual(st_json.returncode, 0, st_json.stderr)

            parsed = usage._parse_gpu_status(st_txt.stdout)
            self.assertTrue(parsed["available"], st_txt.stdout)
            holders = projects.extract_gpu_ticket_holders(parsed)
            self.assertIn("video-lead", holders, f"Running holder missing from Fleet parser:\n{st_txt.stdout}\n{parsed}")
            self.assertIn("qa-runner", holders, f"Queued waiter missing from Fleet parser:\n{st_txt.stdout}\n{parsed}")

            jdata = json.loads(st_json.stdout)
            self.assertIn("mode", jdata)
            self.assertIn("budget", jdata)
            self.assertIn("gates", jdata)
            self.assertEqual(jdata["holder"]["who"], "video-lead")
            self.assertEqual(jdata["queue"][0]["who"], "qa-runner")
        finally:
            p_hold.communicate(timeout=15.0)
            p_wait.communicate(timeout=15.0)

        # 3. Bounded tail reader handles a large events.jsonl without reading the whole file
        big_events = self.paths.events_file
        with big_events.open("wb") as fh:
            for i in range(400):
                fh.write((json.dumps({"t": i, "at": "2026-12-20 12:00:00", "event": "end", "who": "w", "label": f"l{i}", "rc": 0, "pad": "x" * 100}) + "\n").encode("utf-8"))
        tail = gq.read_recent_events(self.paths, limit=5, max_bytes=4096)
        self.assertEqual(len(tail), 5)
        self.assertEqual(tail[-1]["label"], "l399")

    def test_08_setup_md_contract_commands_and_cleanliness(self) -> None:
        """SETUP.md exists at repo root with the fixed video prompt, all 5 pillars, Mac/port note, real CLI commands, and clean text."""
        self.assertTrue(SETUP_MD.is_file(), "SETUP.md must exist at repo root")
        self.assertTrue(QUEUE_SCRIPT.is_file())
        self.assertTrue(QUEUE_README.is_file())

        txt = SETUP_MD.read_text(encoding="utf-8")
        # Fixed video prompt line (verbatim)
        self.assertIn("Read SETUP.md in github.com/Imaginative-Prompting/fleet and set me up.", txt)

        # Interactive intake & all 5 required pillars + "Proven" verification rule + Mac-only/porting note
        for required_phrase in (
            "Phase 0",
            "Claude Code",
            "Codex",
            "Antigravity",
            "Proven",
            "chief-of-staff",
            "fleet-usage",
            "gpu-manager",
            "fleet spawn gpu-manager",
            "docs/gpu-manager.md",
            "Decide what runs side by side from measured peaks",
            "Hold the rest and keep the critical job first",
            "Use `one-at-a-time` when memory gets tight",
            "Get every ticket an honest estimate",
            "Never kill a job you did not start without the owner's word",
            "Tell `chief-of-staff` when something blocks",
            "GPU Manager (`gpu-manager`)",
            "Python 3.9+",
            "tools/queue/gpu_queue.py",
            "Windows or Linux",
            "Fewer seats finish faster",
            "relays the person's words",
            "never put a clock in a brief",
            "Blocked means tell the chief",
            "fleet accounts login agy-2",
            "fleet brief post",
            "fleet park",
        ):
            self.assertIn(required_phrase, txt, f"SETUP.md missing required section/rule: {required_phrase!r}")

        # Verify every `fleet <subcmd>` invoked in SETUP.md is a real subcommand defined in bin/fleet
        bin_txt = BIN_FLEET.read_text(encoding="utf-8")
        known_cmds = set(re.findall(r'add_parser\(\s*"([a-z0-9-]+)"', bin_txt))
        known_cmds.add("status")  # alias of list
        for match in re.finditer(r"(?m)^\s*fleet\s+([a-z][a-z0-9-]+)\b", txt):
            cmd = match.group(1)
            self.assertIn(cmd, known_cmds, f"SETUP.md references unknown `fleet {cmd}` subcommand")

        # Deterministic dry-check: install.sh --help exits 0 cleanly
        r_help = subprocess.run(["bash", str(INSTALL_SH), "--help"], capture_output=True, text=True, timeout=10.0)
        self.assertEqual(r_help.returncode, 0, r_help.stderr)

        # Generic public cleanliness checks across all Lane 1 files (no host user paths, personal email domains, or private paths)
        forbidden_re = re.compile(
            r"(?i)(?:/Users/(?!demo\b|test\b|alice\b|owner\b|<user>|\.\.\.)[A-Za-z0-9._-]+|"
            r"[a-z0-9._%+-]+@(?:gmail|icloud|me|protonmail|yahoo|outlook)\.com\b|"
            r"pipelines/lyric-video|scratch/gpu/)"
        )
        for p in (SETUP_MD, QUEUE_SCRIPT, QUEUE_README):
            content = p.read_text(encoding="utf-8")
            m = forbidden_re.search(content)
            self.assertIsNone(m, f"Forbidden literal {(m.group(0) if m else '')!r} found in {p.name}")

    def test_09_setup_md_proven_outputs_match_real_code_and_cli(self) -> None:
        """Every 'Mark Proven only when' string/field in SETUP.md matches the real source code and isolated CLI output."""
        txt = SETUP_MD.read_text(encoding="utf-8")
        proven_blocks = re.findall(r"(?m)^>\s*\*\*Mark Proven only when:\*\*\s*(.+)$", txt)
        self.assertGreaterEqual(len(proven_blocks), 10, f"Expected >=10 Proven blocks in SETUP.md, got {len(proven_blocks)}")
        proven_text = "\n".join(proven_blocks)

        # 1. Negative drift checks: never claim non-existent checks or wrong output formatting
        for debunked in (
            "passkeys >= 1",
            "Tailscale Serve HTTPS active",
            "Vault connected",
            ":7401/health",
            "`configured: true`",
            "`HOLDS nobody`",
        ):
            self.assertNotIn(debunked, txt, f"SETUP.md still contains inaccurate output claim {debunked!r}")

        # 2. Code-backed verification: every quoted output string / JSON field in SETUP.md's Proven blocks
        #    MUST exist both in SETUP.md's Proven blocks AND in the actual source file that emits it.
        src_cache: dict[str, str] = {}

        def _src(rel: str) -> str:
            if rel not in src_cache:
                src_cache[rel] = (REPO_ROOT / rel).read_text(encoding="utf-8")
            return src_cache[rel]

        code_backed_quotes: list[tuple[str, str, str]] = [
            # 1b: /health, fleet doctor, fleet test-tab --daemon
            ('"ok": true', "fleetd/backend.py", '{"ok": True, "port": port}'),
            ('"port": 7399', "fleetd/backend.py", '{"ok": True, "port": port}'),
            ("[OK  ] fleetd HTTP (:7399)", "fleetd/trip.py", '"fleetd HTTP (:7399)"'),
            ("[OK  ] fleetd HTTP (:7399)", "bin/fleet", 'mark = "OK "'),
            ("port 7399", "fleetd/trip.py", 'f"port {port}"'),
            ("[OK  ] Seat keeper (fleet-seats)", "fleetd/seatd.py", '"Seat keeper (fleet-seats)"'),
            ("running v", "fleetd/seatd.py", 'f"running v{ver}'),
            ("[FAIL]", "bin/fleet", '"FAIL"'),
            ("fleet test-tab --daemon", "fleetd/server.py", '"/api/iterm/test-tab"'),
            # 1c: fleet accounts status, fleet usage
            ("`enabled`", "bin/fleet", '"enabled"'),
            ("`LOGGED IN`", "bin/fleet", '"LOGGED IN"'),
            ("`logged out`", "bin/fleet", '"logged out"'),
            ("ACCOUNTS & USAGE:", "bin/fleet", '"ACCOUNTS & USAGE:"'),
            ("`5h:`", "bin/fleet", "5h: "),
            ("`7d:`", "bin/fleet", "7d: "),
            ("NOT LOGGED IN", "bin/fleet", '"NOT LOGGED IN"'),
            ("ACCOUNT IDENTITY ALERTS:", "bin/fleet", '"ACCOUNT IDENTITY ALERTS:"'),
            # 1d: fleet https status, fleet devices list, Deck Settings -> Face ID
            ('"https_capable": true', "fleetd/trip.py", '"https_capable": capable'),
            ('"https_active": true', "fleetd/trip.py", '"https_active": active'),
            ('"fleet_deck"', "fleetd/trip.py", 'urls["fleet_deck"]'),
            ('"urls"', "fleetd/trip.py", '"urls": urls'),
            ('"enrolled"', "fleetd/security.py", '"enrolled":'),
            ('"pending": []', "fleetd/security.py", '"pending":'),
            ("iPhone Face ID", "web/lib/api.js", '"iPhone Face ID"'),
            ("Face ID is set up", "web/copy.js", 'passkeyAdded: "Face ID is set up"'),
            # 1e: fleet push status
            ("Web push: proven on ", "bin/fleet", 'f"Web push: {st.get(\'summary\') or st[\'status\']} | configured={st[\'configured\']} | "'),
            ("Web push: proven on ", "fleetd/webpush.py", 'f"proven on {proven_count} of {total_subs} {noun}"'),
            ("| configured=True | proven=True | subscriptions=<N>", "bin/fleet", "proven={st['proven']} | subscriptions={st['subscription_count']}"),
            ('"configured": true', "fleetd/webpush.py", '"configured": configured'),
            ('"proven": true', "fleetd/webpush.py", '"proven": any_proven'),
            ('"proven_count"', "fleetd/webpush.py", '"proven_count": proven_count'),
            # 1f: One Tap LaunchAgent + :7401 + fleet browser status
            ("com.imaginativeprompting.fleet-one-tap", "fleetd/launchd.py", '"com.imaginativeprompting.fleet-one-tap"'),
            ("127.0.0.1 7401", "install.sh", 'TAP_PORT="${FLEET_TAP_PORT:-7401}"'),
            ('"running": true', "fleetd/agent_browser.py", '"running": running'),
            ('"mode": "hidden"', "fleetd/agent_browser.py", '"mode": mode'),
            ('"mode": "hidden"', "fleetd/agent_browser.py", 'mode = "hidden"'),
            # 1g: vault status --json
            ('"ok": true', "fleetd/vault.py", 'st_json.get("ok")'),
            ('"data"', "fleetd/vault.py", 'st_json.get("data")'),
            ('"frozen": false', "fleetd/vault.py", 'status_data.get("frozen")'),
            ('"version"', "fleetd/demo_store.py", '"version"'),
            ('"keys"', "fleetd/demo_store.py", '"keys"'),
            ('"pendingApprovals"', "fleetd/demo_store.py", '"pendingApprovals"'),
            ('"testMode": false', "fleetd/demo_store.py", '"testMode"'),
            # Phase 2, 3, 5: fleet list, fleet brief list
            ("LIVE SESSIONS (", "bin/fleet", 'f"LIVE SESSIONS ({len(sessions)})'),
            ("[DIR]", "bin/fleet", 'tag = "DIR" if s["role"] == "director" else "WRK"'),
            ("[WRK]", "bin/fleet", 'tag = "DIR" if s["role"] == "director" else "WRK"'),
            ("`pty`", "bin/fleet", 'ctrl = "pty" if s["managed"] else "ext"'),
            ("[sock!]", "bin/fleet", '" [sock!]"'),
            ("No open session briefs.", "bin/fleet", '"No open session briefs."'),
            ("[open/<kind>]", "bin/fleet", "f\"{b['id']} [{b['status']}/{k}] {b['session']}"),
            # Phase 4: tools/queue/gpu_queue.py
            ("Queue classes (mode:", "tools/queue/gpu_queue.py", 'f"Queue classes (mode:'),
            ("`CLASS`", "tools/queue/gpu_queue.py", "'CLASS'"),
            ("`TOGETHER`", "tools/queue/gpu_queue.py", "'TOGETHER'"),
            ("released setup-check:smoke", "tools/queue/gpu_queue.py", "released {args.who}:{args.label}"),
            ("(exit 0;", "tools/queue/gpu_queue.py", "(exit {rc};"),
            ("GPU queue (order:", "tools/queue/gpu_queue.py", 'f"GPU queue (order: {order_str})'),
            ("MODE     shared", "tools/queue/gpu_queue.py", 'f"MODE     {snap[\'mode\']} "'),
            ("gates: pressure normal", "tools/queue/gpu_queue.py", "gates: pressure {gates.get('pressure', 'normal')}"),
            ("HOLDS    nobody", "tools/queue/gpu_queue.py", '"HOLDS    nobody"'),
            ("queue empty", "tools/queue/gpu_queue.py", '"queue empty"'),
            ("rc=0", "tools/queue/gpu_queue.py", "f\"rc={e['rc']}\""),
        ]

        for setup_token, rel_path, code_needle in code_backed_quotes:
            self.assertIn(setup_token, proven_text, f"Expected {setup_token!r} in SETUP.md Proven blocks")
            self.assertIn(code_needle, _src(rel_path), f"Quoted output {setup_token!r} drifted from {rel_path} (missing {code_needle!r})")

        # When bundled Vault sources are present (e.g. inside the exported public repo),
        # verify every quoted `vault status --json` field directly against Swift source too.
        broker_swift = REPO_ROOT / "vault" / "Sources" / "VaultCore" / "Broker.swift"
        transport_swift = REPO_ROOT / "vault" / "Sources" / "VaultCore" / "Transport.swift"
        if broker_swift.is_file() and transport_swift.is_file():
            b_src = broker_swift.read_text(encoding="utf-8")
            t_src = transport_swift.read_text(encoding="utf-8")
            self.assertIn("public var ok: Bool", t_src)
            self.assertIn("public var data: JSONValue?", t_src)
            for vkey in ('"version"', '"keys"', '"projects"', '"pendingApprovals"', '"frozen"', '"testMode"'):
                self.assertIn(vkey, b_src, f"Vault Broker.swift missing status field {vkey}")

        # 3. Real runtime check against a throwaway FLEET_STATE_DIR (never live fleetd, never live accounts)
        self.assertEqual(FleetBackend().health_payload(7399), {"ok": True, "port": 7399})
        self.assertEqual(TAP_PORT, 7401)

        iso_home = self.root / "iso-home"
        iso_home.mkdir(parents=True, exist_ok=True)
        iso_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(iso_home),
            "FLEET_STATE_DIR": str(self.root / "iso-fleet-state"),
            "FLEET_TEST_ROOT": str(self.root),
            "FLEET_ISOLATED": "1",
            "FLEET_NO_DAEMON": "1",
            "FLEET_NO_OPEN": "1",
        }

        def _fleet(*subargs: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, str(BIN_FLEET), *subargs],
                env=iso_env,
                capture_output=True,
                text=True,
                timeout=20.0,
            )

        r_doc = _fleet("doctor", "--port", "1")
        self.assertIn("fleetd HTTP (:7399)", r_doc.stdout)
        self.assertIn("Seat keeper (fleet-seats)", r_doc.stdout)
        self.assertIn("[OK  ]", r_doc.stdout)

        r_acc = _fleet("accounts", "status")
        self.assertEqual(r_acc.returncode, 0, r_acc.stderr)
        self.assertIn("enabled", r_acc.stdout)
        self.assertIn("logged out", r_acc.stdout)

        r_usg = _fleet("usage")
        self.assertEqual(r_usg.returncode, 0, r_usg.stderr)
        self.assertIn("ACCOUNTS & USAGE:", r_usg.stdout)
        self.assertIn("5h:", r_usg.stdout)
        self.assertIn("7d:", r_usg.stdout)

        r_dev = _fleet("devices", "list")
        self.assertEqual(r_dev.returncode, 0, r_dev.stderr)
        dev_json = json.loads(r_dev.stdout)
        self.assertIsInstance(dev_json.get("enrolled"), list)
        self.assertIsInstance(dev_json.get("pending"), list)

        r_https = _fleet("https", "status")
        self.assertEqual(r_https.returncode, 0, r_https.stderr)
        https_json = json.loads(r_https.stdout)
        for hk in ("https_capable", "https_active", "urls"):
            self.assertIn(hk, https_json)

        r_push = _fleet("push", "status")
        self.assertEqual(r_push.returncode, 0, r_push.stderr)
        self.assertIn("Web push:", r_push.stdout)
        self.assertIn("configured=", r_push.stdout)
        self.assertIn("proven=", r_push.stdout)
        self.assertIn("subscriptions=", r_push.stdout)

        r_push_j = _fleet("push", "status", "--json")
        self.assertEqual(r_push_j.returncode, 0, r_push_j.stderr)
        push_json = json.loads(r_push_j.stdout)
        for pk in ("configured", "proven", "proven_count", "subscription_count"):
            self.assertIn(pk, push_json)

        r_br = _fleet("browser", "status")
        self.assertEqual(r_br.returncode, 0, r_br.stderr)
        br_json = json.loads(r_br.stdout)
        self.assertIsInstance(br_json.get("running"), bool)
        self.assertEqual(br_json.get("mode"), "hidden")

        r_ls = _fleet("list")
        self.assertEqual(r_ls.returncode, 0, r_ls.stderr)
        self.assertIn("No live sessions found.", r_ls.stdout)

        r_brf = _fleet("brief", "list")
        self.assertEqual(r_brf.returncode, 0, r_brf.stderr)
        self.assertIn("No open session briefs.", r_brf.stdout)

        # Phase 4 runtime output check against exact SETUP.md quoted strings
        r_cls = self._run_cli("classes")
        self.assertEqual(r_cls.returncode, 0, r_cls.stderr)
        self.assertIn("Queue classes (mode:", r_cls.stdout)
        self.assertIn("CLASS", r_cls.stdout)
        self.assertIn("TOGETHER", r_cls.stdout)

        r_smk = self._run_cli(
            "run", "--who", "setup-check", "--label", "smoke", "--class", "cpu", "--cores", "1", "--est", "1",
            "--", sys.executable, "-c", "print('QUEUE_PROVEN_OK')",
        )
        self.assertEqual(r_smk.returncode, 0, r_smk.stderr)
        self.assertIn("QUEUE_PROVEN_OK", r_smk.stdout)
        self.assertIn("released setup-check:smoke", r_smk.stderr + r_smk.stdout)
        self.assertIn("(exit 0;", r_smk.stderr + r_smk.stdout)

        r_st = self._run_cli("status", "--no-outside")
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn("GPU queue (order:", r_st.stdout)
        self.assertIn("MODE     shared", r_st.stdout)
        self.assertIn("HOLDS    nobody", r_st.stdout)
        self.assertIn("queue empty", r_st.stdout)

        r_lg = self._run_cli("log", "5")
        self.assertEqual(r_lg.returncode, 0, r_lg.stderr)
        self.assertIn("end setup-check:smoke (cpu) rc=0", r_lg.stdout)

    def test_10_queue_runs_under_macos_stock_python39(self) -> None:
        """tools/queue/gpu_queue.py compiles and runs cleanly on macOS's stock /usr/bin/python3 (3.9+) out of the box."""
        stock_py = Path("/usr/bin/python3")
        if not stock_py.is_file():
            self.skipTest("/usr/bin/python3 not present on this host")
        r_comp = subprocess.run(
            [str(stock_py), "-m", "py_compile", str(QUEUE_SCRIPT)],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(r_comp.returncode, 0, f"py_compile failed under /usr/bin/python3: {r_comp.stderr}")
        env = dict(os.environ)
        env["GPU_QUEUE_STATE"] = str(self.state_dir)
        env["GPU_QUEUE_POLL_S"] = "0.08"
        env["GPU_QUEUE_SAMPLE_S"] = "0.1"

        def _run_stock(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [str(stock_py), str(QUEUE_SCRIPT), *args],
                capture_output=True,
                text=True,
                env=env,
                timeout=20.0,
            )

        r_cls = _run_stock("classes")
        self.assertEqual(r_cls.returncode, 0, r_cls.stderr)
        self.assertIn("Queue classes (mode:", r_cls.stdout)

        r_run = _run_stock(
            "run", "--who", "py39-check", "--label", "smoke", "--class", "cpu", "--cores", "1", "--est", "1",
            "--", str(stock_py), "-c", "print('PY39_QUEUE_OK')",
        )
        self.assertEqual(r_run.returncode, 0, r_run.stderr)
        self.assertIn("PY39_QUEUE_OK", r_run.stdout)
        self.assertIn("released py39-check:smoke", r_run.stderr + r_run.stdout)
        self.assertIn("(exit 0;", r_run.stderr + r_run.stdout)

        r_st = _run_stock("status", "--no-outside")
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn("HOLDS    nobody", r_st.stdout)
        self.assertIn("queue empty", r_st.stdout)

        r_lg = _run_stock("log", "5")
        self.assertEqual(r_lg.returncode, 0, r_lg.stderr)
        self.assertIn("end py39-check:smoke (cpu) rc=0", r_lg.stdout)

    def test_11_four_core_profile_defaults_fit_and_together_reports_budget_limits(self) -> None:
        """Pinned 4-core/8GB profile scales defaults so `together stills 2` overlaps and reports honest budget limits when exceeded."""
        cfg4 = self._pin_profile(8.0, 4, relax_gates=True)
        self.assertEqual(cfg4["budget"]["cores"], 2)
        self.assertEqual(cfg4["classes"]["stills"]["proven"], 2)
        self.assertEqual(cfg4["classes"]["stills"]["cores"], 1)

        # (1) On a 4-core/8GB Mac, `together stills 2` fits inside budgets and actually overlaps two stills jobs
        r_ok = self._run_cli("together", "stills", "2")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertIn("class stills: up to 2 at once (proven limit 2)", r_ok.stdout)

        trace = self.root / "vm4-stills-overlap.jsonl"
        worker_py = (
            "import json, sys, time; "
            "p, tag = sys.argv[1], sys.argv[2]; "
            "t0 = time.time(); time.sleep(0.6); t1 = time.time(); "
            "open(p, 'a').write(json.dumps({'tag': tag, 't0': t0, 't1': t1}) + '\\n')"
        )
        p1 = self._spawn_cli("run", "--who", "s1", "--label", "vm4-a", "--class", "stills", "--est", "1", "--", sys.executable, "-c", worker_py, str(trace), "a")
        p2 = self._spawn_cli("run", "--who", "s2", "--label", "vm4-b", "--class", "stills", "--est", "1", "--", sys.executable, "-c", worker_py, str(trace), "b")
        o1, e1 = p1.communicate(timeout=20.0)
        o2, e2 = p2.communicate(timeout=20.0)
        self.assertEqual(p1.returncode, 0, f"{o1}\n{e1}")
        self.assertEqual(p2.returncode, 0, f"{o2}\n{e2}")
        rows = sorted((json.loads(ln) for ln in trace.read_text(encoding="utf-8").splitlines() if ln.strip()), key=lambda r: r["t0"])
        self.assertEqual(len(rows), 2)
        self.assertLess(rows[1]["t0"], rows[0]["t1"], f"4-core profile `together stills 2` must overlap: {rows}")

        # (2a) Cores limit (fits 2 when 3 requested): never claims "up to 3 at once", names cores + exact count
        r_cores_2 = self._run_cli("together", "stills", "3", "--proven", "3", "--proof", "tested 3")
        self.assertEqual(r_cores_2.returncode, 0, r_cores_2.stderr)
        self.assertNotIn("up to 3 at once", r_cores_2.stdout)
        self.assertIn("only fit 2 at once", r_cores_2.stdout)
        self.assertIn("cores (2 in budget, 1 per stills job)", r_cores_2.stdout)
        self.assertIn("--cores 3", r_cores_2.stdout)

        # `classes` also reports the budget bottleneck honestly
        r_cls = self._run_cli("classes")
        self.assertEqual(r_cls.returncode, 0, r_cls.stderr)
        self.assertIn("Note: stills is set to 3, but current budgets only fit 2 at once", r_cls.stdout)
        self.assertIn("cores", r_cls.stdout)

        # (2b) Cores limit down to 1 (jobs run one at a time)
        r_b1 = self._run_cli("budget", "--cores", "1")
        self.assertEqual(r_b1.returncode, 0, r_b1.stderr)
        r_cores_1 = self._run_cli("together", "stills", "2")
        self.assertEqual(r_cores_1.returncode, 0, r_cores_1.stderr)
        self.assertNotIn("up to 2 at once", r_cores_1.stdout)
        self.assertIn("only fit 1 at once", r_cores_1.stdout)
        self.assertIn("one at a time", r_cores_1.stdout)
        self.assertIn("cores (1 in budget, 1 per stills job)", r_cores_1.stdout)

        # (2c) RAM limit (plenty of cores and GPU, tight RAM)
        r_bram = self._run_cli("budget", "--cores", "8", "--ram-gb", "2.0", "--gpu-gb", "10.0")
        self.assertEqual(r_bram.returncode, 0, r_bram.stderr)
        r_ram = self._run_cli("together", "stills", "2")
        self.assertEqual(r_ram.returncode, 0, r_ram.stderr)
        self.assertNotIn("up to 2 at once", r_ram.stdout)
        self.assertIn("only fit 1 at once", r_ram.stdout)
        self.assertIn("RAM (2 GB in budget, 1.1 GB per stills job)", r_ram.stdout)
        self.assertIn("--ram-gb 2.2", r_ram.stdout)

        # (2d) GPU limit (plenty of cores and RAM, tight GPU)
        r_bgpu = self._run_cli("budget", "--cores", "8", "--ram-gb", "10.0", "--gpu-gb", "1.0")
        self.assertEqual(r_bgpu.returncode, 0, r_bgpu.stderr)
        r_gpu = self._run_cli("together", "stills", "2")
        self.assertEqual(r_gpu.returncode, 0, r_gpu.stderr)
        self.assertNotIn("up to 2 at once", r_gpu.stdout)
        self.assertIn("only fit 1 at once", r_gpu.stdout)
        self.assertIn("GPU (1 GB in budget, 0.8 GB per stills job)", r_gpu.stdout)
        self.assertIn("--gpu-gb 1.6", r_gpu.stdout)


if __name__ == "__main__":
    unittest.main()
