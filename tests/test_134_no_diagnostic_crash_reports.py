"""Guard tests ensuring default test runs never exec crash reproducers or leave DiagnosticReports.

Deliberate crash/reproducer tests (`tools/pin_exec_reproducer.py`) require explicit opt-in via
`FLEET_PIN_EXEC_REPRO=1` with chief's go, because macOS CrashReporter writes `.ips` reports to
`~/Library/Logs/DiagnosticReports` and can pop "quit unexpectedly" dialogs on the desktop.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap as _bootstrap  # noqa: E402

import ast
import importlib.util
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_127_PATH = REPO_ROOT / "tests" / "test_127_pins_allowlist_and_reload61.py"
REPRO_TEST_METHODS = (
    "test_01_mac_pin_exec_reproducer_fails_with_pin_and_passes_without_pin",
    "test_08_vault_4app_clean_soak_under_active_sweeps_leaves_zero_pins_and_own_path_only",
)


def _write_fake_ips(
    path: Path,
    *,
    app_name: str,
    proc_path: str,
    parent_pid: int,
    pid: int = 99999,
    pad_bytes: int = 0,
) -> None:
    header = json.dumps({"app_name": app_name, "timestamp": "2026-12-20 03:30:00.00 -0500"})
    body_obj = {
        "uptime": 12345,
        "captureTime": "2026-12-20 03:30:00.0000 -0500",
        "pid": pid,
        "procName": app_name,
        "procPath": proc_path,
        "parentProc": "Python",
        "parentPid": parent_pid,
    }
    body = json.dumps(body_obj, indent=2).replace("/", r"\/")
    if pad_bytes > 0:
        body = body[:-1] + ',\n  "padding": "' + ("x" * pad_bytes) + '"\n}'
    path.write_text(header + "\n" + body + "\n", encoding="utf-8")


class TestNoDiagnosticCrashReports(unittest.TestCase):
    def test_01_pin_exec_reproducer_tests_skipped_by_default_with_chiefs_go_reason(self) -> None:
        if not TEST_127_PATH.is_file():
            self.skipTest("test_127_pins_allowlist_and_reload61.py is not present in this checkout")

        # Load fresh module under default env (FLEET_PIN_EXEC_REPRO unset) without ever executing a binary.
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FLEET_PIN_EXEC_REPRO", None)
            spec = importlib.util.spec_from_file_location("_fleet_test_127_default_check", TEST_127_PATH)
            self.assertIsNotNone(spec)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            cls = mod.TestPinsAllowlistHotfix
            for meth_name in REPRO_TEST_METHODS:
                meth = getattr(cls, meth_name)
                self.assertTrue(
                    getattr(meth, "__unittest_skip__", False),
                    f"{meth_name} must be skipped by default unless FLEET_PIN_EXEC_REPRO=1",
                )
                reason = str(getattr(meth, "__unittest_skip_why__", ""))
                self.assertIn("FLEET_PIN_EXEC_REPRO=1", reason, f"{meth_name} skip reason missing env flag: {reason!r}")
                self.assertIn("chief", reason.lower(), f"{meth_name} skip reason must name chief's go: {reason!r}")

            suite = unittest.TestSuite(cls(m) for m in REPRO_TEST_METHODS)
            result = unittest.TestResult()
            with (
                mock.patch.object(
                    mod.pin_exec_reproducer,
                    "run_reproducer",
                    side_effect=AssertionError("run_reproducer must NEVER run in default suite"),
                ) as run_repro_mock,
                mock.patch.object(
                    mod.pin_exec_reproducer,
                    "run_clean_check",
                    side_effect=AssertionError("run_clean_check must NEVER run in default suite"),
                ) as run_clean_mock,
            ):
                suite.run(result)

            self.assertEqual(result.failures, [], f"Unexpected failures: {result.failures}")
            self.assertEqual(result.errors, [], f"Unexpected errors: {result.errors}")
            self.assertEqual(len(result.skipped), len(REPRO_TEST_METHODS))
            run_repro_mock.assert_not_called()
            run_clean_mock.assert_not_called()

    def test_02_no_other_default_test_imports_or_calls_crash_reproducers(self) -> None:
        forbidden_modules = {"pin_exec_reproducer", "ghost_pause_rehearsal"}
        violations: list[str] = []
        tests_dir = REPO_ROOT / "tests"
        for py in sorted(tests_dir.glob("test_*.py")):
            if py.name in {
                "test_127_pins_allowlist_and_reload61.py",
                "test_134_no_diagnostic_crash_reports.py",
            }:
                continue
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        parts = set(alias.name.split("."))
                        hit = parts & forbidden_modules
                        if hit:
                            violations.append(f"{py.name}:{node.lineno} imports {sorted(hit)}")
                elif isinstance(node, ast.ImportFrom):
                    mod_parts = set((node.module or "").split("."))
                    alias_names = {a.name for a in node.names}
                    hit = (mod_parts | alias_names) & forbidden_modules
                    if hit:
                        violations.append(f"{py.name}:{node.lineno} imports {sorted(hit)}")
                elif isinstance(node, ast.Attribute) and node.attr == "abort":
                    if isinstance(node.value, ast.Name) and node.value.id == "os":
                        violations.append(f"{py.name}:{node.lineno} calls os.abort")
        self.assertEqual(violations, [], f"Default test suite must not invoke crash reproducers: {violations}")

    def test_03_diagnostic_reports_scanner_catches_test_root_and_redacted_and_ignores_unrelated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="diag-guard-test-") as td:
            rdir = Path(td) / "DiagnosticReports"
            rdir.mkdir(parents=True)
            fake_root = Path("/private/tmp/ft-fake-guard-root")
            my_pid = os.getpid()
            now_ts = time.time()

            # 1. Pre-existing report in baseline -> must be ignored even if under fake_root
            pre_ips = rdir / "old-probe-2026-12-20-010000.ips"
            _write_fake_ips(
                pre_ips,
                app_name="old-probe",
                proc_path=f"{fake_root}/t/old-probe",
                parent_pid=my_pid,
            )
            baseline = _bootstrap._snapshot_diagnostic_reports(rdir)
            self.assertIn(pre_ips.name, baseline)

            # 2. New report with unredacted /private/tmp/ft-... procPath -> caught
            unredacted_ips = rdir / "101-probe-2026-12-20-033500.ips"
            _write_fake_ips(
                unredacted_ips,
                app_name="101-probe",
                proc_path=f"{fake_root}/t/repro/101-probe",
                parent_pid=999999,
            )

            # 3. New report with unresolved /tmp/ft-... symlink form -> caught
            tmp_symlink_ips = rdir / "102-probe-2026-12-20-033501.ips"
            _write_fake_ips(
                tmp_symlink_ips,
                app_name="102-probe",
                proc_path="/tmp/ft-fake-guard-root/t/repro/102-probe",
                parent_pid=999999,
            )

            # 4. New report with macOS CrashReporter redacted /private/tmp/*/<exe> + our runner parentPid -> caught
            redacted_ours = rdir / "103-probe-lu7-2026-12-20-033502.ips"
            _write_fake_ips(
                redacted_ours,
                app_name="103-probe-lu7",
                proc_path="/private/tmp/*/103-probe-lu7",
                parent_pid=my_pid,
                pad_bytes=80_000,  # verify bounded header read handles large .ips files cleanly
            )

            # 5. New report with macOS redacted /private/tmp/*/<exe> from unrelated parentPid=1 -> ignored
            redacted_other = rdir / "unrelated-tmp-2026-12-20-033503.ips"
            _write_fake_ips(
                redacted_other,
                app_name="unrelated-tmp",
                proc_path="/private/tmp/*/unrelated-tmp",
                parent_pid=1,
            )

            # 6. New report outside test root (/Applications/...) -> ignored
            unrelated_app = rdir / "SomeApp-2026-12-20-033504.ips"
            _write_fake_ips(
                unrelated_app,
                app_name="SomeApp",
                proc_path="/Applications/SomeApp.app/Contents/MacOS/SomeApp",
                parent_pid=my_pid,
            )

            # 7. Legacy .crash report under fake_root -> caught
            legacy_crash = rdir / "legacy-bin_2026-12-20-033505.crash"
            legacy_crash.write_text(
                f"Process:               legacy-bin [44444]\n"
                f"Path:                  {fake_root}/t/legacy-bin\n"
                f"Parent Process:        Python [{my_pid}]\n",
                encoding="utf-8",
            )

            hits = _bootstrap.find_new_test_diagnostic_reports(
                reports_dir=rdir,
                baseline=baseline,
                test_root=fake_root,
                runner_pid=my_pid,
                min_mtime=now_ts - 60.0,
            )
            hit_by_file = {h["file"]: h for h in hits}
            self.assertEqual(
                set(hit_by_file.keys()),
                {
                    unredacted_ips.name,
                    tmp_symlink_ips.name,
                    redacted_ours.name,
                    legacy_crash.name,
                },
                f"Unexpected scanner hits: {hits}",
            )
            self.assertEqual(hit_by_file[unredacted_ips.name]["match_reason"], "proc_path_under_test_root")
            self.assertEqual(hit_by_file[tmp_symlink_ips.name]["match_reason"], "proc_path_under_test_root")
            self.assertEqual(hit_by_file[redacted_ours.name]["match_reason"], "macos_redacted_test_temp_root")
            self.assertEqual(hit_by_file[legacy_crash.name]["match_reason"], "proc_path_under_test_root")

    def test_04_atexit_guard_fails_process_on_new_temp_root_report(self) -> None:
        fake_hit = [
            {
                "file": "188-probe-lu7-2026-12-20-033500.ips",
                "path": "/tmp/fake/188-probe-lu7-2026-12-20-033500.ips",
                "proc_path": "/private/tmp/*/188-probe-lu7",
                "proc_name": "188-probe-lu7",
                "pid": 99999,
                "parent_pid": os.getpid(),
                "match_reason": "macos_redacted_test_temp_root",
            }
        ]
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FLEET_PIN_EXEC_REPRO", None)
            with (
                mock.patch.object(_bootstrap, "find_new_test_diagnostic_reports", return_value=fake_hit),
                mock.patch.object(_bootstrap, "_CREATED_ROOT", None),
                mock.patch.object(os, "_exit", side_effect=SystemExit(1)) as exit_mock,
                mock.patch("sys.stderr", new=mock.MagicMock()),
            ):
                with self.assertRaises(SystemExit) as ctx:
                    _bootstrap._atexit_diagnostic_reports_guard()
                self.assertEqual(ctx.exception.code, 1)
                exit_mock.assert_called_once_with(1)

    def test_05_default_suite_leaves_zero_new_diagnostic_reports_under_test_root(self) -> None:
        if os.environ.get("FLEET_PIN_EXEC_REPRO") == "1":
            self.skipTest("Opt-in FLEET_PIN_EXEC_REPRO=1 intentionally exercises crash reproducers")
        hits = _bootstrap.find_new_test_diagnostic_reports()
        self.assertEqual(
            hits,
            [],
            f"Default test suite left new DiagnosticReports (test temp root or Chrome for Testing helper): {hits}",
        )

    def test_06_guard_catches_chrome_for_testing_helper_in_suite_window_and_disables_aperitif(self) -> None:
        """Widened guard catches Chrome for Testing helper crashes (even parentPid=1 launchd) in suite window."""
        from fleetd import agent_browser

        self.assertIn("AperitifHelpers", agent_browser.AGENT_BROWSER_DISABLED_FEATURES)
        t137_src = (REPO_ROOT / "tests" / "test_137_one_tap_typing.py").read_text(encoding="utf-8")
        self.assertIn("Browser.close", t137_src)
        self.assertIn("AperitifHelpers", t137_src)

        with tempfile.TemporaryDirectory(prefix="diag-cft-guard-") as td:
            rdir = Path(td) / "DiagnosticReports"
            rdir.mkdir(parents=True)
            fake_root = Path("/private/tmp/ft-fake-cft-root")
            my_pid = os.getpid()
            now_ts = time.time()

            # Pre-existing baseline CfT helper report -> ignored
            old_cft = rdir / "Google Chrome for Testing Helper (Aperitif Renderer)-2026-12-20-010000.ips"
            _write_fake_ips(
                old_cft,
                app_name="Google Chrome for Testing Helper (Aperitif Renderer)",
                proc_path="/Users/demo/*/Google Chrome for Testing.app/Contents/Frameworks/Helper",
                parent_pid=1,
            )
            baseline = _bootstrap._snapshot_diagnostic_reports(rdir)

            # New CfT helper report in suite window with parentPid=1 (launchd) -> CAUGHT!
            new_cft = rdir / "Google Chrome for Testing Helper (Aperitif Renderer)-2026-12-20-102844.ips"
            _write_fake_ips(
                new_cft,
                app_name="Google Chrome for Testing Helper (Aperitif Renderer)",
                proc_path="/Users/demo/*/Google Chrome for Testing.app/Contents/Frameworks/Helper",
                parent_pid=1,
            )

            # New CfT helper report BEFORE suite cutoff (stale mtime) -> ignored
            stale_cft = rdir / "Google Chrome for Testing Helper (Renderer)-2026-12-20-090000.ips"
            _write_fake_ips(
                stale_cft,
                app_name="Google Chrome for Testing Helper (Renderer)",
                proc_path="/Users/demo/*/Google Chrome for Testing.app/Contents/Frameworks/Helper",
                parent_pid=1,
            )
            os.utime(stale_cft, (now_ts - 600.0, now_ts - 600.0))

            # Unrelated app with parentPid=1 -> ignored
            other_app = rdir / "OtherBrowser Helper-2026-12-20-102845.ips"
            _write_fake_ips(
                other_app,
                app_name="OtherBrowser Helper",
                proc_path="/Applications/OtherBrowser.app/Contents/MacOS/OtherBrowser Helper",
                parent_pid=1,
            )

            hits = _bootstrap.find_new_test_diagnostic_reports(
                reports_dir=rdir,
                baseline=baseline,
                test_root=fake_root,
                runner_pid=my_pid,
                min_mtime=now_ts - 60.0,
            )
            self.assertEqual([h["file"] for h in hits], [new_cft.name], hits)
            self.assertEqual(hits[0]["match_reason"], "chrome_for_testing_in_suite_window")


if __name__ == "__main__":
    unittest.main()
