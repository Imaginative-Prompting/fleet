"""Failing-first tests for Item (4): safe launchctl helper refusing empty/whitespace/unknown labels
and grep enforcement that zero raw `launchctl ... gui/` calls remain anywhere in the repo.

Never invokes real `/bin/launchctl`.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import os
import plistlib
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SAFE_SH = REPO_ROOT / "tools" / "launchd" / "launchctl-safe.sh"

from fleetd import launchd  # noqa: E402


class SafeLaunchctlPythonTests(unittest.TestCase):
    def test_empty_whitespace_and_unknown_labels_refused_without_running_launchctl(self) -> None:
        bad_labels = [
            "",
            " ",
            "\t",
            "\n",
            "   com.imaginativeprompting.fleetd",
            "com.imaginativeprompting.fleetd ",
            "com.imaginativeprompting.fleetd\n",
            "com.imaginativeprompting.fleetd/extra",
            "/com.imaginativeprompting.fleetd",
            "..",
            "com.apple.Finder",
            "com.example.unknown",
            "com.imaginativeprompting.rehearsal.evil",  # rehearsal refused when allow_rehearsal=False
            "com.imaginative-prompting.vault",  # companion refused for bootout/kickstart/bootstrap
        ]
        spy = mock.Mock(side_effect=AssertionError("launchctl MUST NOT be invoked for refused label"))
        for bad in bad_labels:
            for action in ("bootout", "kickstart", "bootstrap"):
                with self.assertRaises(ValueError, msg=f"action={action} label={bad!r} must raise ValueError"):
                    launchd.launchctl_job(action, bad, plist="/tmp/fake.plist", run_fn=spy)
        self.assertEqual(spy.call_count, 0)

        # Empty/whitespace/unknown also refused for `print`
        for bad in ("", " ", "\t", "com.evil.job", "com.imaginativeprompting.fleetd/"):
            with self.assertRaises(ValueError, msg=f"print label={bad!r} must raise ValueError"):
                launchd.launchctl_job("print", bad, run_fn=spy)
        self.assertEqual(spy.call_count, 0)

        # Unknown action also refused without running launchctl
        with self.assertRaises(ValueError):
            launchd.launchctl_job("kill", "com.imaginativeprompting.fleetd", run_fn=spy)
        self.assertEqual(spy.call_count, 0)

    def test_allowlisted_labels_build_exact_safe_gui_target_and_validate_plist_label(self) -> None:
        seen: list[list[str]] = []

        def _fake_run(argv, **_kw):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory(prefix="fleet-launchd-test-") as td:
            pl_ok = Path(td) / "com.imaginativeprompting.fleetd.plist"
            pl_ok.write_bytes(plistlib.dumps({"Label": "com.imaginativeprompting.fleetd"}))
            pl_mismatch = Path(td) / "wrong.plist"
            pl_mismatch.write_bytes(plistlib.dumps({"Label": "com.evil.other"}))

            launchd.launchctl_job("print", "com.imaginativeprompting.fleetd", uid=501, launchctl_bin="/bin/launchctl", run_fn=_fake_run)
            launchd.launchctl_job("bootout", "com.imaginativeprompting.fleet-seats", uid=501, launchctl_bin="/bin/launchctl", run_fn=_fake_run)
            launchd.launchctl_job("kickstart", "com.imaginativeprompting.fleet-one-tap", uid=501, launchctl_bin="/bin/launchctl", run_fn=_fake_run)
            launchd.launchctl_job("bootstrap", "com.imaginativeprompting.fleetd", plist=pl_ok, uid=501, launchctl_bin="/bin/launchctl", run_fn=_fake_run)
            launchd.launchctl_job("print", "com.imaginative-prompting.vault", uid=501, allow_readonly_companion=True, launchctl_bin="/bin/launchctl", run_fn=_fake_run)
            launchd.launchctl_job("bootout", "com.imaginativeprompting.rehearsal.pins-pinned", uid=501, allow_rehearsal=True, launchctl_bin="/bin/launchctl", run_fn=_fake_run)

            # Bootstrap with mismatched plist Label MUST be refused with no launchctl call
            before = len(seen)
            with self.assertRaises(ValueError):
                launchd.launchctl_job("bootstrap", "com.imaginativeprompting.fleetd", plist=pl_mismatch, uid=501, run_fn=_fake_run)
            # Bootstrap with missing plist MUST be refused with no launchctl call
            with self.assertRaises(ValueError):
                launchd.launchctl_job("bootstrap", "com.imaginativeprompting.fleetd", plist="", uid=501, run_fn=_fake_run)
            self.assertEqual(len(seen), before)

        self.assertEqual(
            seen,
            [
                ["/bin/launchctl", "print", "gui/501/com.imaginativeprompting.fleetd"],
                ["/bin/launchctl", "bootout", "gui/501/com.imaginativeprompting.fleet-seats"],
                ["/bin/launchctl", "kickstart", "-k", "gui/501/com.imaginativeprompting.fleet-one-tap"],
                ["/bin/launchctl", "bootstrap", "gui/501", str(pl_ok)],
                ["/bin/launchctl", "print", "gui/501/com.imaginative-prompting.vault"],
                ["/bin/launchctl", "bootout", "gui/501/com.imaginativeprompting.rehearsal.pins-pinned"],
            ],
        )


class SafeLaunchctlShellTests(unittest.TestCase):
    def test_shell_helper_refuses_empty_whitespace_and_unknown_without_invoking_launchctl(self) -> None:
        self.assertTrue(SAFE_SH.is_file(), f"Missing {SAFE_SH}")
        with tempfile.TemporaryDirectory(prefix="fleet-launchd-sh-") as td:
            root = Path(td)
            spy_log = root / "spy.log"
            fake_bin = root / "bin"
            fake_bin.mkdir()
            spy_lc = fake_bin / "launchctl"
            spy_lc.write_text(f"#!/bin/sh\necho \"$@\" >> \"{spy_log}\"\nexit 0\n", encoding="utf-8")
            os.chmod(spy_lc, 0o755)
            env = dict(os.environ)
            env["PATH"] = f"{fake_bin}:/usr/bin:/bin"

            for shell in ("/bin/bash", "/bin/zsh"):
                for bad_cmd in (
                    f'. "{SAFE_SH}"; fleet_launchctl_job bootout ""',
                    f'. "{SAFE_SH}"; fleet_launchctl_job bootout "   "',
                    f'. "{SAFE_SH}"; fleet_launchctl_job bootout "com.unknown.job"',
                    f'. "{SAFE_SH}"; fleet_launchctl_job bootout "com.imaginative-prompting.vault"',
                    f'. "{SAFE_SH}"; fleet_launchctl_job bootstrap "com.imaginativeprompting.fleetd" ""',
                    f'. "{SAFE_SH}"; fleet_launchctl_job kill "com.imaginativeprompting.fleetd"',
                ):
                    r = subprocess.run([shell, "-c", bad_cmd], env=env, capture_output=True, text=True, timeout=10)
                    self.assertNotEqual(r.returncode, 0, msg=f"Should refuse ({shell}): {bad_cmd}")
                    self.assertIn("Refused", r.stderr)
            self.assertFalse(spy_log.exists(), f"launchctl spy should NEVER have run: {spy_log.read_text() if spy_log.exists() else ''}")

            # Bootstrap MUST check plist Label equals $label via plutil (refuse mismatched, missing, or corrupt plist)
            pl_mismatch = root / "wrong-label.plist"
            pl_mismatch.write_bytes(plistlib.dumps({"Label": "com.evil.other"}))
            pl_nolabel = root / "no-label.plist"
            pl_nolabel.write_bytes(plistlib.dumps({"Program": "/bin/echo"}))
            pl_corrupt = root / "corrupt.plist"
            pl_corrupt.write_text("not a plist <<<", encoding="utf-8")
            for shell in ("/bin/bash", "/bin/zsh"):
                for bad_pl in (pl_mismatch, pl_nolabel, pl_corrupt):
                    cmd = f'. "{SAFE_SH}"; fleet_launchctl_job bootstrap com.imaginativeprompting.fleetd "{bad_pl}"'
                    r = subprocess.run([shell, "-c", cmd], env=env, capture_output=True, text=True, timeout=10)
                    self.assertNotEqual(r.returncode, 0, msg=f"Should refuse plist ({shell}): {bad_pl.name}")
                    self.assertIn("Refused", r.stderr)
            self.assertFalse(spy_log.exists(), f"launchctl spy ran on bad plist: {spy_log.read_text() if spy_log.exists() else ''}")

            # Empty, non-numeric, or failing `id -u` MUST be refused before any launchctl call (never gui//...)
            for bad_id_script in (
                "#!/bin/sh\nexit 1\n",
                "#!/bin/sh\necho ''\nexit 0\n",
                "#!/bin/sh\necho 'not-a-uid'\nexit 0\n",
                "#!/bin/sh\necho '501 extra'\nexit 0\n",
            ):
                bad_bin = root / "bad_id_bin"
                bad_bin.mkdir(exist_ok=True)
                fake_id = bad_bin / "id"
                fake_id.write_text(bad_id_script, encoding="utf-8")
                os.chmod(fake_id, 0o755)
                bad_env = dict(env)
                bad_env["PATH"] = f"{bad_bin}:{fake_bin}:/usr/bin:/bin"
                for shell in ("/bin/bash", "/bin/zsh"):
                    for act in ("print", "bootout", "kickstart"):
                        cmd = f'. "{SAFE_SH}"; fleet_launchctl_job {act} com.imaginativeprompting.fleetd'
                        r = subprocess.run([shell, "-c", cmd], env=bad_env, capture_output=True, text=True, timeout=10)
                        self.assertNotEqual(r.returncode, 0, msg=f"Should refuse bad uid ({shell}, {act}): {bad_id_script!r}")
                        self.assertIn("Refused", r.stderr)
            self.assertFalse(spy_log.exists(), f"launchctl spy ran on bad uid: {spy_log.read_text() if spy_log.exists() else ''}")

            # Valid allowlisted calls DO run with exact gui/<uid>/<label>
            pl = root / "com.imaginativeprompting.fleetd.plist"
            pl.write_bytes(plistlib.dumps({"Label": "com.imaginativeprompting.fleetd"}))
            ok_cmd = (
                f'. "{SAFE_SH}"; '
                f'fleet_launchctl_job print com.imaginativeprompting.fleetd && '
                f'fleet_launchctl_job bootout com.imaginativeprompting.fleetd && '
                f'fleet_launchctl_job bootstrap com.imaginativeprompting.fleetd "{pl}" && '
                f'fleet_launchctl_job print com.imaginative-prompting.vault'
            )
            r_ok = subprocess.run(["/bin/zsh", "-c", ok_cmd], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r_ok.returncode, 0, msg=r_ok.stdout + r_ok.stderr)
            lines = spy_log.read_text(encoding="utf-8").splitlines()
            uid = os.getuid()
            self.assertEqual(
                lines,
                [
                    f"print gui/{uid}/com.imaginativeprompting.fleetd",
                    f"bootout gui/{uid}/com.imaginativeprompting.fleetd",
                    f"bootstrap gui/{uid} {pl}",
                    f"print gui/{uid}/com.imaginative-prompting.vault",
                ],
            )


class NoRawLaunchctlGuiGrepTests(unittest.TestCase):
    def test_no_raw_launchctl_gui_calls_remain_outside_safe_helpers(self) -> None:
        """Grep gate: every launchctl gui/ call across fleetd/, bin/, tools/, scripts/, install.sh goes through the safe helper."""
        allowed_helpers = {
            "fleetd/launchd.py",
            "tools/launchd/launchctl-safe.sh",
        }
        # Match any non-comment code line invoking launchctl with gui/
        raw_re = re.compile(r"""launchctl\b[^\n#]*\bgui/""")
        tracked = subprocess.check_output(["git", "-C", str(REPO_ROOT), "ls-files"], text=True).splitlines()
        offenders: list[str] = []
        for rel in tracked:
            if rel in allowed_helpers:
                continue
            if not (
                rel == "install.sh"
                or rel.startswith(("fleetd/", "bin/", "tools/", "scripts/"))
            ):
                continue
            p = REPO_ROOT / rel
            if not p.is_file():
                continue
            raw = p.read_bytes()
            if b"\x00" in raw[:8192]:
                continue
            lines = raw.decode("utf-8", errors="ignore").splitlines()
            code_lines: list[tuple[int, str]] = []
            for lineno, line in enumerate(lines, 1):
                stripped = line.lstrip()
                if stripped.startswith(("#", '"""', "'''")):
                    continue
                code_lines.append((lineno, stripped))
                if raw_re.search(line):
                    offenders.append(f"{rel}:{lineno}: {stripped[:140]}")
            # Also catch multi-line subprocess.run([\n "launchctl", ..., "gui/..."\n])
            for idx in range(len(code_lines)):
                window = " ".join(txt for _, txt in code_lines[idx : idx + 4])
                if raw_re.search(window):
                    ln0 = code_lines[idx][0]
                    tag = f"{rel}:{ln0}:"
                    if not any(o.startswith(tag) for o in offenders):
                        offenders.append(f"{rel}:{ln0} (multi-line): {window[:140]}")
        self.assertEqual(
            offenders,
            [],
            msg="Raw launchctl gui/ calls found outside fleetd/launchd.py and tools/launchd/launchctl-safe.sh:\n"
            + "\n".join(offenders),
        )


if __name__ == "__main__":
    unittest.main()
