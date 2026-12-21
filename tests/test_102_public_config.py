"""Tests for portable, personal-path-free defaults in fleetd/config.py."""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class PublicConfigTests(unittest.TestCase):
    def test_config_source_has_no_hardcoded_user_home_paths(self) -> None:
        src = (REPO_ROOT / "fleetd" / "config.py").read_text(encoding="utf-8")
        self.assertNotIn("/Users/", src)
        self.assertNotIn("imaginative" + "-prompting", src)

    def test_defaults_resolve_from_clean_home_and_settings_overrides(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fleet-clean-home-") as td:
            home = Path(td)
            state_dir = home / ".ip-fleet"
            ws_dir = home / "Documents" / "GitHub"
            (ws_dir / "alpha-repo").mkdir(parents=True)
            (ws_dir / "beta-repo").mkdir(parents=True)

            env = {
                "HOME": str(home),
                "FLEET_STATE_DIR": str(state_dir),
                "PATH": "/usr/bin:/bin",
                "PYTHONPATH": str(REPO_ROOT),
            }
            code = """
import json
from fleetd import config
print(json.dumps({
    "claude_bin": config.CLAUDE_BIN,
    "codex_bin": config.CODEX_BIN,
    "agy_bin": config.AGY_BIN,
    "github_root": str(config.GITHUB_ROOT),
    "primary": str(config.get_primary_workspace()) if config.get_primary_workspace() else None,
    "gpu": str(config.get_gpu_script()) if config.get_gpu_script() else None,
    "gpu_exists": config.GPU_PY.exists(),
    "im_exists": config.IM_PROMPTING_ROOT.is_dir(),
    "real_home": str(config.real_home()),
    "workspaces": config.list_workspaces(),
    "projects": config.load_projects_config(),
    "enabled_accounts": [a["id"] for a in config.load_accounts() if a.get("enabled")],
    "all_accounts": [a["id"] for a in config.load_accounts()],
}))
"""
            r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
            info = json.loads(r.stdout.strip())
            self.assertEqual(info["claude_bin"], str(home / ".local" / "bin" / "claude"))
            self.assertEqual(info["agy_bin"], str(home / ".local" / "bin" / "agy"))
            self.assertEqual(info["github_root"], str(ws_dir))
            self.assertIsNone(info["primary"])
            self.assertIsNone(info["gpu"])
            self.assertFalse(info["gpu_exists"])
            self.assertFalse(info["im_exists"])
            self.assertEqual(info["real_home"], str(home))
            self.assertEqual(info["workspaces"], [str(ws_dir / "alpha-repo"), str(ws_dir / "beta-repo")])
            self.assertEqual(info["projects"], {})
            self.assertEqual(info["enabled_accounts"], ["claude-1", "codex", "agy"])
            self.assertIn("claude-2", info["all_accounts"])
            self.assertIn("codex-2", info["all_accounts"])

            # Verify settings.json overrides work for workspaces_root, primary_workspace, gpu_script, projects.json
            custom_primary = home / "custom-mono"
            custom_primary.mkdir()
            custom_gpu = custom_primary / "gpu.py"
            custom_gpu.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            (state_dir / "settings.json").write_text(
                json.dumps({
                    "workspaces_root": str(ws_dir),
                    "primary_workspace": str(custom_primary),
                    "gpu_script": str(custom_gpu),
                }),
                encoding="utf-8",
            )
            (state_dir / "projects.json").write_text(
                json.dumps({"alpha": {"name": "Alpha", "tint": "#4f82e8"}}),
                encoding="utf-8",
            )
            r2 = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
            info2 = json.loads(r2.stdout.strip())
            self.assertEqual(info2["primary"], str(custom_primary))
            self.assertEqual(info2["gpu"], str(custom_gpu))
            self.assertTrue(info2["gpu_exists"])
            self.assertTrue(info2["im_exists"])
            self.assertEqual(info2["workspaces"][0], str(custom_primary))
            self.assertEqual(info2["projects"], {"alpha": {"name": "Alpha", "tint": "#4f82e8"}})


if __name__ == "__main__":
    unittest.main()
