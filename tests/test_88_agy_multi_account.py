"""Test 88: Multiple Antigravity accounts (agy, agy-2, ...) modeled on claude-1..4 and codex-N.

agy has no config-dir env and keeps its login in ONE macOS Keychain slot shared by every HOME, so an
extra account `agy-N` runs with its own HOME (`config_dir` = `<home>/.gemini/antigravity-cli`) and
`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`, which keeps its token in that state dir and off the Keychain.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import json
import os
import stat
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from fleetd import config, messaging, profiles, pty_host, spawner, usage

FORCE = "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"


class AgyMultiAccountTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-agy-multi-")
        self.root = Path(os.path.realpath(self._td.name))
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = str(self.root / "state")
        # A fake real home: the default agy account lives in it; agy-2's home sits inside it (like ~/.agy-2).
        self.real = self.root / "realhome"
        self.default_dir = self.real / ".gemini" / "antigravity-cli"
        self.default_dir.mkdir(parents=True)
        (self.real / "Documents").mkdir()
        (self.real / ".zshrc").write_text("# zsh\n")
        (self.real / ".gemini" / "config").mkdir()
        (self.real / ".gemini" / "GEMINI.md").write_text("")
        (self.default_dir / "settings.json").write_text(json.dumps({"model": "m", "trustedWorkspaces": []}))
        for d in ("mcp", "builtin", "bin", "conversations", "brain", "cache"):
            (self.default_dir / d).mkdir()
        (self.default_dir / "antigravity-oauth-token").write_text("DEFAULT-TOKEN-NEVER-SHARED")
        self.home2 = self.real / ".agy-2"
        self.dir2 = self.home2 / ".gemini" / "antigravity-cli"
        self.home3 = self.root / "elsewhere" / "agy-3"
        self.dir3 = self.home3 / ".gemini" / "antigravity-cli"
        self.accounts = [
            {"id": "claude-1", "cli": "claude", "config_dir": str(self.root / "c1"), "is_default": True, "enabled": True},
            {"id": "codex", "cli": "codex", "config_dir": str(Path.home() / ".codex"), "is_default": True, "enabled": True},
            {"id": "agy", "label": "Antigravity (20x)", "cli": "agy", "config_dir": str(self.default_dir), "is_default": True, "enabled": True},
            {"id": "agy-2", "label": "Antigravity 2", "cli": "agy", "config_dir": str(self.dir2), "is_default": False, "enabled": True},
            {"id": "agy-3", "label": "Antigravity 3", "cli": "agy", "config_dir": str(self.dir3), "is_default": False, "enabled": True},
        ]
        config.save_accounts(self.accounts)
        self.cwd = self.root / "proj"
        self.cwd.mkdir()
        self._patches = [mock.patch.object(m, "real_home", return_value=self.real) for m in (config, profiles, usage, messaging, pty_host)]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in self._patches:
            p.stop()
        if self._prev_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_state
        self._td.cleanup()

    def acc(self, aid: str) -> dict:
        return config.get_account(aid)


class ConfigTests(AgyMultiAccountTestBase):
    def test_dirs_homes_and_token_mode(self) -> None:
        self.assertFalse(config.agy_uses_file_tokens(self.acc("agy")))
        self.assertFalse(config.agy_uses_file_tokens(None))
        self.assertTrue(config.agy_uses_file_tokens(self.acc("agy-2")))
        self.assertEqual(config.agy_home_for_account(self.acc("agy")), self.real)
        self.assertEqual(config.agy_home_for_account(self.acc("agy-2")), self.home2)
        self.assertEqual(config.agy_home_for_account(self.acc("agy-3")), self.home3)
        self.assertEqual(config.account_cli("agy-2"), "agy")
        self.assertEqual(config.default_account_for_cli("agy"), "agy")

    def test_bad_config_dir_layout_refused(self) -> None:
        with self.assertRaises(ValueError):
            config.agy_home_for_account({"id": "agy-9", "cli": "agy", "config_dir": str(self.root / "flat-dir")})

    def test_subprocess_env_pins_home_and_file_tokens(self) -> None:
        base = {"PATH": "/bin", "HOME": "/somewhere", FORCE: "1"}
        d = config.agy_subprocess_env(self.acc("agy"), base=base)
        self.assertEqual(d["HOME"], str(self.real))
        self.assertNotIn(FORCE, d)
        self.assertEqual(d["PATH"], "/bin")
        e2 = config.agy_subprocess_env(self.acc("agy-2"), base={"PATH": "/bin"})
        self.assertEqual(e2["HOME"], str(self.home2))
        self.assertEqual(e2[FORCE], "1")

    def test_conversation_store_helpers(self) -> None:
        (self.default_dir / "conversations" / "conv-d.db").write_text("")
        self.dir2.mkdir(parents=True)
        (self.dir2 / "conversations").mkdir()
        (self.dir2 / "conversations" / "conv-2.db").write_text("")
        self.assertEqual(config.agy_conversation_owner("conv-d"), "agy")
        self.assertEqual(config.agy_conversation_owner("conv-2"), "agy-2")
        self.assertIsNone(config.agy_conversation_owner("nope"))
        self.assertIsNone(config.agy_conversation_owner("../escape"))
        self.assertTrue(config.agy_conversation_exists(self.acc("agy-2"), "conv-2"))
        self.assertFalse(config.agy_conversation_exists(self.acc("agy-2"), "conv-d"))
        self.assertFalse(config.agy_same_store(self.acc("agy"), self.acc("agy-2")))
        self.assertTrue(config.agy_same_store(self.acc("agy-2"), self.acc("agy-2")))

    def test_file_token_login_status(self) -> None:
        # No account home yet: answered without running agy at all.
        with mock.patch("subprocess.run") as m_run:
            st = config.agy_file_token_login_status(self.acc("agy-2"))
        m_run.assert_not_called()
        self.assertIs(st["logged_in"], False)
        self.assertIn("fleet accounts login agy-2", st["detail"])

        self.dir2.mkdir(parents=True)
        seen: dict = {}

        def _signed_in(cmd, **kw):
            seen["cmd"], seen["env"] = cmd, kw["env"]
            return mock.Mock(returncode=0, stdout="Signed in as second@example.com (Google OAuth).\n", stderr="")

        with mock.patch.object(config.os.path, "exists", return_value=True), mock.patch("subprocess.run", side_effect=_signed_in):
            st = config.agy_file_token_login_status(self.acc("agy-2"))
        self.assertEqual(seen["cmd"][1:], ["login", "--status"])
        self.assertEqual(seen["env"]["HOME"], str(self.home2))
        self.assertEqual(seen["env"][FORCE], "1")
        self.assertEqual((st["logged_in"], st["email"], st["token_storage"]), (True, "second@example.com", "file"))

        with mock.patch.object(config.os.path, "exists", return_value=True), \
             mock.patch("subprocess.run", return_value=mock.Mock(returncode=1, stdout="", stderr="Error: not signed in")):
            self.assertIs(config.agy_file_token_login_status(self.acc("agy-2"))["logged_in"], False)
        with mock.patch.object(config.os.path, "exists", return_value=True), mock.patch("subprocess.run", side_effect=OSError("boom")):
            self.assertIsNone(config.agy_file_token_login_status(self.acc("agy-2"))["logged_in"])


class AccountHomeTests(AgyMultiAccountTestBase):
    def test_home_links_real_home_but_keeps_its_own_state(self) -> None:
        home = profiles.ensure_agy_account_home(self.acc("agy-2"))
        self.assertEqual(home, self.home2)
        for d in (self.home2, self.home2 / ".gemini", self.dir2):
            self.assertTrue(d.is_dir() and not d.is_symlink(), d)
            self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o700)
        # Real-home entries resolve through links; the account home never links itself.
        self.assertEqual(os.readlink(self.home2 / "Documents"), str(self.real / "Documents"))
        self.assertEqual(os.readlink(self.home2 / ".zshrc"), str(self.real / ".zshrc"))
        self.assertFalse(os.path.lexists(self.home2 / ".agy-2"))
        self.assertEqual(os.readlink(self.home2 / ".gemini" / "config"), str(self.real / ".gemini" / "config"))
        # Only config is shared; the token, conversations and cache are the account's own.
        for name in profiles.AGY_SHARED_STATE_ENTRIES:
            self.assertEqual(os.readlink(self.dir2 / name), str(self.default_dir / name))
        for private in ("antigravity-oauth-token", "conversations", "brain", "cache"):
            self.assertFalse(os.path.lexists(self.dir2 / private), private)

    def test_refresh_is_idempotent_picks_up_new_entries_and_never_clobbers(self) -> None:
        profiles.ensure_agy_account_home(self.acc("agy-2"))
        (self.home2 / "local-only.txt").write_text("mine")
        (self.real / "local-only.txt").write_text("real")
        (self.real / ".newtool").mkdir()
        (self.real / ".zshrc").unlink()
        profiles.ensure_agy_account_home(self.acc("agy-2"))
        self.assertEqual((self.home2 / "local-only.txt").read_text(), "mine")
        self.assertEqual(os.readlink(self.home2 / ".newtool"), str(self.real / ".newtool"))
        self.assertFalse(os.path.lexists(self.home2 / ".zshrc"))  # our dangling link is cleaned up

    def test_default_account_needs_no_home(self) -> None:
        self.assertIsNone(profiles.ensure_agy_account_home(self.acc("agy")))
        self.assertFalse(self.home2.exists())

    def test_workspace_trust_writes_through_the_shared_settings(self) -> None:
        profiles.ensure_agy_account_home(self.acc("agy-2"))
        sp = config.agy_settings_path(self.acc("agy-2"))
        self.assertEqual(sp, self.default_dir / "settings.json")
        with mock.patch.object(profiles, "_backup_file", create=True):
            self.assertTrue(profiles.ensure_agy_workspace_trust(str(self.cwd), settings_path=sp))
        self.assertTrue((self.dir2 / "settings.json").is_symlink())
        self.assertIn(str(self.cwd), json.loads((self.default_dir / "settings.json").read_text())["trustedWorkspaces"])

    def test_shell_helpers_for_extra_agy_accounts(self) -> None:
        lines = profiles._agy_account_shell_helpers()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith(f"ag2() {{ HOME={self.home2} {FORCE}=1 FLEET_ACCOUNT=agy-2 command agy "))
        self.assertTrue(lines[1].startswith("ag3() "))


class ProbeAndLoginTests(AgyMultiAccountTestBase):
    def test_probe_uses_file_status_for_extra_accounts_and_logs_for_default(self) -> None:
        with mock.patch.object(profiles, "agy_file_token_login_status", return_value={"logged_in": True, "email": "b@example.com", "agy_home": "h", "token_storage": "file"}) as m_st:
            st = profiles._probe_agy_auth(self.acc("agy-2"))
        m_st.assert_called_once()
        self.assertEqual((st["logged_in"], st["plan"]), (True, "20x"))
        (self.default_dir / "cli.log").write_text("applyAuthResult: email=a@example.com, ok\n")
        with mock.patch.object(profiles, "agy_file_token_login_status") as m_st:
            st = profiles._probe_agy_auth(self.acc("agy"))
        m_st.assert_not_called()
        self.assertEqual((st["logged_in"], st["email"]), (True, "a@example.com"))

    def test_login_extra_account_is_isolated_and_default_unchanged(self) -> None:
        with mock.patch.object(profiles, "init_profiles", create=True), \
             mock.patch.object(profiles.subprocess, "call", return_value=0) as m_call:
            self.assertEqual(profiles.login_account("agy-2"), 0)
        args, kw = m_call.call_args
        self.assertEqual(args[0][1:], ["login"])
        self.assertEqual(kw["env"]["HOME"], str(self.home2))
        self.assertEqual(kw["env"][FORCE], "1")
        self.assertTrue(self.dir2.is_dir())

        with mock.patch.dict(os.environ, {FORCE: "1"}), \
             mock.patch.object(profiles.subprocess, "call", return_value=0) as m_call:
            profiles.login_account("agy")
        args, kw = m_call.call_args
        self.assertEqual(args[0][1:], ["acp", "--login"])
        self.assertEqual(kw["env"]["HOME"], str(self.real))
        self.assertNotIn(FORCE, kw["env"])

    def test_login_refuses_when_env_is_not_isolated(self) -> None:
        with mock.patch.object(profiles, "agy_subprocess_env", return_value={"HOME": str(self.home2)}), \
             mock.patch.object(profiles.subprocess, "call") as m_call:
            with self.assertRaises(RuntimeError):
                profiles.login_account("agy-2")
        m_call.assert_not_called()


class SpawnTests(AgyMultiAccountTestBase):
    def _build(self, account: str, **kw):
        return spawner.build_child_command(
            name="seat-g", cli="agy", account_id=account, cwd=str(self.cwd), role="worker", prompt="Go.", remote_control=False, **kw
        )

    def test_extra_account_launch_env_and_resume(self) -> None:
        argv, env = self._build("agy-2", resume_id="conv-2")
        self.assertEqual(env["HOME"], str(self.home2))
        self.assertEqual(env[FORCE], "1")
        self.assertEqual(argv[argv.index("--conversation") + 1], "conv-2")
        self.assertTrue((self.dir2 / "settings.json").is_symlink())
        self.assertIn(str(self.cwd), json.loads((self.default_dir / "settings.json").read_text())["trustedWorkspaces"])

    def test_default_account_launch_env_untouched(self) -> None:
        _, env = self._build("agy")
        self.assertNotIn("HOME", env)
        self.assertNotIn(FORCE, env)

    def test_pty_and_headless_commands_carry_the_account_env(self) -> None:
        cmd = spawner.build_pty_shell_command(name="seat-g", cli="agy", account_id="agy-2", cwd=str(self.cwd), role="worker", resume_id="conv-2")
        self.assertIn(f"--env HOME={self.home2}", cmd)
        self.assertIn(f"--env {FORCE}=1", cmd)
        import threading
        from fleetd import seatd

        captured: dict = {}

        class _FakeProc:
            pid = 4343

            def poll(self):
                return 0

        def _fake_popen(c, **kw):
            captured["cmd"] = c
            return _FakeProc()

        daemon = seatd.SeatDaemon(
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
            popen_fn=_fake_popen,
        )
        daemon.start_listening()
        t = threading.Thread(target=daemon.serve_forever, daemon=True)
        t.start()
        try:
            spawner.spawn_headless_pty(name="seat-g", cli="agy", account_id="agy-2", cwd=str(self.cwd), role="worker", resume_id="conv-2")
        finally:
            daemon.stop()
            t.join(timeout=3.0)
        self.assertIn(f"HOME={self.home2}", captured["cmd"])
        self.assertIn(f"{FORCE}=1", captured["cmd"])


class PreflightAndResumeGuardTests(AgyMultiAccountTestBase):
    def _spawn(self, **kw):
        base = dict(name="seat-g", cli="agy", cwd=str(self.cwd), owner_token=config.get_or_create_auth_token(), skip_iterm=True, headless=True)
        base.update(kw)
        return spawner.spawn_session(**base)

    def test_signed_out_extra_account_refused_before_any_launch(self) -> None:
        with mock.patch.object(spawner, "_spawn_session_body") as m_body:
            with self.assertRaises(ValueError) as cm:
                self._spawn(account="agy-2")
        self.assertIn("fleet accounts login agy-2", str(cm.exception))
        m_body.assert_not_called()
        self.dir2.mkdir(parents=True)
        with mock.patch.object(spawner, "agy_file_token_login_status", return_value={"logged_in": False, "agy_home": str(self.home2)}), \
             mock.patch.object(spawner, "_spawn_session_body") as m_body:
            with self.assertRaises(ValueError) as cm:
                self._spawn(account="agy-2")
        self.assertIn("not signed in", str(cm.exception))
        m_body.assert_not_called()

    def test_signed_in_or_unknown_passes_and_default_never_probes(self) -> None:
        self.dir2.mkdir(parents=True)
        for answer in (True, None):
            with mock.patch.object(spawner, "agy_file_token_login_status", return_value={"logged_in": answer}), \
                 mock.patch.object(spawner, "_spawn_session_body", return_value={"ok": True}) as m_body:
                self._spawn(account="agy-2")
            self.assertEqual(m_body.call_args.kwargs["account"], "agy-2")
        with mock.patch.object(spawner, "agy_file_token_login_status") as m_st, \
             mock.patch.object(spawner, "_spawn_session_body", return_value={"ok": True}):
            self._spawn(account="agy")
            self._spawn(account="agy-2", dry_run=True)
        m_st.assert_not_called()

    def test_resume_of_another_accounts_conversation_refused(self) -> None:
        (self.default_dir / "conversations" / "conv-d.db").write_text("")
        self.dir2.mkdir(parents=True)
        (self.dir2 / "conversations").mkdir()
        (self.dir2 / "conversations" / "conv-2.db").write_text("")
        old = {"name": "old-seat", "cli": "agy", "account": "agy", "session_id": "conv-d", "cwd": str(self.cwd)}
        with mock.patch.object(spawner, "agy_file_token_login_status", return_value={"logged_in": True}), \
             mock.patch.object(spawner, "find_exact_session", side_effect=lambda n: old if n == "old-seat" else None), \
             mock.patch.object(spawner, "_stop_migrated_session") as m_stop, \
             mock.patch.object(spawner, "_spawn_session_body") as m_body:
            with self.assertRaises(ValueError) as cm:
                self._spawn(name="old-seat", account="agy-2", migrate_from="old-seat")
            self.assertIn("fleet reopen old-seat --account agy-2", str(cm.exception))
            with self.assertRaises(ValueError):
                self._spawn(account="agy-2", resume_id="conv-d")
        m_stop.assert_not_called()
        m_body.assert_not_called()
        # Its own conversations and unknown ids still resume.
        with mock.patch.object(spawner, "agy_file_token_login_status", return_value={"logged_in": True}), \
             mock.patch.object(spawner, "_spawn_session_body", return_value={"ok": True}) as m_body:
            self._spawn(account="agy-2", resume_id="conv-2")
            self._spawn(account="agy-2", resume_id="conv-unknown")
            self._spawn(account="agy", resume_id="conv-d")
        self.assertEqual(m_body.call_count, 3)


class ReopenTests(AgyMultiAccountTestBase):
    def test_reopen_on_other_account_hands_off_to_the_old_transcript(self) -> None:
        logs = self.default_dir / "brain" / "conv-d" / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        (logs / "transcript.jsonl").write_text('{"x":1}\n')
        (self.default_dir / "conversations" / "conv-d.db").write_text("")
        spawner._record_manifest({"name": "keeper", "cli": "agy", "account": "agy", "cwd": str(self.cwd), "session_id": "conv-d", "status": "parked"})
        tok = config.get_or_create_auth_token()
        with mock.patch.object(spawner, "spawn_session", return_value={"ok": True}) as m_spawn:
            spawner.reopen_session("keeper", owner_token=tok, account="agy-2")
        kw = m_spawn.call_args.kwargs
        self.assertEqual((kw["cli"], kw["account"], kw["resume_id"]), ("agy", "agy-2", None))
        self.assertIn(str(logs / "transcript.jsonl"), kw["prompt"])
        self.assertIn("conv-d", kw["prompt"])

    def test_reopen_on_same_account_resumes(self) -> None:
        self.dir2.mkdir(parents=True)
        (self.dir2 / "conversations").mkdir()
        (self.dir2 / "conversations" / "conv-2.db").write_text("")
        spawner._record_manifest({"name": "keeper2", "cli": "agy", "account": "agy-2", "cwd": str(self.cwd), "session_id": "conv-2", "status": "parked"})
        tok = config.get_or_create_auth_token()
        with mock.patch.object(spawner, "spawn_session", return_value={"ok": True}) as m_spawn:
            spawner.reopen_session("keeper2", owner_token=tok)
        kw = m_spawn.call_args.kwargs
        self.assertEqual((kw["account"], kw["resume_id"]), ("agy-2", "conv-2"))


class PtyHostTests(AgyMultiAccountTestBase):
    def test_default_child_gets_real_home_and_no_file_flag(self) -> None:
        base = {"HOME": "/stray/home", FORCE: "1", "PATH": "/bin"}
        env = pty_host.build_child_env(base, {}, name="g", cli="agy", account="agy", role="worker")
        self.assertEqual(env["HOME"], str(self.real))
        self.assertNotIn(FORCE, env)
        env2 = pty_host.build_child_env(base, {"HOME": str(self.home2), FORCE: "1"}, name="g", cli="agy", account="agy-2", role="worker")
        self.assertEqual((env2["HOME"], env2[FORCE], env2["FLEET_ACCOUNT"]), (str(self.home2), "1", "agy-2"))
        env3 = pty_host.build_child_env(base, {}, name="c", cli="codex", account="codex", role="worker")
        self.assertEqual(env3["HOME"], "/stray/home")  # other CLIs untouched

    def test_ai_credits_recorded_per_account(self) -> None:
        config.ensure_dirs()
        (config.get_state_dir() / "usage").mkdir(parents=True, exist_ok=True)
        pty_host.PtyHost._maybe_record_agy_usage(types.SimpleNamespace(account="agy-2"), "AI Credits: 12.5")
        pty_host.PtyHost._maybe_record_agy_usage(types.SimpleNamespace(account="agy"), "AI Credits: 3")
        ud = config.get_state_dir() / "usage"
        self.assertEqual(json.loads((ud / "agy-2.json").read_text())["ai_credits"], 12.5)
        self.assertEqual(json.loads((ud / "agy.json").read_text())["ai_credits"], 3.0)


class UsageTests(AgyMultiAccountTestBase):
    def test_signed_out_extra_account_never_probes_usage(self) -> None:
        with mock.patch.object(usage, "agy_file_token_login_status", return_value={"logged_in": False}), \
             mock.patch.object(usage, "_query_agy_usage") as m_q, \
             mock.patch.object(usage.subprocess, "run") as m_run:
            out = usage._agy_usage(self.acc("agy-2"), force_refresh=True)
        m_q.assert_not_called()
        self.assertFalse([c for c in m_run.call_args_list if "remote-control" in list(c.args[0] if c.args else [])])
        self.assertEqual((out["id"], out["label"], out["logged_in"], out["plan"]), ("agy-2", "Antigravity 2", False, None))
        self.assertIn("fleet accounts login agy-2", out["note"])
        self.assertTrue((config.get_state_dir() / "usage" / "agy-2-cache.json").exists())

    def test_signed_in_extra_account_probes_under_its_own_env(self) -> None:
        seen: dict = {}

        def _fake_run(cmd, **kw):
            seen["cmd"], seen["env"] = cmd, kw.get("env") or {}
            return mock.Mock(returncode=0, stdout="{}", stderr="")

        with mock.patch.object(usage, "agy_file_token_login_status", return_value={"logged_in": True, "email": "b@example.com"}), \
             mock.patch.object(usage.os.path, "exists", return_value=True), \
             mock.patch.object(usage.subprocess, "run", side_effect=_fake_run), \
             mock.patch.object(usage, "_parse_agy_usage_json", return_value={"five_hour_pct": 10.0, "seven_day_pct": 40.0}):
            out = usage._agy_usage(self.acc("agy-2"), force_refresh=True)
        self.assertEqual(seen["cmd"][1:3], ["-p", "/usage"])
        self.assertEqual(seen["env"]["HOME"], str(self.home2))
        self.assertEqual(seen["env"][FORCE], "1")
        self.assertEqual((out["five_hour_pct"], out["seven_day_pct"], out["logged_in"]), (10.0, 40.0, True))

    def test_cache_of_another_account_is_ignored(self) -> None:
        ud = config.get_state_dir() / "usage"
        ud.mkdir(parents=True, exist_ok=True)
        import time

        (ud / "agy-2-cache.json").write_text(json.dumps({"id": "agy", "five_hour_pct": 99.0, "updated_at": time.time()}))
        with mock.patch.object(usage, "agy_file_token_login_status", return_value={"logged_in": False}):
            out = usage._agy_usage(self.acc("agy-2"))
        self.assertIsNone(out["five_hour_pct"])

    def test_activity_counts_only_the_accounts_own_conversations(self) -> None:
        import time

        (self.default_dir / "conversations" / "a.db").write_text("")
        self.dir2.mkdir(parents=True)
        (self.dir2 / "conversations").mkdir()
        for n in ("b.db", "c.db"):
            (self.dir2 / "conversations" / n).write_text("")
        now = time.time()
        self.assertEqual(usage._count_agy_recent_conversations(now, self.acc("agy-2")), (2, 2))
        self.assertEqual(usage._count_agy_recent_conversations(now, self.acc("agy")), (1, 1))


class MessagingTests(AgyMultiAccountTestBase):
    def test_transcript_found_in_the_accounts_own_store(self) -> None:
        logs = self.dir2 / "brain" / "conv-2" / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        (logs / "transcript.jsonl").write_text('{"x":1}\n')
        got = messaging._agy_transcript_path({"name": "g", "cli": "agy", "account": "agy-2", "session_id": "conv-2"})
        self.assertEqual(got, logs / "transcript.jsonl")
        self.assertIsNone(messaging._agy_transcript_path({"name": "g", "cli": "agy", "account": "agy", "session_id": "conv-2"}))


if __name__ == "__main__":
    unittest.main()
