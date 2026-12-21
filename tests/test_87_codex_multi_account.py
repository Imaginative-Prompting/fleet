"""Test 87: Multiple Codex accounts (codex, codex-2, ...) modeled on Claude's per-profile config dirs.

Each Codex account's `config_dir` is its CODEX_HOME, exactly as a Claude account's `config_dir` is its
CLAUDE_CONFIG_DIR: spawn, resume, migrate, reopen, auth probe, login and usage all run under it.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401


import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fleetd import config, messaging, profiles, pty_host, server, spawner, usage

REAL_CODEX_HOME = str(Path.home() / ".codex")


class CodexMultiAccountTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fleet-codex-multi-")
        self.root = Path(os.path.realpath(self._td.name))
        self._prev_state = os.environ.get("FLEET_STATE_DIR")
        os.environ["FLEET_STATE_DIR"] = str(self.root / "state")
        self.home2 = self.root / "codex-2-home"
        self.home3 = self.root / "codex-3-home"
        self.home2.mkdir()
        self.home3.mkdir()
        self.accounts = [
            {"id": "claude-1", "label": "Claude 1", "cli": "claude", "config_dir": str(self.root / "c1"), "is_default": True, "enabled": True},
            {"id": "codex", "label": "Codex (20x)", "cli": "codex", "config_dir": REAL_CODEX_HOME, "is_default": True, "enabled": True},
            {"id": "codex-2", "label": "Codex 2 (20x)", "cli": "codex", "config_dir": str(self.home2), "is_default": False, "enabled": True},
            {"id": "codex-3", "label": "Codex 3", "cli": "codex", "config_dir": str(self.home3), "is_default": False, "enabled": True},
            {"id": "agy", "label": "AGY", "cli": "agy", "config_dir": str(self.root / "agy"), "is_default": True, "enabled": True},
        ]
        config.save_accounts(self.accounts)
        self.cwd = self.root / "proj"
        self.cwd.mkdir()

    def tearDown(self) -> None:
        if self._prev_state is None:
            os.environ.pop("FLEET_STATE_DIR", None)
        else:
            os.environ["FLEET_STATE_DIR"] = self._prev_state
        self._td.cleanup()


class ConfigHelpersTests(CodexMultiAccountTestBase):
    def test_defaults_include_codex_2_with_its_own_home(self) -> None:
        by_id = {a["id"]: a for a in config.DEFAULT_ACCOUNTS}
        self.assertEqual(by_id["codex-2"]["cli"], "codex")
        self.assertEqual(by_id["codex-2"]["config_dir"], str(Path.home() / ".codex-2"))
        self.assertEqual(by_id["codex-2"]["label"], "Codex 2")
        self.assertFalse(by_id["codex-2"]["is_default"])
        self.assertTrue(by_id["codex"]["is_default"])

    def test_default_account_and_account_cli(self) -> None:
        self.assertEqual(config.default_account_for_cli("codex"), "codex")
        self.assertEqual(config.default_account_for_cli("claude"), "claude-1")
        self.assertEqual(config.default_account_for_cli("agy"), "agy")
        self.assertEqual(config.account_cli("codex-2"), "codex")
        self.assertEqual(config.account_cli("codex-3"), "codex")
        self.assertEqual(config.account_cli("claude-1"), "claude")
        self.assertIsNone(config.account_cli("nope"))
        self.assertIsNone(config.account_cli(None))

    def test_subprocess_env_pins_or_strips_codex_home(self) -> None:
        base = {"PATH": "/usr/bin", "CODEX_HOME": "/somewhere/else"}
        env_default = config.codex_subprocess_env(config.get_account("codex"), base=base)
        self.assertNotIn("CODEX_HOME", env_default)
        self.assertEqual(env_default["PATH"], "/usr/bin")
        env2 = config.codex_subprocess_env(config.get_account("codex-2"), base=base)
        self.assertEqual(env2["CODEX_HOME"], str(self.home2))
        self.assertNotIn("CODEX_HOME", config.codex_subprocess_env(None, base=base))

    def test_codex_homes_dedupes_by_real_path(self) -> None:
        link = self.root / "codex-2-link"
        link.symlink_to(self.home2)
        accts = self.accounts + [{"id": "codex-alias", "cli": "codex", "config_dir": str(link)}]
        config.save_accounts(accts)
        homes = [os.path.realpath(str(h)) for h in config.codex_homes()]
        self.assertEqual(homes[0], os.path.realpath(REAL_CODEX_HOME))
        self.assertEqual(homes.count(os.path.realpath(str(self.home2))), 1)
        self.assertIn(os.path.realpath(str(self.home3)), homes)

    def test_config_toml_path_follows_shared_symlink(self) -> None:
        shared = self.root / "shared-config.toml"
        shared.write_text("model = \"x\"\n")
        (self.home2 / "config.toml").symlink_to(shared)
        self.assertEqual(config.codex_config_toml_path(self.home2), Path(os.path.realpath(shared)))
        self.assertEqual(config.codex_config_toml_path(self.home3), self.home3 / "config.toml")


class SpawnCommandTests(CodexMultiAccountTestBase):
    def _build(self, account: str, **kw):
        with mock.patch.object(spawner, "ensure_codex_workspace_trust") as m_trust:
            argv, env = spawner.build_child_command(
                name="seat-x",
                cli="codex",
                account_id=account,
                cwd=str(self.cwd),
                role="worker",
                prompt="Do it.",
                remote_control=True,
                **kw,
            )
        return argv, env, m_trust

    def test_fresh_and_resume_pin_codex_home_for_non_default_accounts(self) -> None:
        argv, env, m_trust = self._build("codex-2")
        self.assertEqual(env["CODEX_HOME"], str(self.home2))
        self.assertEqual(env["FLEET_SESSION_NAME"], "seat-x")
        self.assertNotIn("resume", argv)
        self.assertEqual(m_trust.call_args.kwargs["config_path"], self.home2 / "config.toml")

        argv_r, env_r, _ = self._build("codex-3", resume_id="01a2-thread")
        self.assertEqual(env_r["CODEX_HOME"], str(self.home3))
        self.assertEqual(argv_r[1], "resume")
        self.assertEqual(argv_r[-1], "01a2-thread")

    def test_fleet_codex_seats_never_check_for_updates(self) -> None:
        for acct, resume in (("codex", None), ("codex-2", None), ("codex-2", "thread-z"), ("codex", "thread-z")):
            argv, _, _ = self._build(acct, resume_id=resume)
            pairs = list(zip(argv, argv[1:]))
            self.assertIn(("-c", "check_for_update_on_startup=false"), pairs, (acct, resume))
            if resume:
                self.assertEqual(argv[-1], resume)

    def test_default_codex_account_never_carries_codex_home(self) -> None:
        argv, env, m_trust = self._build("codex", extra_env=["CODEX_HOME=/stray/home", "FOO=1"])
        self.assertNotIn("CODEX_HOME", env)
        self.assertEqual(env["FOO"], "1")
        self.assertEqual(m_trust.call_args.kwargs["config_path"], config.codex_config_toml_path(REAL_CODEX_HOME))

    def test_account_wins_over_caller_codex_home(self) -> None:
        _, env, _ = self._build("codex-2", extra_env=["CODEX_HOME=/stray/home"])
        self.assertEqual(env["CODEX_HOME"], str(self.home2))

    def test_wrong_cli_account_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._build("claude-1")

    def test_pty_shell_and_headless_commands_pass_codex_home_to_pty_host(self) -> None:
        with mock.patch.object(spawner, "ensure_codex_workspace_trust"):
            cmd = spawner.build_pty_shell_command(
                name="seat-x",
                cli="codex",
                account_id="codex-2",
                cwd=str(self.cwd),
                role="worker",
                resume_id="thread-1",
            )
        self.assertIn(f"--env CODEX_HOME={self.home2}", cmd)
        self.assertIn("--account codex-2", cmd)

        import threading
        from fleetd import seatd

        captured: dict = {}

        class _FakeProc:
            pid = 4242

            def poll(self):
                return 0

        def _fake_popen(cmd_list, **kw):
            captured["cmd"] = cmd_list
            return _FakeProc()

        daemon = seatd.SeatDaemon(
            peer_authorizer=lambda _c: (True, "ok", {"peer_pid": os.getpid()}),
            popen_fn=_fake_popen,
        )
        daemon.start_listening()
        t = threading.Thread(target=daemon.serve_forever, daemon=True)
        t.start()
        try:
            with mock.patch.object(spawner, "ensure_codex_workspace_trust"):
                spawner.spawn_headless_pty(
                    name="seat-x", cli="codex", account_id="codex-2", cwd=str(self.cwd), role="worker", resume_id="thread-1"
                )
        finally:
            daemon.stop()
            t.join(timeout=3.0)
        self.assertIn(f"CODEX_HOME={self.home2}", captured["cmd"])
        self.assertIn("codex-2", captured["cmd"])


class PtyHostEnvTests(unittest.TestCase):
    def test_codex_without_account_home_strips_inherited_codex_home(self) -> None:
        base = {"CODEX_HOME": "/inherited", "PATH": "/bin", "SSH_TTY": "x"}
        env = pty_host.build_child_env(base, {"FLEET_SESSION_NAME": "s"}, name="s", cli="codex", account="codex", role="worker")
        self.assertNotIn("CODEX_HOME", env)
        self.assertNotIn("SSH_TTY", env)
        self.assertEqual(env["FLEET_ACCOUNT"], "codex")

    def test_codex_account_home_is_applied(self) -> None:
        env = pty_host.build_child_env(
            {"CODEX_HOME": "/inherited"}, {"CODEX_HOME": "/h/.codex-2"}, name="s", cli="codex", account="codex-2", role="worker"
        )
        self.assertEqual(env["CODEX_HOME"], "/h/.codex-2")
        self.assertEqual(env["FLEET_ACCOUNT"], "codex-2")
        self.assertEqual(env["FLEET_CLI"], "codex")

    def test_codex_hooks_review_dialog_is_a_blocking_dialog(self) -> None:
        screen = ("Hooks eed review2 hooks are new or changed.Hooks can run outside the sandbox after you trust them."
                  "› 1. Review hooks 2.Trustallandcontinue3.Continuewithouttrusting(hookswon'trun)enter confirm · esc skip")
        labels = [label for pat, label in pty_host.BLOCKING_DIALOG_PATTERNS if pat.search(screen)]
        self.assertEqual(labels, ["Review hooks (Codex)"])
        self.assertFalse(any(pat.search("› Ask Codex to do anything  ? for shortcuts") for pat, _ in pty_host.BLOCKING_DIALOG_PATTERNS))
        update = "✨ Update available! 0.177.3 -> 0.177.4 › 1. Update now 2. Skip 3. Skip until next version Press enter to continue"
        self.assertEqual([lb for pat, lb in pty_host.BLOCKING_DIALOG_PATTERNS if pat.search(update)], ["Update available (Codex)"])

    def test_other_clis_untouched(self) -> None:
        env = pty_host.build_child_env({"CODEX_HOME": "/x"}, {}, name="s", cli="claude", account="claude-1", role="worker")
        self.assertEqual(env["CODEX_HOME"], "/x")


class SpawnPreflightAndInheritanceTests(CodexMultiAccountTestBase):
    def _spawn(self, **kw):
        tok = config.get_or_create_auth_token()
        base = dict(name="seat-x", cli="codex", cwd=str(self.cwd), owner_token=tok, skip_iterm=True, headless=True)
        base.update(kw)
        return spawner.spawn_session(**base)

    def test_bad_target_account_refused_before_migrated_seat_is_stopped(self) -> None:
        old = {"name": "old-seat", "cli": "codex", "account": "codex", "session_id": "t-1", "cwd": str(self.cwd)}
        for bad in ("nope", "claude-1"):
            with mock.patch.object(spawner, "find_exact_session", side_effect=lambda n: old if n == "old-seat" else None), \
                 mock.patch.object(spawner, "_stop_migrated_session") as m_stop, \
                 mock.patch.object(spawner, "_spawn_session_body") as m_body:
                with self.assertRaises(ValueError):
                    self._spawn(account=bad, migrate_from="old-seat")
                m_stop.assert_not_called()
                m_body.assert_not_called()

    def test_missing_codex_home_refused(self) -> None:
        accts = [a for a in self.accounts if a["id"] != "codex-3"] + [
            {"id": "codex-3", "cli": "codex", "config_dir": str(self.root / "does-not-exist")}
        ]
        config.save_accounts(accts)
        with mock.patch.object(spawner, "_spawn_session_body") as m_body:
            with self.assertRaises(ValueError) as cm:
                self._spawn(account="codex-3")
        self.assertIn("does not exist", str(cm.exception))
        m_body.assert_not_called()

    def test_logged_out_target_refused_on_migrate_only(self) -> None:
        old = {"name": "old-seat", "cli": "codex", "account": "codex", "session_id": "t-1", "cwd": str(self.cwd)}
        seen_env: dict = {}

        def _fake_run(cmd, **kw):
            seen_env.update(kw.get("env") or {})
            return mock.Mock(returncode=1, stdout="Not logged in", stderr="")

        with mock.patch.object(spawner, "find_exact_session", side_effect=lambda n: old if n == "old-seat" else None), \
             mock.patch.object(spawner.os.path, "exists", return_value=True), \
             mock.patch.object(spawner.subprocess, "run", side_effect=_fake_run), \
             mock.patch.object(spawner, "_stop_migrated_session") as m_stop, \
             mock.patch.object(spawner, "_spawn_session_body") as m_body:
            with self.assertRaises(ValueError) as cm:
                self._spawn(account="codex-2", migrate_from="old-seat")
        self.assertIn("not logged in", str(cm.exception))
        self.assertEqual(seen_env.get("CODEX_HOME"), str(self.home2))
        m_stop.assert_not_called()
        m_body.assert_not_called()

        # A fresh (non-migrate) spawn doesn't pay for the login probe.
        with mock.patch.object(spawner.subprocess, "run") as m_run, \
             mock.patch.object(spawner, "_spawn_session_body", return_value={"ok": True}) as m_body2:
            self._spawn(account="codex-2")
        login_calls = [c for c in m_run.call_args_list if c.args and list(c.args[0])[1:3] == ["login", "status"]]
        self.assertEqual(login_calls, [])
        self.assertEqual(m_body2.call_args.kwargs["account"], "codex-2")

    def test_same_cli_migrate_without_account_stays_on_source_account(self) -> None:
        old = {"name": "old-seat", "cli": "codex", "account": "codex-2", "session_id": "t-9", "cwd": str(self.cwd)}
        with mock.patch.object(spawner, "find_exact_session", side_effect=lambda n: old if n == "old-seat" else None), \
             mock.patch.object(spawner.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="Logged in", stderr="")), \
             mock.patch.object(spawner, "_spawn_session_body", return_value={"ok": True}) as m_body:
            self._spawn(name="old-seat", migrate_from="old-seat", cwd="")
        self.assertEqual(m_body.call_args.kwargs["account"], "codex-2")

        with mock.patch.object(spawner, "_spawn_session_body", return_value={"ok": True}) as m_body:
            self._spawn(name="fresh-seat")
        self.assertEqual(m_body.call_args.kwargs["account"], "codex")


class ReopenTests(CodexMultiAccountTestBase):
    def _park(self, entry: dict) -> None:
        spawner._record_manifest(entry)

    def test_reopen_parked_codex_2_resumes_on_codex_2(self) -> None:
        self._park({"name": "film-a", "cli": "codex", "account": "codex-2", "cwd": str(self.cwd), "role": "worker",
                    "model": "gpt-6.2-astra", "effort": "high", "session_id": "thread-a", "status": "parked"})
        tok = config.get_or_create_auth_token()
        with mock.patch.object(spawner, "spawn_session", return_value={"ok": True}) as m_spawn:
            spawner.reopen_session("film-a", owner_token=tok)
        kw = m_spawn.call_args.kwargs
        self.assertEqual((kw["cli"], kw["account"], kw["resume_id"]), ("codex", "codex-2", "thread-a"))
        self.assertEqual((kw["model"], kw["effort"]), ("gpt-6.2-astra", "high"))
        self.assertFalse(kw["remote_control"])

    def test_reopen_with_account_moves_codex_seat_and_implies_cli(self) -> None:
        self._park({"name": "film-b", "cli": "codex", "account": "codex", "cwd": str(self.cwd), "session_id": "thread-b", "status": "parked"})
        tok = config.get_or_create_auth_token()
        with mock.patch.object(spawner, "spawn_session", return_value={"ok": True}) as m_spawn:
            spawner.reopen_session("film-b", owner_token=tok, account="codex-2")
        kw = m_spawn.call_args.kwargs
        self.assertEqual((kw["cli"], kw["account"], kw["resume_id"]), ("codex", "codex-2", "thread-b"))

    def test_manifest_relaunch_without_account_uses_cli_default(self) -> None:
        with mock.patch.object(spawner, "ensure_codex_workspace_trust"):
            argv, env = spawner.build_child_command(
                name="x", cli="codex", account_id=config.default_account_for_cli("codex"), cwd=str(self.cwd), role="worker"
            )
        self.assertNotIn("CODEX_HOME", env)


class UsageTests(CodexMultiAccountTestBase):
    def _state_db(self, home: Path, status: str | None) -> None:
        con = sqlite3.connect(str(home / "state_5.sqlite"))
        con.execute("CREATE TABLE backfill_state (id INTEGER PRIMARY KEY CHECK (id = 1), status TEXT NOT NULL, "
                    "last_watermark TEXT, last_success_at INTEGER, updated_at INTEGER NOT NULL)")
        if status is not None:
            con.execute("INSERT INTO backfill_state VALUES (1, ?, NULL, NULL, 0)", (status,))
        con.commit()
        con.close()

    def test_backfill_status_reader(self) -> None:
        self.assertEqual(usage.codex_state_db_backfill_status(self.home2), "missing")
        self._state_db(self.home2, "running")
        self.assertEqual(usage.codex_state_db_backfill_status(self.home2), "running")
        self._state_db(self.home3, None)
        self.assertEqual(usage.codex_state_db_backfill_status(self.home3), "pending")
        (self.home3 / "state_7.sqlite").write_bytes(b"")
        self.assertIsNone(usage.codex_state_db_backfill_status(self.home3))  # newest DB unreadable -> unknown

    def test_per_account_probe_env_cache_and_values(self) -> None:
        self._state_db(self.home2, "complete")
        seen: list = []

        def _fake_query(timeout_sec=3.5, acc=None):
            seen.append(acc["id"])
            return (
                {"account": {"email": "x@example.com", "planType": "pro"}},
                {"rateLimits": {"planType": "pro", "credits": {"balance": "12.5"},
                                "secondary": {"windowDurationMins": 10080, "usedPercent": 7, "resetsAt": 2000000000}}},
            )

        with mock.patch.object(usage, "_query_codex_app_server", side_effect=_fake_query):
            res = usage._codex_usage(config.get_account("codex-2"), force_refresh=True)
        self.assertEqual(seen, ["codex-2"])
        self.assertEqual((res["id"], res["label"], res["seven_day_pct"], res["credits_balance"]), ("codex-2", "Codex 2 (20x)", 7.0, 12.5))
        self.assertTrue((usage._usage_dir() / "codex-2-cache.json").exists())
        self.assertFalse((usage._usage_dir() / "codex-cache.json").exists())
        cached = usage._codex_usage(config.get_account("codex-2"))
        self.assertEqual(cached["credits_balance"], 12.5)

    def test_app_server_runs_under_account_home(self) -> None:
        captured: dict = {}

        class _P:
            stdin = mock.Mock()
            stdout = mock.Mock()

            def terminate(self):
                pass

            def wait(self, timeout=None):
                return 0

        def _popen(cmd, **kw):
            captured["env"] = kw.get("env")
            raise OSError("stop here")

        with mock.patch.object(usage.os.path, "exists", return_value=True), \
             mock.patch.object(usage.subprocess, "Popen", side_effect=_popen):
            usage._query_codex_app_server(acc=config.get_account("codex-2"))
            self.assertEqual(captured["env"]["CODEX_HOME"], str(self.home2))
            with mock.patch.dict(os.environ, {"CODEX_HOME": str(self.home2)}):
                usage._query_codex_app_server(acc=config.get_account("codex"))
            self.assertNotIn("CODEX_HOME", captured["env"])

    def test_incomplete_backfill_is_never_probed_and_warms_once(self) -> None:
        self._state_db(self.home3, "running")
        acc3 = config.get_account("codex-3")
        usage._CODEX_WARMUPS.clear()
        with mock.patch.object(usage.os.path, "exists", return_value=True), \
             mock.patch.object(usage.threading, "Thread") as m_thread, \
             mock.patch.object(usage, "_query_codex_app_server") as m_query, \
             mock.patch.object(usage, "_auth_cache_check", return_value={"logged_in": True}):
            res = usage._codex_usage(acc3, force_refresh=True)
            usage._codex_usage(acc3, force_refresh=True)
        m_query.assert_not_called()
        self.assertEqual(m_thread.call_count, 1)  # single-flight while the first warm-up is running
        self.assertEqual(res["source"], "warming")
        self.assertTrue(res["logged_in"])
        self.assertIn("indexing", res["note"])
        usage._CODEX_WARMUPS.clear()

    def test_auth_expired_note_points_at_fleet_login_for_non_default(self) -> None:
        self._state_db(self.home2, "complete")
        rl = {"_error": {"message": "401 Unauthorized: token_expired"}}
        with mock.patch.object(usage, "_query_codex_app_server", return_value=(None, rl)):
            res = usage._codex_usage(config.get_account("codex-2"), force_refresh=True)
        self.assertIn("fleet accounts login codex-2", res["note"])

    def test_cache_row_for_another_account_is_not_served(self) -> None:
        import time as _time

        # A pre-multi-account writer stored codex-2's row in the shared codex-cache.json.
        config.write_json_atomic(usage._usage_dir() / "codex-cache.json", {"id": "codex-2", "updated_at": _time.time(), "seven_day_pct": 99.0})
        fresh = ({"account": {"planType": "pro"}}, {"rateLimits": {"secondary": {"windowDurationMins": 10080, "usedPercent": 3}}})
        with mock.patch.object(usage, "_codex_state_db_ready", return_value=(True, "complete")), \
             mock.patch.object(usage, "_query_codex_app_server", return_value=fresh) as m_q:
            res = usage._codex_usage(config.get_account("codex"))
        m_q.assert_called_once()
        self.assertEqual((res["id"], res["seven_day_pct"]), ("codex", 3.0))

    def test_mcp_fleet_usage_reports_what_fleetd_reports(self) -> None:
        from fleetd import mcp_server

        daemon = {"updated_at": 1.0, "accounts": [{"id": "codex-2", "cli": "codex", "seven_day_pct": 5.0}], "system": {}}
        with mock.patch.object(usage, "usage_from_daemon", return_value=daemon), \
             mock.patch.object(usage, "collect_all_usage", side_effect=AssertionError("must not probe locally")):
            self.assertIs(mcp_server.handle_tool_call("fleet_usage", {}), daemon)
        with mock.patch.object(usage, "usage_from_daemon", return_value=None), \
             mock.patch.object(usage, "collect_all_usage", return_value={"local": True}) as m_local:
            self.assertEqual(usage.collect_all_usage_via_daemon_or_local(), {"local": True})
        m_local.assert_called_once()

    def test_auth_cache_check_runs_login_status_under_home(self) -> None:
        seen: dict = {}

        def _run(cmd, **kw):
            seen["cmd"] = cmd
            seen["env"] = kw.get("env")
            return mock.Mock(returncode=0, stdout="Logged in using ChatGPT", stderr="")

        with mock.patch.object(usage.os.path, "exists", return_value=True), \
             mock.patch.object(usage.subprocess, "run", side_effect=_run):
            info = usage._auth_cache_check(config.get_account("codex-2"), force_refresh=True)
        self.assertTrue(info["logged_in"])
        self.assertEqual(seen["cmd"][1:], ["login", "status"])
        self.assertEqual(seen["env"]["CODEX_HOME"], str(self.home2))
        self.assertTrue((usage._usage_dir() / "auth-codex-2.json").exists())


class ProfilesTests(CodexMultiAccountTestBase):
    def test_probe_codex_auth_per_home_and_redacts_email(self) -> None:
        seen: dict = {}

        def _run(cmd, **kw):
            seen["env"] = kw.get("env")
            return mock.Mock(returncode=0, stdout="WARNING: noise\nLogged in using ChatGPT (a.b@example.com)\n", stderr="")

        with mock.patch.object(profiles.subprocess, "run", side_effect=_run):
            st = profiles._probe_codex_auth(config.get_account("codex-2"))
        self.assertTrue(st["logged_in"])
        self.assertEqual(seen["env"]["CODEX_HOME"], str(self.home2))
        self.assertNotIn("@", st["detail"])
        self.assertNotIn("WARNING", st["detail"])
        self.assertEqual(st["codex_home"], str(self.home2))

    def test_account_statuses_probe_each_codex_account(self) -> None:
        homes: list = []

        def _probe(acc=None):
            homes.append(acc["id"])
            return {"logged_in": acc["id"] != "codex-3"}

        with mock.patch.object(profiles, "_probe_codex_auth", side_effect=_probe), \
             mock.patch.object(profiles, "_probe_claude_auth", return_value={"logged_in": True}), \
             mock.patch.object(profiles, "_probe_agy_auth", return_value={"logged_in": True}):
            st = {a["id"]: a for a in profiles.account_statuses()}
        self.assertEqual(homes, ["codex", "codex-2", "codex-3"])
        self.assertTrue(st["codex-2"]["logged_in"])
        self.assertFalse(st["codex-3"]["logged_in"])

    def test_login_runs_codex_login_under_account_home(self) -> None:
        new_home = self.root / "codex-4-home"
        config.save_accounts(self.accounts + [{"id": "codex-4", "cli": "codex", "config_dir": str(new_home)}])
        with mock.patch.object(profiles.subprocess, "call", return_value=0) as m_call:
            rc = profiles.login_account("codex-4")
        self.assertEqual(rc, 0)
        self.assertEqual(m_call.call_args.args[0][1:], ["login"])
        self.assertEqual(m_call.call_args.kwargs["env"]["CODEX_HOME"], str(new_home))
        self.assertTrue(new_home.is_dir())
        with mock.patch.object(profiles.subprocess, "call", return_value=0) as m_call:
            profiles.login_account("codex")
        self.assertNotIn("CODEX_HOME", m_call.call_args.kwargs["env"])

    def test_trust_and_mcp_writes_keep_shared_config_symlink(self) -> None:
        shared = self.root / "shared" / "config.toml"
        shared.parent.mkdir()
        shared.write_text('model = "gpt"\n')
        link = self.home2 / "config.toml"
        link.symlink_to(shared)
        owned = Path(profiles.GITHUB_ROOT) / "fleet-deck"
        self.assertTrue(profiles.ensure_codex_workspace_trust(str(owned), config_path=link, require_owned=False))
        self.assertTrue(link.is_symlink())
        self.assertIn("trust_level", shared.read_text())

        with mock.patch.object(profiles, "codex_homes", return_value=[self.home2, self.home3]), \
             mock.patch.object(profiles, "_backup_file"):
            self.assertTrue(profiles._register_codex_mcp())
        self.assertTrue(link.is_symlink())
        self.assertIn("[mcp_servers.ip_fleet]", shared.read_text())
        self.assertIn("[mcp_servers.ip_fleet]", (self.home3 / "config.toml").read_text())

    def test_hook_trust_mirrored_only_for_the_identical_hooks_file(self) -> None:
        src = self.root / "default-home"
        src.mkdir()
        (src / "hooks.json").write_text('{"hooks": {}}\n')
        shared_cfg = src / "config.toml"
        shared_cfg.write_text(
            'model = "gpt"\n\n[hooks.state]\n\n'
            f'[hooks.state."{src}/hooks.json:post_tool_use:0:0"]\ntrusted_hash = "sha256:aaa"\n\n'
            f'[hooks.state."{src}/hooks.json:session_start:0:0"]\ntrusted_hash = "sha256:bbb"\n\n'
            '[hooks.state."/elsewhere/.codex/hooks.json:stop:0:0"]\ntrusted_hash = "sha256:zzz"\n\n'
            "[tui]\nscreen_reader_detection_done = true\n"
        )
        (self.home2 / "hooks.json").symlink_to(src / "hooks.json")
        (self.home2 / "config.toml").symlink_to(shared_cfg)
        with mock.patch.object(profiles, "_backup_file"):
            self.assertEqual(profiles.ensure_codex_hook_trust(self.home2, default_home=src), 2)
            self.assertEqual(profiles.ensure_codex_hook_trust(self.home2, default_home=src), 0)  # idempotent
        import tomllib

        state = tomllib.loads(shared_cfg.read_text())["hooks"]["state"]
        self.assertEqual(state[f"{self.home2}/hooks.json:post_tool_use:0:0"]["trusted_hash"], "sha256:aaa")
        self.assertEqual(state[f"{self.home2}/hooks.json:session_start:0:0"]["trusted_hash"], "sha256:bbb")
        self.assertNotIn(f"{self.home2}/hooks.json:stop:0:0", state)
        self.assertTrue((self.home2 / "config.toml").is_symlink())
        self.assertTrue(tomllib.loads(shared_cfg.read_text())["tui"]["screen_reader_detection_done"])

        # A home with its OWN hooks.json is never auto-trusted.
        (self.home3 / "hooks.json").write_text('{"hooks": {}}\n')
        with mock.patch.object(profiles, "_backup_file"):
            self.assertEqual(profiles.ensure_codex_hook_trust(self.home3, default_home=src), 0)
        self.assertFalse((self.home3 / "config.toml").exists())

    def test_shell_helpers_generated_for_extra_codex_accounts(self) -> None:
        helpers = profiles._codex_account_shell_helpers()
        self.assertEqual(len(helpers), 2)
        self.assertTrue(helpers[0].startswith("cx2() { CODEX_HOME="))
        self.assertIn(str(self.home2), helpers[0])
        self.assertTrue(helpers[1].startswith("cx3() "))


class MessagingTests(CodexMultiAccountTestBase):
    def test_transcript_and_open_file_discovery_across_homes(self) -> None:
        sid = "00000000-0000-7000-8000-000000000087"
        day = self.home3 / "sessions" / "2026" / "12" / "14"
        day.mkdir(parents=True)
        roll = day / f"rollout-2026-12-14T02-00-00-{sid}.jsonl"
        roll.write_text("{}\n")
        self.assertEqual(messaging._codex_transcript_path({"session_id": sid}), roll)

        lsof_out = f"p777\nn{self.home2}/thread-writer-locks/{sid}.lock\n"
        with mock.patch.object(messaging.subprocess, "run", return_value=mock.Mock(stdout=lsof_out, returncode=0)):
            messaging._OPEN_CLI_SESS_CACHE.update({"key": None, "at": 0.0, "data": {}})
            found = messaging._discover_open_cli_sessions([("seat", "codex", [777])])
        self.assertEqual(found["seat"]["session_id"], sid)
        self.assertEqual(found["seat"]["transcript_path"], str(roll))

        lsof_out2 = f"p778\nn{roll}\n"
        with mock.patch.object(messaging.subprocess, "run", return_value=mock.Mock(stdout=lsof_out2, returncode=0)):
            messaging._OPEN_CLI_SESS_CACHE.update({"key": None, "at": 0.0, "data": {}})
            found2 = messaging._discover_open_cli_sessions([("seat2", "codex", [778])])
        self.assertEqual(found2["seat2"]["session_id"], sid)

    def test_codex_queue_fallback_runs_under_session_account(self) -> None:
        sess = {"name": "seat", "cli": "codex", "account": "codex-2", "session_id": "t-1"}
        seen: dict = {}

        def _run(cmd, **kw):
            seen["env"] = kw.get("env")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(messaging, "find_session", return_value=sess), \
             mock.patch.object(messaging, "find_exact_session", return_value=sess), \
             mock.patch.object(messaging.os.path, "exists", return_value=True), \
             mock.patch.object(messaging.subprocess, "run", side_effect=_run):
            try:
                res = messaging.send_message(to="seat", message="hi", sender="owner")
            except Exception as exc:  # pragma: no cover - surfaced for debugging
                self.fail(f"send_message raised {exc}")
        self.assertEqual(res.get("delivered_via"), "codex-queue")
        self.assertEqual(seen["env"]["CODEX_HOME"], str(self.home2))


class ServerSpeciesTests(CodexMultiAccountTestBase):
    def test_account_only_codex_session_is_cloud(self) -> None:
        self.assertEqual(server._species_for_session({"account": "codex-2"}), "cloud")
        self.assertEqual(server._species_for_session({"cli": "codex", "account": "codex-3"}), "cloud")
        self.assertEqual(server._species_for_session({"account": "claude-1"}), "ember")


if __name__ == "__main__":
    unittest.main()
