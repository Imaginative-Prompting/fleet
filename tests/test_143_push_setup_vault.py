"""Tests for transactional `fleet push setup` (Vault signer LaunchAgent, verification, rollback, `--local`).

Covers all 13 cases from brief `2026-12-22-push-setup-vault-signer.md`:
  1. Local key + Vault stores it + `service add` fails -> non-zero, local key/public/mode unchanged, alert still signed
  2. Job registered, first signature fails or doesn't verify -> rolled back (job & plist removed, local key unchanged)
  3. Everything works -> same public key, local key gone, mode `vault`, alert signed from cache (0 Vault calls)
  4. Generated plist -> absolute paths only, Python >= 3.11 (stable path), allowed label, passes `plutil -lint`
  5. Standalone signer (`tools/vapid_mint_cache.py`) with repo NOT importable -> signs and verifies
  6. Vault mode, cache expired, no approval -> push status reports it and never hangs (send fails fast)
  7. `--local` from Vault mode -> NEW pair in 0600 file, alert signed without Vault, says phones toggle off/on
  8. Agent runs setup -> exit 2, nothing changed
  9. No keys at all -> Deck copy and `fleet doctor` do not name `fleet push setup`
  10. `vault service add` exits 3 (approval waiting) -> not a failure, says so, alerts stay local, rerun finishes
  11. Pre-existing cached local-mode signature for the same key -> does NOT count as proof (`signed_at` must be after start)
  12. Vault refuses job because Python binary or signer changed -> push status and `fleet doctor` say why + re-approve command
  13. Vault mode, cache empty -> `fleetd` starts job through `launchd.py` and never calls `vault run` directly

Uses strictly isolated temporary home, fake `vault`, and fake `launchctl`. Zero live Fleet/Vault/launchd touches.
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

if str(_Path(__file__).resolve().parent.parent) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
import tests._bootstrap  # noqa: E402,F401

import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from fleetd import launchd, trip, webpush

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_FLEET = REPO_ROOT / "bin" / "fleet"
SIGNER_SCRIPT = REPO_ROOT / "tools" / "vapid_mint_cache.py"
COPY_JS = REPO_ROOT / "web" / "copy.js"


def _load_fleet_cli_module() -> Any:
    loader = importlib.machinery.SourceFileLoader("fleet_cli_test143", str(BIN_FLEET))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _sha256_path(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _make_fake_vault(
    bin_dir: Path,
    store_dir: Path,
    launch_agents_dirs: list[Path],
    *,
    fail_service_add: bool = False,
    fail_service_rm: bool = False,
    wait_service_add_exit3: bool = False,
    hang_on_run_sec: float = 0.0,
    corrupt_sig_on_run: bool = False,
    fail_run: bool = False,
    require_launchd_for_run: bool = False,
) -> Path:
    """Create a realistic fake `vault` CLI inside the test's temp bin dir."""
    store_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "vault"
    la_list = [str(p) for p in launch_agents_dirs]
    script.write_text(
        f"""#!{sys.executable}
import hashlib, json, os, plistlib, subprocess, sys, time
from pathlib import Path

STORE = Path({str(store_dir)!r})
KEYS_FILE = STORE / "keys.json"
SVCS_FILE = STORE / "services.json"
LOG_FILE = STORE / "calls.jsonl"
DIRECT_RUN_FILE = STORE / "direct-run-violations.jsonl"
LA_DIRS = [Path(p) for p in {la_list!r}]
FAIL_SVC_ADD = {bool(fail_service_add)!r}
FAIL_SVC_RM = {bool(fail_service_rm)!r}
WAIT_SVC_ADD = {bool(wait_service_add_exit3)!r}
HANG_RUN = {float(hang_on_run_sec)!r}
CORRUPT_SIG = {bool(corrupt_sig_on_run)!r}
FAIL_RUN = {bool(fail_run)!r}
REQUIRE_LAUNCHD = {bool(require_launchd_for_run)!r}

def _load(p):
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {{}}

def _sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def _log(argv):
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps({{"ts": time.time(), "argv": argv, "from_launchd": os.environ.get("FAKE_LAUNCHD_INVOKED") == "1"}}) + "\\n")

argv = sys.argv[1:]
json_out = False
if "--json" in argv:
    json_out = True
    argv = [a for a in argv if a != "--json"]
_log(argv)
if not argv:
    sys.exit(0)
cmd = argv[0]

if cmd == "add":
    name = argv[1]
    val = sys.stdin.read().strip()
    d = _load(KEYS_FILE)
    d[name] = val
    KEYS_FILE.write_text(json.dumps(d), encoding="utf-8")
    print("stored", name)
    sys.exit(0)

if cmd == "service" and len(argv) >= 2 and argv[1] == "ls":
    svcs = _load(SVCS_FILE)
    items = list(svcs.values())
    if json_out:
        print(json.dumps({{"ok": True, "data": items}}))
    else:
        for s in items:
            print(s.get("name"))
    sys.exit(0)

if cmd == "service" and len(argv) >= 3 and argv[1] == "add":
    if FAIL_SVC_ADD:
        sys.stderr.write("vault: service add refused by test\\n")
        sys.exit(1)
    svc_name = argv[2]
    label = ""
    if "--label" in argv:
        idx = argv.index("--label")
        if idx + 1 < len(argv):
            label = argv[idx + 1]
    plist_found = None
    for d in LA_DIRS:
        cand = d / f"{{label}}.plist"
        if cand.is_file():
            plist_found = cand
            break
    if not plist_found:
        sys.stderr.write(f"vault: no readable LaunchAgent for {{label}}\\n")
        sys.exit(1)
    obj = plistlib.loads(plist_found.read_bytes())
    if obj.get("Label") != label:
        sys.stderr.write("vault: plist Label mismatch\\n")
        sys.exit(1)
    if WAIT_SVC_ADD:
        print("approval ap-test-wait-1 is waiting")
        sys.exit(3)
    pa = list(obj.get("ProgramArguments") or [])
    pins = {{str(plist_found): _sha(plist_found)}}
    if "--" in pa:
        for tok in pa[pa.index("--") + 1 :]:
            tp = Path(tok)
            if tp.is_absolute() and tp.is_file():
                pins[str(tp)] = _sha(tp)
    svcs = _load(SVCS_FILE)
    svcs[svc_name] = {{"name": svc_name, "label": label, "plist": str(plist_found), "argv": pa, "pins": pins}}
    SVCS_FILE.write_text(json.dumps(svcs), encoding="utf-8")
    print("service added", svc_name)
    sys.exit(0)

if cmd == "service" and len(argv) >= 3 and argv[1] == "rm":
    if FAIL_SVC_RM:
        sys.stderr.write("vault: owner denied service rm\\n")
        sys.exit(1)
    svcs = _load(SVCS_FILE)
    svcs.pop(argv[2], None)
    SVCS_FILE.write_text(json.dumps(svcs), encoding="utf-8")
    print("service removed", argv[2])
    sys.exit(0)

if cmd == "run":
    if REQUIRE_LAUNCHD and os.environ.get("FAKE_LAUNCHD_INVOKED") != "1":
        with DIRECT_RUN_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps({{"argv": argv}}) + "\\n")
        sys.stderr.write("vault: direct vault run from fleetd is forbidden in Vault mode\\n")
        sys.exit(99)
    if HANG_RUN > 0:
        time.sleep(HANG_RUN)
        sys.stderr.write("vault: approval timed out\\n")
        sys.exit(1)
    if FAIL_RUN:
        sys.stderr.write("vault: signer run failed by test\\n")
        sys.exit(1)
    d = _load(KEYS_FILE)
    env = dict(os.environ)
    i = 1
    while i < len(argv):
        if argv[i] == "--":
            child = argv[i + 1 :]
            break
        if argv[i] == "-k" and i + 1 < len(argv):
            spec = argv[i + 1]
            kname, evar = spec.split("=", 1) if "=" in spec else (spec, spec)
            if kname not in d:
                sys.stderr.write(f"key not found: {{kname}}\\n")
                sys.exit(1)
            env[evar] = d[kname]
            i += 2
            continue
        i += 1
    else:
        sys.exit(2)
    r = subprocess.run(child, env=env, capture_output=True, text=True)
    if CORRUPT_SIG and r.returncode == 0:
        sd = Path(env.get("FLEET_STATE_DIR", ""))
        if "--state-dir" in child:
            sd = Path(child[child.index("--state-dir") + 1])
        cp = sd / "webpush-jwt-cache.json"
        if cp.is_file():
            doc = json.loads(cp.read_text(encoding="utf-8"))
            for _aud, ent in (doc.get("origins") or {{}}).items():
                tok = str(ent.get("jwt") or "")
                parts = tok.split(".")
                if len(parts) == 3:
                    bad_sig = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
                    ent["jwt"] = f"{{parts[0]}}.{{parts[1]}}.{{bad_sig}}"
            cp.write_text(json.dumps(doc), encoding="utf-8")
    sys.stdout.write(r.stdout)
    sys.stderr.write(r.stderr)
    sys.exit(r.returncode)

sys.stderr.write(f"unsupported fake vault cmd: {{argv}}\\n")
sys.exit(2)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _make_fake_launchctl(
    bin_dir: Path,
    state_file: Path,
    *,
    fail_kickstart: bool = False,
    noop_kickstart: bool = False,
    delay_kickstart_sec: float = 0.0,
    forbid_kickstart_k: bool = False,
) -> Path:
    """Create a fake `launchctl` executable inside the test's temp bin dir (never touches real launchd)."""
    script = bin_dir / "launchctl"
    script.write_text(
        f"""#!{sys.executable}
import json, os, plistlib, subprocess, sys, time
from pathlib import Path

STATE = Path({str(state_file)!r})
FAIL_KICKSTART = {bool(fail_kickstart)!r}
NOOP_KICKSTART = {bool(noop_kickstart)!r}
DELAY_KICKSTART = {float(delay_kickstart_sec)!r}
FORBID_KICKSTART_K = {bool(forbid_kickstart_k)!r}

def _load():
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.is_file() else {{"loaded": {{}}, "calls": []}}

def _save(d):
    STATE.write_text(json.dumps(d), encoding="utf-8")

argv = sys.argv[1:]
st = _load()
st["calls"].append(argv)
act = argv[0] if argv else ""

if act == "bootstrap" and len(argv) >= 3:
    pl = Path(argv[2])
    obj = plistlib.loads(pl.read_bytes())
    st["loaded"][str(obj["Label"])] = str(pl)
    _save(st)
    sys.exit(0)

if act == "kickstart":
    _save(st)
    if FORBID_KICKSTART_K and "-k" in argv:
        sys.stderr.write("launchctl: forbidden -k flag used\\n")
        sys.exit(98)
    if FAIL_KICKSTART:
        sys.stderr.write("launchctl: kickstart failed by test\\n")
        sys.exit(1)
    if NOOP_KICKSTART:
        sys.exit(0)
    if DELAY_KICKSTART > 0:
        time.sleep(DELAY_KICKSTART)
    label = argv[-1].rsplit("/", 1)[-1]
    pl_str = st["loaded"].get(label)
    if not pl_str or not Path(pl_str).is_file():
        sys.stderr.write("Could not find service\\n")
        sys.exit(113)
    obj = plistlib.loads(Path(pl_str).read_bytes())
    env = dict(os.environ)
    env.update(obj.get("EnvironmentVariables") or {{}})
    env["FAKE_LAUNCHD_INVOKED"] = "1"
    r = subprocess.run(obj["ProgramArguments"], env=env, capture_output=True, text=True, timeout=20.0)
    # Mirror real macOS launchd appending job stdout/stderr into StandardOutPath / StandardErrorPath.
    out_log = obj.get("StandardOutPath")
    err_log = obj.get("StandardErrorPath")
    if out_log and r.stdout:
        Path(out_log).parent.mkdir(parents=True, exist_ok=True)
        with Path(out_log).open("a", encoding="utf-8") as lf:
            lf.write(r.stdout)
    if err_log and r.stderr:
        Path(err_log).parent.mkdir(parents=True, exist_ok=True)
        with Path(err_log).open("a", encoding="utf-8") as lf:
            lf.write(r.stderr)
    sys.stdout.write(r.stdout)
    sys.stderr.write(r.stderr)
    sys.exit(r.returncode)

if act == "bootout":
    label = argv[-1].rsplit("/", 1)[-1]
    st["loaded"].pop(label, None)
    _save(st)
    sys.exit(0)

_save(st)
sys.exit(0)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


class TestPushSetupVaultSigner(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-push-setup-")
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.bin_dir = self.home / ".local" / "bin"
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.sd = self.home / ".ip-fleet"
        self.sd.mkdir(parents=True, exist_ok=True)
        self.vault_store = self.root / "vault-store"
        self.lc_state = self.root / "launchctl-state.json"
        self.la_dir = self.root / "LaunchAgents"
        self.la_dir.mkdir(parents=True, exist_ok=True)

        self._old_env = {
            k: os.environ.get(k)
            for k in (
                "HOME",
                "PATH",
                "FLEET_STATE_DIR",
                "FLEET_TEST_ROOT",
                "FLEET_ISOLATED",
                "FLEET_NO_DAEMON",
                "FLEET_PUSH_VERIFY_TIMEOUT_SEC",
                "FLEET_PUSH_KICKSTART_WAIT_SEC",
                "FLEET_PUSH_SIGNER_COOLDOWN_SEC",
                "VAULT_TEST_HOME",
                "FLEET_AGENT_SESSION",
                "FLEET_SESSION_NAME",
            )
        }
        os.environ["HOME"] = str(self.home)
        os.environ["PATH"] = f"{self.bin_dir}:/usr/bin:/bin"
        os.environ["FLEET_STATE_DIR"] = str(self.sd)
        os.environ["FLEET_TEST_ROOT"] = str(self.root)
        os.environ["FLEET_NO_DAEMON"] = "1"
        os.environ["FLEET_PUSH_VERIFY_TIMEOUT_SEC"] = "1.5"
        os.environ["FLEET_PUSH_KICKSTART_WAIT_SEC"] = "1.0"
        for k in ("FLEET_ISOLATED", "VAULT_TEST_HOME", "FLEET_AGENT_SESSION", "FLEET_SESSION_NAME", "FLEET_PUSH_SIGNER_COOLDOWN_SEC"):
            os.environ.pop(k, None)

    def tearDown(self) -> None:
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def _run_fleet_owner(self, argv: list[str]) -> tuple[int, str, str]:
        """Invoke real `bin/fleet` main() as owner (never weakening production is_agent_caller)."""
        mod = _load_fleet_cli_module()
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        rc = 0
        with (
            mock.patch.object(mod, "is_agent_caller", return_value=(False, None)),
            mock.patch.object(sys, "argv", ["fleet", *argv]),
            contextlib.redirect_stdout(out_buf),
            contextlib.redirect_stderr(err_buf),
        ):
            try:
                rc = int(mod.main() or 0)
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else (1 if exc.code else 0)
            except Exception as exc:
                err_buf.write(f"{type(exc).__name__}: {exc}\n")
                rc = 1
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def _setup_local_key_and_sub(self) -> tuple[str, bytes, bytes, bytes]:
        """Create a local 0600 VAPID keypair + one enrolled subscription."""
        res = webpush.ensure_vapid_configured(subject="mailto:alerts@example.com", state_dir=self.sd)
        self.assertEqual(res["key_storage"], "state_file")
        ua_priv, ua_pub = webpush.generate_p256_keypair()
        ua_auth = os.urandom(16)
        webpush.register_push_subscription(
            {
                "endpoint": "https://web.push.apple.com/test-sub-token-01",
                "keys": {
                    "p256dh": webpush.b64url_encode(ua_pub),
                    "auth": webpush.b64url_encode(ua_auth),
                },
            },
            state_dir=self.sd,
        )
        return res["public_key"], ua_priv, ua_pub, ua_auth

    def _assert_can_send_alert(self, *, expected_pub_b64u: str, vault_bin: str = "/nonexistent/vault") -> dict[str, Any]:
        captured: list[tuple[str, bytes, dict[str, str]]] = []
        out = webpush.send_webpush_notification(
            {"id": "check-1", "kind": "test", "tab": "onetap", "title": "Check", "body": "Works"},
            state_dir=self.sd,
            vault_bin=vault_bin,
            http_post_fn=lambda u, b, h, _t: (captured.append((u, b, h)) or (201, "Created")),
        )
        self.assertTrue(out["ok"], f"expected alert send to succeed, got {out}")
        self.assertEqual(len(captured), 1)
        auth_hdr = captured[0][2]["Authorization"]
        self.assertIn(f"k={expected_pub_b64u}", auth_hdr)
        tok = auth_hdr.split("t=", 1)[1].split(",", 1)[0].strip()
        webpush.verify_vapid_jwt(
            tok,
            public_key_bytes=webpush.b64url_decode(expected_pub_b64u),
            expected_aud="https://web.push.apple.com",
        )
        return out

    def _find_plist(self) -> Path | None:
        for d in (self.la_dir, self.home / "Library" / "LaunchAgents"):
            p = d / f"{webpush.VAULT_VAPID_LAUNCHD_LABEL}.plist"
            if p.is_file():
                return p
        return None

    def test_01_service_add_failure_leaves_local_key_and_alerts_unchanged(self) -> None:
        """Brief #1: Local key, Vault stores it, `service add` fails -> non-zero, local key/public/mode unchanged, alert still signed."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        priv_path = self.sd / "webpush-vapid-private.json"
        pub_path = self.sd / "webpush-public.json"
        priv_bytes_before = priv_path.read_bytes()
        pub_bytes_before = pub_path.read_bytes()

        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            fail_service_add=True,
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        rc, out, err = self._run_fleet_owner(["push", "setup"])
        self.assertNotEqual(rc, 0, f"setup must exit non-zero on service add failure; out={out!r} err={err!r}")
        self.assertTrue(priv_path.is_file(), "local private key MUST NOT be deleted when service add fails")
        self.assertEqual(priv_path.read_bytes(), priv_bytes_before)
        self.assertEqual(pub_path.read_bytes(), pub_bytes_before)
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "state_file")
        self.assertIsNone(self._find_plist(), "plist must be cleaned up on rollback")
        self._assert_can_send_alert(expected_pub_b64u=pub_before)

    def test_02_first_signature_bad_or_failing_rolls_back_job_and_keeps_local_key(self) -> None:
        """Brief #2: Job registered, first signature tampered or fails -> non-zero, job removed, local key/mode unchanged."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        priv_path = self.sd / "webpush-vapid-private.json"
        pub_path = self.sd / "webpush-public.json"
        priv_bytes_before = priv_path.read_bytes()
        pub_bytes_before = pub_path.read_bytes()

        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            corrupt_sig_on_run=True,
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        rc, out, err = self._run_fleet_owner(["push", "setup"])
        self.assertNotEqual(rc, 0, f"setup must exit non-zero on bad signature; out={out!r} err={err!r}")
        self.assertTrue(priv_path.is_file(), "local private key MUST survive bad first signature")
        self.assertEqual(priv_path.read_bytes(), priv_bytes_before)
        self.assertEqual(pub_path.read_bytes(), pub_bytes_before)
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "state_file")
        self.assertIsNone(self._find_plist(), "plist MUST be removed on rollback")
        svcs = json.loads((self.vault_store / "services.json").read_text(encoding="utf-8")) if (self.vault_store / "services.json").is_file() else {}
        self.assertNotIn(webpush.VAULT_VAPID_SERVICE_NAME, svcs, "Vault service MUST be removed on rollback")
        lc = json.loads(self.lc_state.read_text(encoding="utf-8")) if self.lc_state.is_file() else {"loaded": {}}
        self.assertNotIn(webpush.VAULT_VAPID_LAUNCHD_LABEL, lc.get("loaded") or {}, "LaunchAgent MUST be booted out")
        self._assert_can_send_alert(expected_pub_b64u=pub_before)

        # Sub-case B: kickstart fails directly
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state, fail_kickstart=True)
        rc2, _, _ = self._run_fleet_owner(["push", "setup"])
        self.assertNotEqual(rc2, 0)
        self.assertTrue(priv_path.is_file())
        self.assertIsNone(self._find_plist())
        self._assert_can_send_alert(expected_pub_b64u=pub_before)

    def test_03_setup_success_preserves_public_key_removes_local_key_and_signs_from_cache(self) -> None:
        """Brief #3: Everything works -> same public key, local key gone, mode vault, alert signed from cache."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        priv_path = self.sd / "webpush-vapid-private.json"
        self.assertTrue(priv_path.is_file())

        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        rc, out, err = self._run_fleet_owner(["push", "setup", "--json"])
        self.assertEqual(rc, 0, f"setup failed: out={out!r} err={err!r}")
        res = json.loads(out)
        self.assertTrue(res["ok"])
        self.assertEqual(res["public_key"], pub_before, "setup MUST keep the existing key pair so phones keep working")
        self.assertFalse(priv_path.exists(), "local private key MUST be deleted after verified Vault migration")

        pub_cfg = webpush.load_vapid_public_config(state_dir=self.sd)
        self.assertEqual(pub_cfg["key_storage"], "vault")
        self.assertEqual(pub_cfg["public_key"], pub_before)

        calls_before = (self.vault_store / "calls.jsonl").read_text(encoding="utf-8").splitlines()
        self._assert_can_send_alert(expected_pub_b64u=pub_before, vault_bin="/nonexistent/vault")
        calls_after = (self.vault_store / "calls.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(calls_after), len(calls_before), "sending with warm cache must make 0 Vault calls")

    def test_04_plist_has_absolute_paths_python311_allowed_label_and_passes_plutil_lint(self) -> None:
        """Brief #4: Plist has absolute paths only, stable Python >= 3.11, allowed label, valid by `plutil -lint`."""
        self._setup_local_key_and_sub()
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        rc, out, err = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc, 0, f"setup failed: out={out!r} err={err!r}")

        plist_path = self._find_plist()
        self.assertIsNotNone(plist_path, "LaunchAgent plist was not written")
        assert plist_path is not None

        if Path("/usr/bin/plutil").is_file():
            r_lint = subprocess.run(["/usr/bin/plutil", "-lint", str(plist_path)], capture_output=True, text=True, timeout=10.0)
            self.assertEqual(r_lint.returncode, 0, f"plutil -lint failed: {r_lint.stdout} {r_lint.stderr}")

        pl = plistlib.loads(plist_path.read_bytes())
        label = pl.get("Label")
        self.assertEqual(label, webpush.VAULT_VAPID_LAUNCHD_LABEL)
        self.assertIn(label, launchd.FLEET_LAUNCHD_LABELS)

        argv = pl.get("ProgramArguments") or []
        self.assertGreaterEqual(len(argv), 8, f"unexpected ProgramArguments: {argv!r}")
        self.assertIn("--", argv)
        dd = argv.index("--")
        vault_arg = argv[0]
        py_arg = argv[dd + 1]
        self.assertEqual(argv[dd + 2], "-P")
        script_arg = argv[dd + 3]

        for p_val in (
            vault_arg,
            py_arg,
            script_arg,
            pl.get("WorkingDirectory", ""),
            pl.get("StandardOutPath", ""),
            pl.get("StandardErrorPath", ""),
            (pl.get("EnvironmentVariables") or {}).get("FLEET_STATE_DIR", ""),
        ):
            self.assertTrue(os.path.isabs(str(p_val)), f"expected absolute path in plist, got {p_val!r}")
        if "--state-dir" in argv:
            sd_arg = argv[argv.index("--state-dir") + 1]
            self.assertTrue(os.path.isabs(sd_arg), f"expected absolute --state-dir, got {sd_arg!r}")
        if Path("/opt/homebrew/bin/python3").is_file():
            self.assertNotIn("/Cellar/", py_arg, f"expected stable Python path (not Cellar), got {py_arg!r}")

        r_ver = subprocess.run(
            [py_arg, "-P", "-c", "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')"],
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        self.assertEqual(r_ver.returncode, 0, f"plist Python failed -P check: {r_ver.stderr}")
        maj, min_v = (int(x) for x in r_ver.stdout.strip().split(".")[:2])
        self.assertGreaterEqual((maj, min_v), (3, 11), f"plist Python must be >= 3.11, got {(maj, min_v)}")

    def test_05_signer_standalone_without_repo_importable_signs_and_verifies(self) -> None:
        """Brief #5: Signer copied outside repo and run with `-I -P` (repo not importable) signs & verifies."""
        isolated_dir = self.root / "isolated-signer-only"
        isolated_dir.mkdir(parents=True, exist_ok=True)
        copied_signer = isolated_dir / "vapid_mint_cache.py"
        shutil.copy2(SIGNER_SCRIPT, copied_signer)

        priv_bytes, pub_bytes = webpush.generate_p256_keypair()
        priv_b64u = webpush.b64url_encode(priv_bytes)
        pub_b64u = webpush.b64url_encode(pub_bytes)
        iso_sd = self.root / "iso-state"
        iso_sd.mkdir(parents=True, exist_ok=True)
        (iso_sd / "webpush-public.json").write_text(
            json.dumps({"version": 1, "public_key": pub_b64u, "subject": "mailto:alerts@example.com", "key_storage": "vault"}),
            encoding="utf-8",
        )

        env = {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(self.home),
            webpush.VAULT_VAPID_ENV_VAR: priv_b64u,
        }
        r = subprocess.run(
            [sys.executable, "-I", "-P", str(copied_signer), "--state-dir", str(iso_sd)],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(r.returncode, 0, f"standalone signer failed: stdout={r.stdout!r} stderr={r.stderr!r}")

        cache_path = iso_sd / "webpush-jwt-cache.json"
        self.assertTrue(cache_path.is_file())
        self.assertEqual(stat.S_IMODE(cache_path.stat().st_mode), 0o600)
        cache_doc = json.loads(cache_path.read_text(encoding="utf-8"))
        self.assertEqual(cache_doc["public_key"], pub_b64u)
        for aud in webpush.DEFAULT_PUSH_ORIGINS:
            tok = cache_doc["origins"][aud]["jwt"]
            claims = webpush.verify_vapid_jwt(tok, public_key_bytes=pub_bytes, expected_aud=aud, now=time.time())
            self.assertEqual(claims["sub"], "mailto:alerts@example.com")

        for p in iso_sd.rglob("*"):
            if p.is_file():
                self.assertNotIn(priv_b64u, p.read_text(encoding="utf-8", errors="ignore"))

    def test_06_vault_mode_expired_cache_reports_in_push_status_and_never_hangs(self) -> None:
        """Brief #6: Vault mode, cache expired, no approval -> push status says so; never hangs."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)
        rc, _, err = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc, 0, err)

        cache_path = self.sd / "webpush-jwt-cache.json"
        expired_ts = int(time.time()) - 3600
        if cache_path.is_file():
            doc = json.loads(cache_path.read_text(encoding="utf-8"))
            for ent in (doc.get("origins") or {}).values():
                ent["exp"] = expired_ts
        else:
            pub_cfg = webpush.load_vapid_public_config(state_dir=self.sd) or {}
            doc = {
                "version": 1,
                "public_key": pub_cfg.get("public_key") or pub_before,
                "origins": {
                    "https://web.push.apple.com": {
                        "jwt": "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczovL3dlYi5wdXNoLmFwcGxlLmNvbSJ9.sig",
                        "exp": expired_ts,
                        "sub": pub_cfg.get("subject") or "mailto:alerts@example.com",
                        "signed_at": expired_ts - 3600,
                    }
                },
                "updated_at": expired_ts - 3600,
            }
        cache_path.write_text(json.dumps(doc), encoding="utf-8")

        # Simulate no approval: fake vault hangs 60s if called directly, and launchctl fails kickstart immediately
        hanging_vault = _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            hang_on_run_sec=60.0,
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state, fail_kickstart=True)

        t0 = time.monotonic()
        st = webpush.build_push_state_payload(state_dir=self.sd)
        self.assertLess(time.monotonic() - t0, 2.0, "push status must never hang")
        self.assertEqual(st.get("signer_status"), "cache_expired")
        self.assertFalse(st.get("vault_cache_valid"))
        self.assertIn("expired", str(st.get("summary") or "").lower())

        t1 = time.monotonic()
        rc_st, out_st, _ = self._run_fleet_owner(["push", "status"])
        self.assertEqual(rc_st, 0)
        self.assertLess(time.monotonic() - t1, 2.0)
        self.assertIn("expired", out_st.lower())

        t2 = time.monotonic()
        res = webpush.send_webpush_notification(
            {"id": "exp-1", "kind": "test", "title": "Test", "body": "Body"},
            state_dir=self.sd,
            vault_bin=str(hanging_vault),
            http_post_fn=lambda _u, _b, _h, _t: (201, "Created"),
        )
        dt_send = time.monotonic() - t2
        self.assertLess(dt_send, 5.0, f"Vault expired-cache send hung for {dt_send:.2f}s")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_code"], "vault")

    def test_07_local_flag_from_vault_mode_makes_new_pair_in_0600_file_and_signs_without_vault(self) -> None:
        """Brief #7: `--local` from Vault mode -> NEW pair in 0600 file; alert signed without Vault; tells phones to toggle."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)
        rc, _, err = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc, 0, err)
        self.assertFalse((self.sd / "webpush-vapid-private.json").exists())

        rc_loc, out_loc, err_loc = self._run_fleet_owner(["push", "setup", "--local"])
        self.assertEqual(rc_loc, 0, f"--local failed: out={out_loc!r} err={err_loc!r}")
        self.assertIn("phone", out_loc.lower())
        self.assertIn("off and on", out_loc.lower())

        priv_path = self.sd / "webpush-vapid-private.json"
        self.assertTrue(priv_path.is_file())
        self.assertEqual(stat.S_IMODE(priv_path.stat().st_mode), 0o600)
        pub_cfg = webpush.load_vapid_public_config(state_dir=self.sd)
        self.assertEqual(pub_cfg["key_storage"], "state_file")
        self.assertNotEqual(pub_cfg["public_key"], pub_before, "`--local` must always generate a new key pair")
        self.assertIsNone(self._find_plist(), "LaunchAgent plist should be removed by --local")

        self._assert_can_send_alert(expected_pub_b64u=pub_cfg["public_key"], vault_bin="/nonexistent/vault")

    def test_08_agent_caller_refused_exit_2_nothing_changed(self) -> None:
        """Brief #8: An agent runs `fleet push setup` (or `--local`) -> exit 2, nothing changed."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        priv_path = self.sd / "webpush-vapid-private.json"
        pub_path = self.sd / "webpush-public.json"
        priv_bytes = priv_path.read_bytes()
        pub_bytes = pub_path.read_bytes()

        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        ag_env = dict(os.environ, FLEET_AGENT_SESSION="1", FLEET_SESSION_NAME="worker-a")
        for extra in ([], ["--local"]):
            r = subprocess.run(
                [sys.executable, str(BIN_FLEET), "push", "setup", *extra],
                capture_output=True,
                text=True,
                env=ag_env,
                timeout=15.0,
            )
            self.assertEqual(r.returncode, 2, f"agent must exit 2 for setup {extra}: {r.stdout} {r.stderr}")

        self.assertEqual(priv_path.read_bytes(), priv_bytes)
        self.assertEqual(pub_path.read_bytes(), pub_bytes)
        self.assertIsNone(self._find_plist())
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["public_key"], pub_before)

    def test_09_no_keys_deck_copy_and_doctor_do_not_name_fleet_push_setup(self) -> None:
        """Brief #9: With no keys at all, neither the Deck nor `fleet doctor` names `fleet push setup`."""
        with mock.patch.object(trip, "account_statuses", return_value=[]):
            doc = trip.run_doctor()
        wp = next(c for c in doc["checks"] if c["name"] == "Web push")
        self.assertNotIn("fleet push setup", wp["detail"].lower())
        self.assertIn("restart", wp["detail"].lower())

        copy_txt = COPY_JS.read_text(encoding="utf-8")
        not_set_line = next((ln for ln in copy_txt.splitlines() if "notSet:" in ln), "")
        self.assertTrue(not_set_line, "expected alerts.notSet in web/copy.js")
        self.assertNotIn("fleet push setup", not_set_line.lower())
        self.assertIn("restart", not_set_line.lower())

    def test_10_service_add_exit_3_waiting_approval_keeps_local_and_rerun_finishes(self) -> None:
        """Brief #10: `vault service add` exits 3 (waiting) -> not a failure, alerts stay local, rerun finishes."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        priv_path = self.sd / "webpush-vapid-private.json"

        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            wait_service_add_exit3=True,
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        # Run 1: Vault queues approval (exit 3) -> NOT a failure, says waiting, job NOT loaded, local key kept!
        rc1, out1, err1 = self._run_fleet_owner(["push", "setup", "--json"])
        self.assertEqual(rc1, 0, f"exit-3 approval waiting must not fail: out={out1!r} err={err1!r}")
        res1 = json.loads(out1)
        self.assertTrue(res1.get("waiting_approval"), f"expected waiting_approval=True, got {res1}")
        self.assertIn("waiting", str(res1.get("message") or "").lower())
        self.assertTrue(priv_path.is_file(), "local key MUST stay intact while waiting for approval")
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "state_file")
        plist_path = self._find_plist()
        self.assertIsNotNone(plist_path, "plist MUST stay on disk so Vault approval hashes remain valid")
        lc = json.loads(self.lc_state.read_text(encoding="utf-8")) if self.lc_state.is_file() else {"loaded": {}}
        self.assertEqual(lc.get("loaded") or {}, {}, "LaunchAgent MUST NOT be loaded before approval")
        self._assert_can_send_alert(expected_pub_b64u=pub_before)

        # Owner approves the queued service in Vault -> simulate approved entry in Vault's services.json
        assert plist_path is not None
        pl_obj = plistlib.loads(plist_path.read_bytes())
        pa = list(pl_obj["ProgramArguments"])
        pins = {str(plist_path): _sha256_path(plist_path)}
        for tok in pa[pa.index("--") + 1 :]:
            tp = Path(tok)
            if tp.is_absolute() and tp.is_file():
                pins[str(tp)] = _sha256_path(tp)
        (self.vault_store / "services.json").write_text(
            json.dumps(
                {
                    webpush.VAULT_VAPID_SERVICE_NAME: {
                        "name": webpush.VAULT_VAPID_SERVICE_NAME,
                        "label": webpush.VAULT_VAPID_LAUNCHD_LABEL,
                        "plist": str(plist_path),
                        "argv": pa,
                        "pins": pins,
                    }
                }
            ),
            encoding="utf-8",
        )

        # Run 2: sees service already pinned in `vault service ls --json`, loads job, verifies, finishes!
        rc2, out2, err2 = self._run_fleet_owner(["push", "setup", "--json"])
        self.assertEqual(rc2, 0, f"second run failed: out={out2!r} err={err2!r}")
        res2 = json.loads(out2)
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["public_key"], pub_before)
        self.assertFalse(priv_path.exists())
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "vault")
        self._assert_can_send_alert(expected_pub_b64u=pub_before, vault_bin="/nonexistent/vault")

    def test_11_existing_local_cached_signature_does_not_count_as_proof(self) -> None:
        """Brief #11: Cached local-mode signature for the same key does NOT count as proof; only signed_at after job start does."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        priv_path = self.sd / "webpush-vapid-private.json"
        pub_cfg = webpush.load_vapid_public_config(state_dir=self.sd)
        sub_val = pub_cfg["subject"]

        # Pre-populate a valid local-mode JWT cache for ALL default origins using the exact same local key, signed 60 s ago
        old_ts = round(time.time() - 60.0, 3)
        old_exp = int(time.time()) + 36000
        raw_priv = json.loads(priv_path.read_text(encoding="utf-8"))["private_key"]
        priv_bytes = webpush.parse_vapid_private_key(raw_priv)
        old_origins = {}
        for aud in webpush.DEFAULT_PUSH_ORIGINS:
            tok = webpush.build_vapid_jwt(aud=aud, sub=sub_val, exp=old_exp, private_key_bytes=priv_bytes)
            old_origins[aud] = {"jwt": tok, "exp": old_exp, "sub": sub_val, "signed_at": old_ts}
        (self.sd / "webpush-jwt-cache.json").write_text(
            json.dumps({"version": 1, "public_key": pub_before, "origins": old_origins, "updated_at": old_ts}),
            encoding="utf-8",
        )

        # Fake launchctl returns 0 on kickstart WITHOUT running the signer -> old local cache stays untouched
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state, noop_kickstart=True)

        rc_bad, out_bad, err_bad = self._run_fleet_owner(["push", "setup", "--subject", sub_val])
        self.assertNotEqual(rc_bad, 0, f"pre-existing local cache MUST NOT count as proof: out={out_bad!r} err={err_bad!r}")
        self.assertTrue(priv_path.is_file(), "local key must survive when only old cache exists")
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "state_file")

        # Now let launchctl actually run the signer -> fresh signed_at after job start -> succeeds!
        _make_fake_launchctl(self.bin_dir, self.lc_state, noop_kickstart=False)
        rc_ok, out_ok, err_ok = self._run_fleet_owner(["push", "setup", "--subject", sub_val, "--json"])
        self.assertEqual(rc_ok, 0, f"expected setup to succeed with fresh signature: out={out_ok!r} err={err_ok!r}")
        self.assertFalse(priv_path.exists())
        new_cache = json.loads((self.sd / "webpush-jwt-cache.json").read_text(encoding="utf-8"))
        self.assertGreater(float(new_cache["updated_at"]), old_ts + 30.0)

    def test_12_vault_pin_change_refusal_reported_in_push_status_and_doctor(self) -> None:
        """Brief #12: When Python or signer changes after approval, push status & doctor explain what happened + command."""
        self._setup_local_key_and_sub()
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        # Use an isolated copy of the signer under a fake REPO_ROOT so mutating it never touches the real repo!
        fake_repo = self.root / "fake-repo"
        signer_copy = fake_repo / "tools" / "vapid_mint_cache.py"
        signer_copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SIGNER_SCRIPT, signer_copy)

        with mock.patch.object(webpush, "REPO_ROOT", fake_repo):
            rc, out, err = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc, 0, f"setup failed: out={out!r} err={err!r}")

        # Simulate a Fleet update modifying the pinned signer script
        signer_copy.write_text(signer_copy.read_text(encoding="utf-8") + "\n# simulated update\n", encoding="utf-8")

        want_cmd = "vault service add fleet-webpush --label com.imaginativeprompting.fleet-vapid-signer"
        st = webpush.build_push_state_payload(state_dir=self.sd)
        self.assertEqual(st.get("signer_status"), "pin_changed")
        self.assertIn("vapid_mint_cache.py", st.get("signer_changed_files") or [])
        self.assertIn(want_cmd, str(st.get("summary") or ""))

        rc_st, out_st, _ = self._run_fleet_owner(["push", "status"])
        self.assertEqual(rc_st, 0)
        self.assertIn(want_cmd, out_st)
        self.assertIn("vapid_mint_cache.py", out_st)

        with mock.patch.object(trip, "account_statuses", return_value=[]):
            doc = trip.run_doctor()
        wp = next(c for c in doc["checks"] if c["name"] == "Web push")
        self.assertEqual(wp["severity"], "warn")
        self.assertIn(want_cmd, wp["detail"])
        self.assertIn("vapid_mint_cache.py", wp["detail"])

        # Sub-case B: Vault stderr refusal for upgraded Python in vapid-signer.log (even without pins file)
        (self.sd / "webpush-signer-pins.json").unlink(missing_ok=True)
        log_p = self.sd / "logs" / "vapid-signer.log"
        log_p.parent.mkdir(parents=True, exist_ok=True)
        log_p.write_text(
            f"vault: python3 changed since the owner approved this job; approve it again: {want_cmd}\n",
            encoding="utf-8",
        )
        future_m = time.time() + 5.0
        os.utime(log_p, (future_m, future_m))

        st_py = webpush.build_push_state_payload(state_dir=self.sd)
        self.assertEqual(st_py.get("signer_status"), "pin_changed")
        self.assertIn(want_cmd, str(st_py.get("summary") or ""))

    def test_13_vault_mode_empty_cache_starts_job_via_launchd_never_calls_vault_run(self) -> None:
        """Brief #13: In Vault mode with empty cache, fleetd starts the job via launchd.py and never calls `vault run` itself."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        fake_vault = _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            require_launchd_for_run=True,
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        rc, _, err = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc, 0, err)

        # Empty the JWT cache completely
        cache_path = self.sd / "webpush-jwt-cache.json"
        cache_path.unlink(missing_ok=True)
        lc_before = json.loads(self.lc_state.read_text(encoding="utf-8")) if self.lc_state.is_file() else {"calls": []}
        kick_count_before = sum(1 for c in lc_before["calls"] if c and c[0] == "kickstart")

        # Sending an alert MUST start the LaunchAgent through launchd.py (kickstart), NEVER call `vault run` directly!
        captured: list[tuple[str, bytes, dict[str, str]]] = []
        send_res = webpush.send_webpush_notification(
            {"id": "check-13", "kind": "test", "tab": "onetap", "title": "Check", "body": "Works"},
            state_dir=self.sd,
            vault_bin=str(fake_vault),
            http_post_fn=lambda u, b, h, _t: (captured.append((u, b, h)) or (201, "Created")),
        )

        violations_file = self.vault_store / "direct-run-violations.jsonl"
        self.assertFalse(violations_file.exists(), "fleetd MUST NEVER call `vault run` directly in Vault mode")
        self.assertTrue(send_res["ok"], f"expected alert send via launchd kickstart to succeed, got {send_res}")
        self.assertEqual(len(captured), 1)
        lc_after = json.loads(self.lc_state.read_text(encoding="utf-8")) if self.lc_state.is_file() else {"calls": []}
        kick_count_after = sum(1 for c in lc_after["calls"] if c and c[0] == "kickstart")
        self.assertGreater(kick_count_after, kick_count_before, "fleetd must kickstart the pinned LaunchAgent via launchd.py")

        # If the job fails to produce a fresh signature, fleetd reports an error cleanly without calling `vault run`
        cache_path.unlink(missing_ok=True)
        _make_fake_launchctl(self.bin_dir, self.lc_state, noop_kickstart=True)
        res_err = webpush.send_webpush_notification(
            {"id": "empty-fail", "kind": "test", "title": "Fail", "body": "No sig"},
            state_dir=self.sd,
            vault_bin=str(fake_vault),
            http_post_fn=lambda _u, _b, _h, _t: (201, "Created"),
        )
        self.assertFalse(res_err["ok"])
        self.assertEqual(res_err["error_code"], "vault")
        self.assertFalse(violations_file.exists(), "fleetd must still never call `vault run` when kickstart produces no sig")

    def test_14_failed_rerun_in_vault_mode_keeps_job_loaded_and_vault_registration(self) -> None:
        """Real-Vault finding #1: A failed re-run when already in Vault mode must NOT unload the job or remove Vault registration."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        fake_vault = _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        rc1, out1, err1 = self._run_fleet_owner(["push", "setup", "--json"])
        self.assertEqual(rc1, 0, f"initial setup failed: out={out1!r} err={err1!r}")
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "vault")

        # Now re-run setup while already in Vault mode, forcing signature verification to time out (like 0.3 s limit)
        _make_fake_launchctl(self.bin_dir, self.lc_state, noop_kickstart=True)
        with mock.patch.dict(os.environ, {"FLEET_PUSH_VERIFY_TIMEOUT_SEC": "0.3"}):
            rc2, out2, err2 = self._run_fleet_owner(["push", "setup"])
        self.assertNotEqual(rc2, 0, "re-run with timed-out signature must exit non-zero")
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "vault")

        # Vault registration AND loaded LaunchAgent MUST still be intact!
        svcs = json.loads((self.vault_store / "services.json").read_text(encoding="utf-8"))
        self.assertIn(webpush.VAULT_VAPID_SERVICE_NAME, svcs, "Vault service registration must stay intact on failed Vault-mode re-run")
        lc = json.loads(self.lc_state.read_text(encoding="utf-8"))
        self.assertIn(webpush.VAULT_VAPID_LAUNCHD_LABEL, lc.get("loaded") or {}, "LaunchAgent must stay loaded on failed Vault-mode re-run")

        # Alerts still work both from preserved cache AND after emptying cache (job still loaded & registered)!
        self._assert_can_send_alert(expected_pub_b64u=pub_before, vault_bin="/nonexistent/vault")
        (self.sd / "webpush-jwt-cache.json").unlink(missing_ok=True)
        _make_fake_launchctl(self.bin_dir, self.lc_state, noop_kickstart=False)
        self._assert_can_send_alert(expected_pub_b64u=pub_before, vault_bin=str(fake_vault))

    def test_15_local_with_invalid_subject_changes_nothing_in_vault_mode(self) -> None:
        """Real-Vault finding #2: `--local` with an invalid --subject must refuse BEFORE touching job, plist, or Vault."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        rc1, _, err1 = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc1, 0, err1)
        plist_before = self._find_plist()
        self.assertIsNotNone(plist_before)

        rc_bad, _, _ = self._run_fleet_owner(["push", "setup", "--local", "--subject", "not-a-valid-uri"])
        self.assertNotEqual(rc_bad, 0)
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "vault")
        self.assertFalse((self.sd / "webpush-vapid-private.json").exists())
        self.assertIsNotNone(self._find_plist(), "plist must stay intact after invalid --subject")
        svcs = json.loads((self.vault_store / "services.json").read_text(encoding="utf-8"))
        self.assertIn(webpush.VAULT_VAPID_SERVICE_NAME, svcs, "Vault service must stay registered after invalid --subject")
        lc = json.loads(self.lc_state.read_text(encoding="utf-8"))
        self.assertIn(webpush.VAULT_VAPID_LAUNCHD_LABEL, lc.get("loaded") or {}, "LaunchAgent must stay loaded after invalid --subject")
        self._assert_can_send_alert(expected_pub_b64u=pub_before, vault_bin="/nonexistent/vault")

    def test_16_reapprove_and_sign_after_upgrade_clears_pins_and_signer_log_warning(self) -> None:
        """Real-Vault finding #3: A successful signature after re-approval clears BOTH pin hash mismatch and old log refusal."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        fake_vault = _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        fake_repo = self.root / "fake-repo-16"
        signer_copy = fake_repo / "tools" / "vapid_mint_cache.py"
        signer_copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SIGNER_SCRIPT, signer_copy)

        with mock.patch.object(webpush, "REPO_ROOT", fake_repo):
            rc, out, err = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc, 0, f"setup failed: out={out!r} err={err!r}")

        # Mark the enrolled subscription as proven so `fleet doctor` reflects ONLY signer health
        subs_p = self.sd / "push-subscriptions.json"
        subs_doc = json.loads(subs_p.read_text(encoding="utf-8"))
        for item in subs_doc:
            item["proven"] = True
            item["last_opened_at"] = round(time.time(), 3)
        subs_p.write_text(json.dumps(subs_doc), encoding="utf-8")

        # Simulate upgrade changing pinned signer + Vault writing refusal line into vapid-signer.log
        signer_copy.write_text(signer_copy.read_text(encoding="utf-8") + "\n# upgraded\n", encoding="utf-8")
        want_cmd = "vault service add fleet-webpush --label com.imaginativeprompting.fleet-vapid-signer"
        log_p = self.sd / "logs" / "vapid-signer.log"
        log_p.parent.mkdir(parents=True, exist_ok=True)
        with log_p.open("a", encoding="utf-8") as lf:
            lf.write(f"vault: python3 changed since the owner approved this job; approve it again: {want_cmd}\n")

        st_bad = webpush.build_push_state_payload(state_dir=self.sd)
        self.assertEqual(st_bad.get("signer_status"), "pin_changed")
        with mock.patch.object(trip, "account_statuses", return_value=[]):
            doc_bad = trip.run_doctor()
        wp_bad = next(c for c in doc_bad["checks"] if c["name"] == "Web push")
        self.assertEqual(wp_bad["severity"], "warn")
        self.assertIn(want_cmd, wp_bad["detail"])

        # Owner runs ONLY `vault service add ...` (NOT `fleet push setup`), then an alert triggers the LaunchAgent!
        r_re = subprocess.run(
            [str(fake_vault), "service", "add", webpush.VAULT_VAPID_SERVICE_NAME, "--label", webpush.VAULT_VAPID_LAUNCHD_LABEL],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_re.returncode, 0, r_re.stderr)
        (self.sd / "webpush-jwt-cache.json").unlink(missing_ok=True)
        self._assert_can_send_alert(expected_pub_b64u=pub_before, vault_bin=str(fake_vault))

        # Log still contains the old refusal line above the new JSON success line AND its mtime is >= cache updated_at!
        log_txt = log_p.read_text(encoding="utf-8")
        self.assertIn("changed since the owner approved", log_txt)
        self.assertIn('"ok": true', log_txt)

        # Both push status AND fleet doctor MUST now be clean ("ok")!
        st_ok = webpush.build_push_state_payload(state_dir=self.sd)
        self.assertEqual(st_ok.get("signer_status"), "ok", f"warning stuck after successful sign: {st_ok}")
        self.assertIsNone(st_ok.get("signer_warning"))
        with mock.patch.object(trip, "account_statuses", return_value=[]):
            doc_ok = trip.run_doctor()
        wp_ok = next(c for c in doc_ok["checks"] if c["name"] == "Web push")
        self.assertEqual(wp_ok["severity"], "ok", f"doctor still warns after successful sign: {wp_ok}")
        self.assertNotIn("Vault refused", wp_ok["detail"])
        self.assertNotIn(want_cmd, wp_ok["detail"])

    def test_17_no_kickstart_k_and_concurrent_empty_cache_alerts_both_succeed(self) -> None:
        """Real-Vault finding #4: Never pass `-k` to kickstart, timeouts > 10 s, and 2 concurrent empty-cache alerts both succeed."""
        import concurrent.futures

        pub_before, _, _, _ = self._setup_local_key_and_sub()
        fake_vault = _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            require_launchd_for_run=True,
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state, forbid_kickstart_k=True)

        rc, out, err = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc, 0, f"setup must not pass -k to launchctl kickstart: out={out!r} err={err!r}")

        # Empty cache, add slight signer delay, and send TWO alerts concurrently!
        (self.sd / "webpush-jwt-cache.json").unlink(missing_ok=True)
        _make_fake_launchctl(self.bin_dir, self.lc_state, delay_kickstart_sec=0.35, forbid_kickstart_k=True)
        lc_before = json.loads(self.lc_state.read_text(encoding="utf-8"))

        def _send_one(idx: int) -> dict[str, Any]:
            return webpush.send_webpush_notification(
                {"id": f"conc-{idx}", "kind": "test", "tab": "onetap", "title": f"Alert {idx}", "body": "Concurrent"},
                state_dir=self.sd,
                vault_bin=str(fake_vault),
                http_post_fn=lambda _u, _b, _h, _t: (201, "Created"),
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_send_one, 1)
            f2 = pool.submit(_send_one, 2)
            r1, r2 = f1.result(), f2.result()

        self.assertTrue(r1["ok"], f"first concurrent alert failed: {r1}")
        self.assertTrue(r2["ok"], f"second concurrent alert failed: {r2}")

        lc_after = json.loads(self.lc_state.read_text(encoding="utf-8"))
        new_kicks = [c for c in lc_after["calls"][len(lc_before["calls"]) :] if c and c[0] == "kickstart"]
        self.assertEqual(len(new_kicks), 1, f"expected serialized single kickstart for 2 concurrent alerts, got {new_kicks}")
        for call in lc_after["calls"]:
            if call and call[0] == "kickstart":
                self.assertNotIn("-k", call, f"kickstart must never use -k: {call}")
        self.assertGreaterEqual(float(getattr(webpush, "VAULT_LAUNCHCTL_TIMEOUT_SEC", 0.0)), 20.0)
        self.assertGreaterEqual(float(getattr(webpush, "VAULT_SETUP_VERIFY_TIMEOUT_SEC", 0.0)), 20.0)
        self.assertGreaterEqual(float(getattr(webpush, "VAULT_KICKSTART_WAIT_SEC", 0.0)), 15.0)
        self._assert_can_send_alert(expected_pub_b64u=pub_before, vault_bin="/nonexistent/vault")

    def test_18_vault_approval_timeout_over_300s_and_catches_timeout_cleanly(self) -> None:
        """Real-Vault finding #5: Approval timeout >= 330 s (past Vault's 5 min wait) and TimeoutExpired shows clean text."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        real_run = subprocess.run

        def _timeout_service_add(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(cmd, (list, tuple)) and len(cmd) >= 3 and cmd[1] == "service" and cmd[2] == "add":
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs.get("timeout", 330.0))
            return real_run(cmd, *args, **kwargs)

        with mock.patch.object(webpush.subprocess, "run", side_effect=_timeout_service_add):
            rc, out, err = self._run_fleet_owner(["push", "setup"])

        self.assertNotEqual(rc, 0)
        combined = out + "\n" + err
        self.assertIn("timed out waiting for Vault approval", combined)
        self.assertNotIn("Command '[", combined, f"raw TimeoutExpired repr leaked: {combined!r}")
        self.assertGreaterEqual(float(getattr(webpush, "VAULT_APPROVAL_TIMEOUT_SEC", 0.0)), 330.0)
        self.assertTrue((self.sd / "webpush-vapid-private.json").is_file())
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "state_file")
        self._assert_can_send_alert(expected_pub_b64u=pub_before)

    def test_19_local_declined_service_rm_warns_and_next_setup_stores_new_key(self) -> None:
        """Real-Vault finding #6: `--local` warns when `service rm` is declined, and next setup stores the new key on try 1."""
        pub_1, _, _, _ = self._setup_local_key_and_sub()
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        rc1, _, err1 = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc1, 0, err1)

        # Owner declines `vault service rm` during `--local`
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            fail_service_rm=True,
        )
        rc_loc, out_loc, err_loc = self._run_fleet_owner(["push", "setup", "--local", "--json"])
        self.assertEqual(rc_loc, 0, f"--local failed: out={out_loc!r} err={err_loc!r}")
        res_loc = json.loads(out_loc)
        self.assertFalse(res_loc.get("service_removed"))
        self.assertTrue(res_loc.get("service_still_in_vault"), f"expected service_still_in_vault=True: {res_loc}")
        self.assertIn("fleet-webpush", str(res_loc.get("message") or ""))
        self.assertIn("vault service rm", str(res_loc.get("message") or ""))
        pub_2 = res_loc["public_key"]
        self.assertNotEqual(pub_2, pub_1)
        self._assert_can_send_alert(expected_pub_b64u=pub_2, vault_bin="/nonexistent/vault")

        # Next `fleet push setup` (Vault still has `fleet-webpush` pinned AND still holds old key 1!) MUST store key 2 and pass on try 1!
        rc_re, out_re, err_re = self._run_fleet_owner(["push", "setup", "--json"])
        self.assertEqual(rc_re, 0, f"setup after declined --local rm failed on first try: out={out_re!r} err={err_re!r}")
        res_re = json.loads(out_re)
        self.assertTrue(res_re["ok"])
        self.assertEqual(res_re["public_key"], pub_2)
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["key_storage"], "vault")
        self.assertFalse((self.sd / "webpush-vapid-private.json").exists())
        self._assert_can_send_alert(expected_pub_b64u=pub_2, vault_bin="/nonexistent/vault")

    def test_20_broken_signer_two_phones_waits_once_cooldown_fast_and_self_recovers(self) -> None:
        """Real-Vault side-effect fix: 2 phones wait at most once; alert during 60 s cooldown returns fast, kicks off job, and self-recovers."""
        pub_before, _, _, _ = self._setup_local_key_and_sub()
        # Enroll a second phone (different origin) so 2 phones are subscribed
        _, ua_pub2 = webpush.generate_p256_keypair()
        webpush.register_push_subscription(
            {
                "endpoint": "https://fcm.googleapis.com/fcm/send/fake-phone-2",
                "keys": {
                    "p256dh": webpush.b64url_encode(ua_pub2),
                    "auth": webpush.b64url_encode(b"\x22" * 16),
                },
            },
            label="Second Phone",
            state_dir=self.sd,
        )
        fake_vault = _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            require_launchd_for_run=True,
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state, forbid_kickstart_k=True)
        rc, _, err = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc, 0, err)

        # Empty cache and simulate a signer that never signs
        cache_path = self.sd / "webpush-jwt-cache.json"
        cache_path.unlink(missing_ok=True)
        _make_fake_launchctl(self.bin_dir, self.lc_state, noop_kickstart=True, forbid_kickstart_k=True)

        with mock.patch.dict(os.environ, {"FLEET_PUSH_KICKSTART_WAIT_SEC": "3", "FLEET_PUSH_SIGNER_COOLDOWN_SEC": "60"}):
            # Alert #1 across 2 phones: MUST wait at most once (~3 s), NOT once per phone (~6 s)!
            t0 = time.monotonic()
            r1 = webpush.send_webpush_notification(
                {"id": "stall-1", "kind": "test", "title": "Alert 1", "body": "Broken signer"},
                state_dir=self.sd,
                vault_bin=str(fake_vault),
                http_post_fn=lambda _u, _b, _h, _t: (201, "Created"),
            )
            dt1 = time.monotonic() - t0
            self.assertFalse(r1["ok"])
            self.assertEqual(r1["failed"], 2)
            self.assertLess(dt1, 5.0, f"Alert #1 with 2 phones waited more than once: {dt1:.2f}s")

            # Owner re-approves (working launchctl restored); Alert #2 arrives immediately within 60 s cooldown:
            # MUST return fast WITHOUT waiting, AND still start the job in the background so alerts self-recover!
            _make_fake_launchctl(self.bin_dir, self.lc_state, noop_kickstart=False, forbid_kickstart_k=True)
            t1 = time.monotonic()
            r2 = webpush.send_webpush_notification(
                {"id": "stall-2", "kind": "test", "title": "Alert 2", "body": "During cooldown"},
                state_dir=self.sd,
                vault_bin=str(fake_vault),
                http_post_fn=lambda _u, _b, _h, _t: (201, "Created"),
            )
            dt2 = time.monotonic() - t1
            self.assertFalse(r2["ok"])
            self.assertEqual(r2["failed"], 2)
            self.assertLess(dt2, 2.0, f"Alert #2 during 60 s cooldown must not wait: {dt2:.2f}s")

        # Wait briefly for Alert #2's background kickstart to populate the cache -> Alert #3 self-recovers for BOTH phones!
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not cache_path.is_file():
            time.sleep(0.05)
        self.assertTrue(cache_path.is_file(), "Alert #2's background kickstart must populate the cache after re-approval")

        delivered: list[str] = []
        r3 = webpush.send_webpush_notification(
            {"id": "recover-3", "kind": "test", "title": "Alert 3", "body": "Recovered"},
            state_dir=self.sd,
            vault_bin="/nonexistent/vault",
            http_post_fn=lambda u, _b, _h, _t: (delivered.append(u) or (201, "Created")),
        )
        self.assertTrue(r3["ok"], f"Alert #3 should self-recover from refreshed cache: {r3}")
        self.assertEqual(r3["sent"], 2)
        self.assertEqual(len(delivered), 2)
        self.assertEqual(webpush.load_vapid_public_config(state_dir=self.sd)["public_key"], pub_before)

    def test_21_decline_setup_after_pin_change_wording_and_lock_path_aligned(self) -> None:
        """Declining setup after a pin change must not claim alerts still work; signer lock aligns with state_lock('webpush')."""
        self._setup_local_key_and_sub()
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state)

        fake_repo = self.root / "fake-repo-21"
        signer_copy = fake_repo / "tools" / "vapid_mint_cache.py"
        signer_copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SIGNER_SCRIPT, signer_copy)

        with mock.patch.object(webpush, "REPO_ROOT", fake_repo):
            rc1, _, err1 = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc1, 0, err1)
        # Lock file aligned with Fleet's state_lock("webpush") -> <state_dir>/.webpush.lock
        self.assertTrue((self.sd / ".webpush.lock").is_file(), "vapid_mint_cache.py must lock <state_dir>/.webpush.lock")
        self.assertFalse((self.sd / "locks" / "webpush.lock").exists())

        # Mutate signer (like a Python/Fleet upgrade), then owner declines re-approval in `fleet push setup`
        signer_copy.write_text(signer_copy.read_text(encoding="utf-8") + "\n# upgrade\n", encoding="utf-8")
        _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            fail_service_add=True,
        )
        with mock.patch.object(webpush, "REPO_ROOT", fake_repo):
            rc2, out2, err2 = self._run_fleet_owner(["push", "setup"])
        self.assertNotEqual(rc2, 0)
        combined = out2 + "\n" + err2
        self.assertNotIn("alerts still work as before", combined, f"must not claim alerts work while Vault refuses signer: {combined!r}")
        self.assertIn("refusing the signer", combined)

    def test_22_state_worker_nonblocking_alert_delivery_never_stalls_loop(self) -> None:
        """`state_worker.py` dispatches alerts via `nonblocking_alert_delivery` so even Alert #1 never stalls the loop."""
        cm = getattr(webpush, "nonblocking_alert_delivery", None)
        self.assertIsNotNone(cm, "webpush.nonblocking_alert_delivery must exist for state_worker")
        sw_src = (REPO_ROOT / "fleetd" / "state_worker.py").read_text(encoding="utf-8")
        self.assertIn("nonblocking_alert_delivery", sw_src)

        self._setup_local_key_and_sub()
        fake_vault = _make_fake_vault(
            self.bin_dir,
            self.vault_store,
            [self.la_dir, self.home / "Library" / "LaunchAgents"],
            require_launchd_for_run=True,
        )
        _make_fake_launchctl(self.bin_dir, self.lc_state, forbid_kickstart_k=True)
        rc, _, err = self._run_fleet_owner(["push", "setup"])
        self.assertEqual(rc, 0, err)

        # Empty cache + delayed signer (0.45 s); inside nonblocking_alert_delivery() the caller returns immediately
        # while the background worker thread finishes signing and delivers the alert without stalling state_worker!
        (self.sd / "webpush-jwt-cache.json").unlink(missing_ok=True)
        _make_fake_launchctl(self.bin_dir, self.lc_state, delay_kickstart_sec=0.45, forbid_kickstart_k=True)
        delivered: list[str] = []
        t0 = time.monotonic()
        with cm():
            res = webpush.send_webpush_notification(
                {"id": "sw-nonblock", "kind": "test", "title": "Loop", "body": "Non-blocking"},
                state_dir=self.sd,
                vault_bin=str(fake_vault),
                http_post_fn=lambda u, _b, _h, _t: (delivered.append(u) or (201, "Created")),
            )
        dt = time.monotonic() - t0
        self.assertTrue(res.get("queued"), f"expected queued background delivery: {res}")
        self.assertLess(dt, 0.2, f"state_worker loop must not block on alert delivery: {dt:.2f}s")
        # Wait for background worker to finish before tearDown deletes self.sd, confirming delivery succeeded!
        if webpush._ASYNC_PUSH_QUEUE is not None:
            webpush._ASYNC_PUSH_QUEUE.join()
        self.assertEqual(len(delivered), 1, "queued state_worker alert must still be delivered in background")


if __name__ == "__main__":
    unittest.main()
