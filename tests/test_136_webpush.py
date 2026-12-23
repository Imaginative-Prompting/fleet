"""Tests for Reload 7.4 Web Push (ported from Reload 8 Part 2): Stdlib Web Push (RFC 8291/8292)
with Vault VAPID, 60 s delayed test alert proof (`sent` -> `opened`), doctor row, and fail-closed HTTP gates.
"""
from __future__ import annotations

import asyncio
import json
import os
import plistlib
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import tests._bootstrap  # noqa: F401
from fleetd import config, security, server, trip, webauthn, webpush

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_FLEET = REPO_ROOT / "bin" / "fleet"


def _write_json(path: Path, obj: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")
    path.chmod(mode)


def _make_fake_vault_cli(root: Path) -> tuple[Path, Path]:
    """Create an isolated fake `vault` CLI script storing secrets OUTSIDE FLEET_STATE_DIR."""
    vault_dir = root / "vault-store"
    vault_dir.mkdir(parents=True, exist_ok=True)
    script = root / "fake-vault"
    script.write_text(
        f"""#!{sys.executable}
import json, os, subprocess, sys
from pathlib import Path

STORE = Path({str(vault_dir)!r})
KEYS_FILE = STORE / "keys.json"
SVCS_FILE = STORE / "services.json"

def _load(p):
    return json.loads(p.read_text()) if p.is_file() else {{}}

argv = sys.argv[1:]
if not argv:
    sys.exit(0)
cmd = argv[0]
if cmd == "add":
    name = argv[1]
    val = sys.stdin.read().strip()
    d = _load(KEYS_FILE)
    d[name] = val
    KEYS_FILE.write_text(json.dumps(d))
    print("stored", name)
    sys.exit(0)
if cmd == "service" and len(argv) >= 3 and argv[1] == "add":
    svcs = _load(SVCS_FILE)
    svcs[argv[2]] = argv[3:]
    SVCS_FILE.write_text(json.dumps(svcs))
    print("service added", argv[2])
    sys.exit(0)
if cmd == "service" and len(argv) >= 3 and argv[1] == "rm":
    svcs = _load(SVCS_FILE)
    svcs.pop(argv[2], None)
    SVCS_FILE.write_text(json.dumps(svcs))
    print("service removed", argv[2])
    sys.exit(0)
if cmd == "run":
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
    # Vault scrubs any secret values from stdout/stderr
    out = r.stdout
    err = r.stderr
    for secret_val in d.values():
        if secret_val:
            out = out.replace(secret_val, "[REDACTED]")
            err = err.replace(secret_val, "[REDACTED]")
    sys.stdout.write(out)
    sys.stderr.write(err)
    sys.exit(r.returncode)
sys.stderr.write(f"unsupported fake vault cmd: {{argv}}\\n")
sys.exit(2)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script, vault_dir


def _make_fake_launchctl_run() -> Any:
    """In-process fake launchctl runner: loads bootstrapped plists and runs their ProgramArguments on kickstart."""
    loaded: dict[str, Path] = {}

    def _run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        act = argv[1] if len(argv) > 1 else ""
        if act == "bootstrap" and len(argv) >= 4:
            pl = Path(argv[3])
            obj = plistlib.loads(pl.read_bytes())
            loaded[str(obj["Label"])] = pl
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if act == "kickstart":
            label = argv[-1].rsplit("/", 1)[-1]
            pl = loaded.get(label)
            if not pl or not pl.is_file():
                return subprocess.CompletedProcess(argv, 113, stdout="", stderr="Could not find service")
            obj = plistlib.loads(pl.read_bytes())
            env = dict(os.environ)
            env.update(obj.get("EnvironmentVariables") or {})
            r = subprocess.run(obj["ProgramArguments"], env=env, capture_output=True, text=True, timeout=15.0)
            return subprocess.CompletedProcess(argv, r.returncode, stdout=r.stdout, stderr=r.stderr)
        if act == "bootout":
            label = argv[-1].rsplit("/", 1)[-1]
            loaded.pop(label, None)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    return _run


class TestWebPushCryptoAndVectors(unittest.TestCase):
    def test_01_nist_sp800_38d_aes128_gcm_vectors(self) -> None:
        """Pure-stdlib AES-128-GCM matches official NIST SP 800-38D Test Cases 1-4 and rejects tampering."""
        # Test Case 1: K=0^128, IV=0^96, P="", A=""
        ct1, tag1 = webpush.aes128_gcm_encrypt(bytes(16), bytes(12), b"", b"")
        self.assertEqual(ct1, b"")
        self.assertEqual(tag1.hex(), "58e2fccefa7e3061367f1d57a4e7455a")
        self.assertEqual(webpush.aes128_gcm_decrypt(bytes(16), bytes(12), ct1, tag1, b""), b"")

        # Test Case 2: K=0^128, IV=0^96, P=0^128, A=""
        ct2, tag2 = webpush.aes128_gcm_encrypt(bytes(16), bytes(12), bytes(16), b"")
        self.assertEqual(ct2.hex(), "0388dace60b6a392f328c2b971b2fe78")
        self.assertEqual(tag2.hex(), "ab6e47d42cec13bdf53a67b21257bddf")
        self.assertEqual(webpush.aes128_gcm_decrypt(bytes(16), bytes(12), ct2, tag2, b""), bytes(16))

        # Test Case 3: K=feffe992..., IV=cafebabefacedbaddecaf888, 64B plaintext
        k3 = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
        iv3 = bytes.fromhex("cafebabefacedbaddecaf888")
        p3 = bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b391aafd255"
        )
        ct3, tag3 = webpush.aes128_gcm_encrypt(k3, iv3, p3, b"")
        self.assertEqual(
            ct3.hex(),
            "42831ec2217774244b7221b784d0d49c"
            "e3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa05"
            "1ba30b396a0aac973d58e091473f5985",
        )
        self.assertEqual(tag3.hex(), "4d5c2af327cd64a62cf35abd2ba6fab4")

        # Test Case 4: with 20-byte AAD and 60-byte plaintext
        p4 = bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39"
        )
        aad4 = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        ct4, tag4 = webpush.aes128_gcm_encrypt(k3, iv3, p4, aad4)
        self.assertEqual(
            ct4.hex(),
            "42831ec2217774244b7221b784d0d49c"
            "e3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa05"
            "1ba30b396a0aac973d58e091",
        )
        self.assertEqual(tag4.hex(), "5bc94fbc3221a5db94fae95ae7121a47")
        self.assertEqual(webpush.aes128_gcm_decrypt(k3, iv3, ct4, tag4, aad4), p4)

        # Tampered ciphertext or tag MUST raise ValueError
        bad_tag = bytes([tag4[0] ^ 1]) + tag4[1:]
        with self.assertRaises(ValueError):
            webpush.aes128_gcm_decrypt(k3, iv3, ct4, bad_tag, aad4)

    def test_02_rfc8291_appendix_a_exact_test_vector_and_roundtrip(self) -> None:
        """Pure-stdlib ECDH + HKDF + aes128gcm matches official IETF RFC 8291 Appendix A byte-for-byte."""
        ua_priv = webpush.b64url_decode("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94")
        ua_pub_exp = webpush.b64url_decode(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
        )
        as_priv = webpush.b64url_decode("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
        as_pub_exp = webpush.b64url_decode(
            "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
        )
        auth = webpush.b64url_decode("BTBZMqHH6r4Tts7J_aSIgg")
        salt = webpush.b64url_decode("DGv6ra1nlYgDCS1FRnbzlw")
        plaintext = b"When I grow up, I want to be a watermelon"
        expected_body = webpush.b64url_decode(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A"
            "_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        )

        self.assertEqual(webpush.p256_public_from_private(ua_priv), ua_pub_exp)
        self.assertEqual(webpush.p256_public_from_private(as_priv), as_pub_exp)

        ecdh = webpush.p256_ecdh(as_priv, ua_pub_exp)
        self.assertEqual(ecdh, webpush.p256_ecdh(ua_priv, as_pub_exp))
        self.assertEqual(webpush.b64url_encode(ecdh), "kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs")

        km = webpush.derive_rfc8291_keys(
            ua_public=ua_pub_exp,
            as_public=as_pub_exp,
            ecdh_secret=ecdh,
            auth_secret=auth,
            salt=salt,
        )
        self.assertEqual(webpush.b64url_encode(km["prk_key"]), "Snr3JMxaHVDXHWJn5wdC52WjpCtd2EIEGBykDcZW32k")
        self.assertEqual(webpush.b64url_encode(km["ikm"]), "S4lYMb_L0FxCeq0WhDx813KgSYqU26kOyzWUdsXYyrg")
        self.assertEqual(webpush.b64url_encode(km["prk"]), "09_eUZGrsvxChDCGRCdkLiDXrReGOEVeSCdCcPBSJSc")
        self.assertEqual(webpush.b64url_encode(km["cek"]), "oIhVW04MRdy2XN9CiKLxTg")
        self.assertEqual(webpush.b64url_encode(km["nonce"]), "4h_95klXJ5E_qnoN")

        encrypted = webpush.encrypt_webpush_payload(
            plaintext,
            ua_public_bytes=ua_pub_exp,
            auth_secret_bytes=auth,
            as_private_bytes=as_priv,
            salt=salt,
            record_size=4096,
        )
        self.assertEqual(len(encrypted), 144)
        self.assertEqual(encrypted, expected_body)
        self.assertEqual(
            webpush.decrypt_webpush_payload(encrypted, ua_private_bytes=ua_priv, auth_secret_bytes=auth),
            plaintext,
        )

        # Random keypair round-trip with padding + tamper detection
        r_priv, r_pub = webpush.generate_p256_keypair()
        r_auth = os.urandom(16)
        msg = json.dumps({"id": "test-1", "title": "Alert", "body": "Tap to confirm"}).encode("utf-8")
        enc2 = webpush.encrypt_webpush_payload(msg, ua_public_bytes=r_pub, auth_secret_bytes=r_auth, pad_len=17)
        self.assertEqual(webpush.decrypt_webpush_payload(enc2, ua_private_bytes=r_priv, auth_secret_bytes=r_auth), msg)
        tampered = enc2[:-1] + bytes([enc2[-1] ^ 0xFF])
        with self.assertRaises(ValueError):
            webpush.decrypt_webpush_payload(tampered, ua_private_bytes=r_priv, auth_secret_bytes=r_auth)

    def test_03_rfc8292_vapid_jwt_and_independent_openssl_verification(self) -> None:
        """RFC 8292 VAPID ES256 JWT verifies both internally and via macOS /usr/bin/openssl."""
        priv, pub = webpush.generate_p256_keypair()
        aud = webpush.extract_push_audience("https://web.push.apple.com/QHS12345/secret-token")
        self.assertEqual(aud, "https://web.push.apple.com")
        self.assertEqual(
            webpush.extract_push_audience("https://push.example.net:8443/sub/abc"),
            "https://push.example.net:8443",
        )

        tok = webpush.build_vapid_jwt(aud=aud, sub="mailto:alerts@example.com", exp=1900000000, private_key_bytes=priv)
        # RFC 6979 deterministic signing produces identical token on repeat call
        self.assertEqual(
            tok,
            webpush.build_vapid_jwt(aud=aud, sub="mailto:alerts@example.com", exp=1900000000, private_key_bytes=priv),
        )
        hdr_hdr = webpush.vapid_authorization_header(tok, webpush.b64url_encode(pub))
        self.assertTrue(hdr_hdr.startswith("vapid t="))
        self.assertIn(f", k={webpush.b64url_encode(pub)}", hdr_hdr)

        claims = webpush.verify_vapid_jwt(tok, public_key_bytes=pub, expected_aud=aud, now=1899999000)
        self.assertEqual(claims["aud"], aud)
        self.assertEqual(claims["sub"], "mailto:alerts@example.com")

        # Independent macOS /usr/bin/openssl verification
        h_b64, p_b64, s_b64 = tok.split(".")
        pem = webpush.p256_public_bytes_to_pem(pub)
        der = webpush.p1363_sig_to_der(webpush.b64url_decode(s_b64))
        self.assertTrue(webauthn.verify_es256_signature(pem, f"{h_b64}.{p_b64}".encode("ascii"), der))

        # Wrong audience, expired token, or tampered payload MUST fail
        with self.assertRaises(ValueError):
            webpush.verify_vapid_jwt(tok, public_key_bytes=pub, expected_aud="https://other.example.net")
        with self.assertRaises(ValueError):
            webpush.verify_vapid_jwt(tok, public_key_bytes=pub, expected_aud=aud, now=1900000001)
        bad_tok = f"{h_b64}.{p_b64}A.{s_b64}"
        with self.assertRaises(Exception):
            webpush.verify_vapid_jwt(bad_tok, public_key_bytes=pub)


class TestVaultVapidAndChiefWait(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-webpush-unit-")
        self.root = Path(self._tmp.name)
        self.sd = self.root / "state"
        self.sd.mkdir(parents=True, exist_ok=True)
        self._prev_env = {
            k: os.environ.get(k)
            for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_NO_DAEMON", "FLEET_SESSION_NAME", "FLEET_AGENT_SESSION")
        }
        os.environ["FLEET_STATE_DIR"] = str(self.sd)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"
        for k in ("FLEET_SESSION_NAME", "FLEET_AGENT_SESSION"):
            os.environ.pop(k, None)

    def tearDown(self) -> None:
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def test_04_vault_vapid_setup_and_signing_zero_private_key_in_state_or_logs(self) -> None:
        """VAPID private key stays ONLY in Vault; Fleet state & logs hold ZERO private key bytes; agents refused CLI."""
        fake_vault, vault_dir = _make_fake_vault_cli(self.root)
        setup_res = webpush.setup_vapid_in_vault(
            subject="https://tail00000.ts.net",
            state_dir=self.sd,
            vault_bin=str(fake_vault),
            launch_agents_dir=self.root / "LaunchAgents",
            launchctl_run_fn=_make_fake_launchctl_run(),
        )
        self.assertTrue(setup_res["ok"])
        self.assertTrue(setup_res["service_registered"])

        vault_keys = json.loads((vault_dir / "keys.json").read_text(encoding="utf-8"))
        priv_b64u = vault_keys[webpush.VAULT_VAPID_KEY_NAME]
        self.assertEqual(len(webpush.b64url_decode(priv_b64u)), 32)
        pub_bytes = webpush.b64url_decode(setup_res["public_key"])
        self.assertEqual(webpush.p256_public_from_private(webpush.b64url_decode(priv_b64u)), pub_bytes)

        # Sign a real VAPID JWT through Vault's `vault run -k ... -- python3 -P -m fleetd.webpush sign-jwt` path!
        jwt_tok = webpush.sign_vapid_jwt_via_vault(
            aud="https://web.push.apple.com",
            sub="https://tail00000.ts.net",
            exp=int(time.time()) + 3600,
            vault_bin=str(fake_vault),
        )
        claims = webpush.verify_vapid_jwt(jwt_tok, public_key_bytes=pub_bytes, expected_aud="https://web.push.apple.com")
        self.assertEqual(claims["sub"], "https://tail00000.ts.net")

        # Verify ZERO files under FLEET_STATE_DIR ever contain the private key!
        for p in self.sd.rglob("*"):
            if p.is_file():
                txt = p.read_text(encoding="utf-8", errors="ignore")
                self.assertNotIn(priv_b64u, txt, f"VAPID private key leaked into {p}")
                self.assertNotIn(webpush.b64url_decode(priv_b64u).hex(), txt, f"VAPID private hex leaked into {p}")

        # Agent caller attempting `fleet push setup` or `fleet push test` MUST be refused (exit 2)
        ag_env = dict(os.environ, FLEET_AGENT_SESSION="1", FLEET_SESSION_NAME="worker-a")
        for subcmd in ("setup", "test"):
            r_ag = subprocess.run(
                [sys.executable, str(BIN_FLEET), "push", subcmd],
                capture_output=True,
                text=True,
                env=ag_env,
                timeout=15.0,
            )
            self.assertEqual(r_ag.returncode, 2, r_ag.stdout + r_ag.stderr)

    def test_05_subscription_privacy_410_pruning_and_device_revocation_cleanup(self) -> None:
        """Endpoints/keys stay 0600 and never leak to state/logs; 410 prunes; device revocation removes subscriptions."""
        fake_vault, _ = _make_fake_vault_cli(self.root)
        webpush.setup_vapid_in_vault(
            subject="mailto:alerts@example.com",
            state_dir=self.sd,
            vault_bin=str(fake_vault),
            launch_agents_dir=self.root / "LaunchAgents",
            launchctl_run_fn=_make_fake_launchctl_run(),
        )

        ua1_priv, ua1_pub = webpush.generate_p256_keypair()
        ua1_auth = os.urandom(16)
        ep1 = "https://web.push.apple.com/secret-token-alpha-1111"
        sub1 = {
            "endpoint": ep1,
            "keys": {"p256dh": webpush.b64url_encode(ua1_pub), "auth": webpush.b64url_encode(ua1_auth)},
        }
        reg1 = webpush.register_push_subscription(sub1, device_id="dev-phone-1", label="Phone 1", state_dir=self.sd)
        self.assertEqual(reg1["subscription_count"], 1)
        self.assertNotIn("endpoint", reg1)
        self.assertNotIn("keys", reg1)

        # File permissions MUST be 0600
        mode = stat.S_IMODE((self.sd / "push-subscriptions.json").stat().st_mode)
        self.assertEqual(mode, 0o600)

        # Add a second subscription that will return 410 Gone
        _, ua2_pub = webpush.generate_p256_keypair()
        ua2_auth = os.urandom(16)
        ep2 = "https://fcm.googleapis.com/fcm/send/secret-token-beta-2222"
        webpush.register_push_subscription(
            {"endpoint": ep2, "keys": {"p256dh": webpush.b64url_encode(ua2_pub), "auth": webpush.b64url_encode(ua2_auth)}},
            device_id="dev-phone-2",
            label="Phone 2",
            state_dir=self.sd,
        )

        # Send notification: ep1 returns 201 (and decrypts cleanly!), ep2 returns 410 -> auto-pruned!
        delivered_bodies: list[bytes] = []

        def _fake_post(url: str, body: bytes, hdrs: dict[str, str], _timeout: float) -> tuple[int, str]:
            self.assertEqual(hdrs["Content-Encoding"], "aes128gcm")
            self.assertTrue(hdrs["Authorization"].startswith("vapid t="))
            if url == ep1:
                delivered_bodies.append(body)
                return 201, "Created"
            return 410, "Gone"

        res = webpush.send_webpush_notification(
            {"id": "inc-1", "kind": "chief_down", "title": "Alert", "body": "Check Deck"},
            state_dir=self.sd,
            vault_bin=str(fake_vault),
            http_post_fn=_fake_post,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["sent"], 1)
        self.assertEqual(res["pruned"], 1)
        self.assertEqual(len(webpush.load_push_subscriptions(state_dir=self.sd)), 1)
        # Verify encrypted body decrypts with phone 1's private key
        dec = json.loads(
            webpush.decrypt_webpush_payload(delivered_bodies[0], ua_private_bytes=ua1_priv, auth_secret_bytes=ua1_auth).decode("utf-8")
        )
        self.assertEqual(dec["id"], "inc-1")

        # Verify ZERO endpoints or keys appear in state summary, audit log, or CLI status
        state_json = json.dumps(webpush.build_push_state_payload(state_dir=self.sd))
        audit_txt = (self.sd / "logs" / "webpush-audit.jsonl").read_text(encoding="utf-8")
        r_st = subprocess.run([sys.executable, str(BIN_FLEET), "push", "status", "--json"], capture_output=True, text=True, env=dict(os.environ), timeout=15.0)
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        for secret_s in (ep1, ep2, "secret-token-alpha-1111", "secret-token-beta-2222", webpush.b64url_encode(ua1_auth), webpush.b64url_encode(ua1_pub)):
            self.assertNotIn(secret_s, state_json)
            self.assertNotIn(secret_s, audit_txt)
            self.assertNotIn(secret_s, r_st.stdout)

        # Revoking dev-phone-1 via security.revoke_device automatically removes its push subscription!
        security.enroll_device("dev-phone-1", node_key="nk-1", label="Phone 1")
        security.revoke_device("dev-phone-1")
        self.assertEqual(webpush.load_push_subscriptions(state_dir=self.sd), [])

    def test_07_doctor_web_push_row(self) -> None:
        """Doctor 'Web push' row reflects not configured (info) -> unproven (warn) -> proven (ok)."""
        with patch.object(trip, "account_statuses", return_value=[]):
            doc0 = trip.run_doctor()
        wp0 = next(c for c in doc0["checks"] if c["name"] == "Web push")
        self.assertEqual(wp0["severity"], "info")

        fake_vault, _ = _make_fake_vault_cli(self.root)
        webpush.setup_vapid_in_vault(
            subject="mailto:alerts@example.com",
            state_dir=self.sd,
            vault_bin=str(fake_vault),
            launch_agents_dir=self.root / "LaunchAgents",
            launchctl_run_fn=_make_fake_launchctl_run(),
        )
        _, ua_pub = webpush.generate_p256_keypair()
        sub = webpush.register_push_subscription(
            {"endpoint": "https://web.push.apple.com/tok-doc", "keys": {"p256dh": webpush.b64url_encode(ua_pub), "auth": webpush.b64url_encode(os.urandom(16))}},
            state_dir=self.sd,
        )
        with patch.object(trip, "account_statuses", return_value=[]):
            doc1 = trip.run_doctor()
        wp1 = next(c for c in doc1["checks"] if c["name"] == "Web push")
        self.assertEqual(wp1["severity"], "warn")
        self.assertIn("unproven", wp1["detail"].lower())

        rec = webpush.schedule_test_alert(delay_sec=0.0, sub_id=sub["id"], state_dir=self.sd, now=1000.0)
        webpush.deliver_scheduled_test_alert(
            rec["id"],
            state_dir=self.sd,
            vault_bin=str(fake_vault),
            http_post_fn=lambda _u, _b, _h, _t: (201, "Created"),
            now=1000.0,
        )
        webpush.record_test_alert_opened(rec["id"], sub_id=sub["id"], state_dir=self.sd, now=1005.0)
        with patch.object(trip, "account_statuses", return_value=[]):
            doc2 = trip.run_doctor()
        wp2 = next(c for c in doc2["checks"] if c["name"] == "Web push")
        self.assertEqual(wp2["severity"], "ok")
        self.assertIn("proven on 1 of 1 device", wp2["detail"].lower())


class TestWebPushHTTPLifecycle(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-webpush-http-")
        self.root = Path(self._tmp.name)
        self.sd = self.root / "state"
        self.sd.mkdir(parents=True, exist_ok=True)
        self._prev_env = {
            k: os.environ.get(k)
            for k in ("FLEET_STATE_DIR", "FLEET_ISOLATED", "FLEET_NO_DAEMON", "FLEET_DISABLE_PEERS", "FLEET_DISABLE_WATCHDOG", "FLEET_DISABLE_SWEEPER", "FLEET_DISABLE_BUG_WATCHER", "FLEET_DISABLE_BOOT_RELAUNCH")
        }
        os.environ["FLEET_STATE_DIR"] = str(self.sd)
        os.environ["FLEET_ISOLATED"] = "1"
        os.environ["FLEET_NO_DAEMON"] = "1"
        os.environ["FLEET_DISABLE_PEERS"] = "1"
        os.environ["FLEET_DISABLE_WATCHDOG"] = "1"
        os.environ["FLEET_DISABLE_SWEEPER"] = "1"
        os.environ["FLEET_DISABLE_BUG_WATCHER"] = "1"
        os.environ["FLEET_DISABLE_BOOT_RELAUNCH"] = "1"

        self.fake_vault, self.vault_store = _make_fake_vault_cli(self.root)
        webpush.setup_vapid_in_vault(
            subject="https://tail00000.ts.net",
            state_dir=self.sd,
            vault_bin=str(self.fake_vault),
            launch_agents_dir=self.root / "LaunchAgents",
            launchctl_run_fn=_make_fake_launchctl_run(),
        )
        _write_json(self.sd / "accounts.json", [])
        _write_json(
            self.sd / "passkeys.json",
            [{"id": "pk-1", "label": "Phone Face ID", "rp_id": "tail00000.ts.net", "public_key_pem": "PEM", "created_at": time.time()}],
        )
        self._valid_proof = "stepup-push-ok"
        self.srv = server.FleetHTTPServer(host="127.0.0.1", port=0)
        self.srv._allow_loopback_peer_auth = False
        self._p_stepup = patch.object(
            self.srv.backend,
            "consume_step_up_proof",
            side_effect=lambda p: p == self._valid_proof,
        )
        self._p_stepup.start()
        self._p_usage = patch("fleetd.usage.collect_all_usage", return_value={"accounts": [], "updated_at": time.time(), "system": {}})
        self._p_usage.start()
        self._p_sess = patch("fleetd.messaging.list_sessions", return_value=[])
        self._p_sess.start()
        await self.srv.start()
        self.port = self.srv._bound_port

    async def asyncTearDown(self) -> None:
        await self.srv.close()
        self._p_stepup.stop()
        self._p_usage.stop()
        self._p_sess.stop()
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    async def _req(self, method: str, path: str, *, body: Any = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port, limit=1024 * 1024)
        try:
            raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
            hdrs = {
                "Host": f"127.0.0.1:{self.port}",
                "Authorization": f"Bearer {self.srv.owner_token}",
                "Content-Length": str(len(raw_body)),
            }
            if body is not None:
                hdrs["Content-Type"] = "application/json"
            if headers:
                hdrs.update(headers)
            head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
            writer.write(head.encode("utf-8") + raw_body)
            await writer.drain()
            status_line = (await asyncio.wait_for(reader.readline(), timeout=15.0)).decode("utf-8", errors="replace").strip()
            code = int(status_line.split()[1])
            clen = 0
            while True:
                line = (await asyncio.wait_for(reader.readline(), timeout=15.0)).decode("utf-8", errors="replace")
                if line in ("\r\n", "\n", ""):
                    break
                if line.lower().startswith("content-length:"):
                    clen = int(line.split(":", 1)[1].strip())
            payload_b = await asyncio.wait_for(reader.readexactly(clen), timeout=15.0) if clen else b"{}"
            return code, json.loads(payload_b.decode("utf-8"))
        finally:
            writer.close()
            await writer.wait_closed()

    def _remote_headers(self, *, proof: str | None = None) -> dict[str, str]:
        h = {
            "X-Fleet-Remote-Client": "1",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "tail00000.ts.net",
            "Origin": f"http://127.0.0.1:{self.port}",
            "Sec-Fetch-Site": "same-origin",
        }
        if proof:
            h["X-Fleet-Passkey-Proof"] = proof
        return h

    async def test_06_delayed_test_alert_proof_unproven_until_opened_and_http_gates(self) -> None:
        """Full HTTP lifecycle: agent 403, remote passkey 428, unproven -> sent -> opened -> proven, zero secret leaks."""
        ua_priv, ua_pub = webpush.generate_p256_keypair()
        ua_auth = os.urandom(16)
        ep = "https://web.push.apple.com/secret-http-endpoint-9999"
        sub_body = {
            "subscription": {
                "endpoint": ep,
                "keys": {"p256dh": webpush.b64url_encode(ua_pub), "auth": webpush.b64url_encode(ua_auth)},
            },
            "label": "Test Phone",
        }

        # 1. GET /api/push/vapid-key returns public key & proven=False (unproven), and NEVER exposes subject!
        c_vk, d_vk = await self._req("GET", "/api/push/vapid-key")
        self.assertEqual(c_vk, 200, d_vk)
        self.assertTrue(d_vk["configured"])
        self.assertFalse(d_vk["proven"])
        self.assertEqual(d_vk["status"], "unproven")
        self.assertNotIn("subject", d_vk)
        self.assertNotIn("tail00000.ts.net", json.dumps(d_vk))

        c_pst0, d_pst0 = await self._req("GET", "/api/push/status")
        self.assertEqual(c_pst0, 200, d_pst0)
        self.assertNotIn("subject", d_pst0)
        self.assertNotIn("tail00000.ts.net", json.dumps(d_pst0))

        # 2. Agent callers get 403 on subscribe, test, opened, unsubscribe
        for meth, pth, bd in (
            ("POST", "/api/push/subscribe", sub_body),
            ("POST", "/api/push/test", {"delay_sec": 60}),
            ("POST", "/api/push/opened", {"test_id": "push-test-fake"}),
            ("DELETE", "/api/push/subscribe", {"id": "sub-1"}),
        ):
            c_ag, d_ag = await self._req(meth, pth, headers={"X-Fleet-Caller-Kind": "agent"}, body=bd)
            self.assertEqual(c_ag, 403, (pth, d_ag))

        # 3. Remote owner subscribe without passkey proof -> 428; with proof -> 200 (never echoes endpoint/keys)
        c_428, d_428 = await self._req("POST", "/api/push/subscribe", headers=self._remote_headers(), body=sub_body)
        self.assertEqual(c_428, 428, d_428)
        self.assertTrue(d_428.get("passkey_required"))

        c_sub, d_sub = await self._req("POST", "/api/push/subscribe", headers=self._remote_headers(proof=self._valid_proof), body=sub_body)
        self.assertEqual(c_sub, 200, d_sub)
        self.assertEqual(d_sub["subscription_count"], 1)
        self.assertFalse(d_sub["proven"])
        self.assertNotIn(ep, json.dumps(d_sub))

        # 4. /api/state shows push unproven with ZERO endpoints/keys!
        c_st0, st0 = await self._req("GET", "/api/state")
        self.assertEqual(c_st0, 200)
        self.assertEqual(st0["push"]["status"], "unproven")
        self.assertFalse(st0["push"]["proven"])
        self.assertNotIn(ep, json.dumps(st0))
        self.assertNotIn(webpush.b64url_encode(ua_auth), json.dumps(st0))

        # 5. Remote POST /api/push/test without proof -> 428; with proof & default delay -> 60 s!
        c_t428, _ = await self._req("POST", "/api/push/test", headers=self._remote_headers(), body={})
        self.assertEqual(c_t428, 428)

        c_t60, d_t60 = await self._req("POST", "/api/push/test", headers=self._remote_headers(proof=self._valid_proof), body={})
        self.assertEqual(c_t60, 200, d_t60)
        self.assertEqual(d_t60["delay_sec"], 60.0)
        self.assertEqual(d_t60["state"], "scheduled")
        # Premature /api/push/opened BEFORE send -> 400!
        c_pre, _ = await self._req("POST", "/api/push/opened", headers=self._remote_headers(), body={"test_id": d_t60["test_id"]})
        self.assertEqual(c_pre, 400)

        # 6. Trigger fast delayed test alert (0.05 s) with real Vault VAPID signing + encrypted delivery capture
        captured: list[tuple[str, bytes, dict[str, str]]] = []

        def _cap_post(url: str, body: bytes, hdrs: dict[str, str], _t: float) -> tuple[int, str]:
            captured.append((url, body, hdrs))
            return 201, "Created"

        orig_deliver = webpush.deliver_scheduled_test_alert

        def _deliver_with_fake_vault(tid: str) -> dict[str, Any]:
            return orig_deliver(tid, state_dir=self.sd, vault_bin=str(self.fake_vault), http_post_fn=_cap_post)

        with patch.object(server, "deliver_scheduled_test_alert", side_effect=_deliver_with_fake_vault):
            c_tf, d_tf = await self._req(
                "POST",
                "/api/push/test",
                headers=self._remote_headers(proof=self._valid_proof),
                body={"delay_sec": 0.05},
            )
            self.assertEqual(c_tf, 200, d_tf)
            tid = d_tf["test_id"]
            # Wait for delayed delivery (generous bound for nice-19 CPU load)
            for _ in range(200):
                if captured:
                    break
                await asyncio.sleep(0.05)
            await asyncio.sleep(0.05)

        self.assertEqual(len(captured), 1)
        cap_url, cap_body, cap_hdrs = captured[0]
        self.assertEqual(cap_url, ep)
        self.assertEqual(cap_hdrs["Content-Encoding"], "aes128gcm")
        dec = json.loads(
            webpush.decrypt_webpush_payload(cap_body, ua_private_bytes=ua_priv, auth_secret_bytes=ua_auth).decode("utf-8")
        )
        self.assertEqual(dec["test_id"], tid)
        self.assertEqual(dec["kind"], "test_alert")

        # After sent, BEFORE owner tap -> /api/state STILL says unproven!
        c_st1, st1 = await self._req("GET", "/api/state")
        self.assertEqual(c_st1, 200)
        self.assertEqual(st1["push"]["last_test"]["state"], "sent")
        self.assertFalse(st1["push"]["proven"])
        self.assertEqual(st1["push"]["status"], "unproven")

        # Owner taps alert -> POST /api/push/opened -> /api/state flips to proven=True!
        c_op, d_op = await self._req("POST", "/api/push/opened", headers=self._remote_headers(), body={"test_id": tid})
        self.assertEqual(c_op, 200, d_op)
        self.assertTrue(d_op["proven"])

        c_st2, st2 = await self._req("GET", "/api/state")
        self.assertEqual(c_st2, 200)
        self.assertTrue(st2["push"]["proven"])
        self.assertEqual(st2["push"]["status"], "proven")
        self.assertIsNotNone(st2["push"]["last_opened_at"])
        self.assertEqual(st2["push"]["last_test"]["state"], "opened")

    async def test_08_push_per_sub_proof_jwt_cache_quick_tap_overdue_and_error_codes(self) -> None:
        """Verify 12h VAPID JWT cache + pinned mint-cache script, per-device push proof, idempotent opened, and error codes."""
        # 1. VAPID JWT 12h per-origin cache + pinned mint-cache script + audit log wording
        _, pub_mac = webpush.generate_p256_keypair()
        auth_mac = os.urandom(16)
        _, pub_phone = webpush.generate_p256_keypair()
        auth_phone = os.urandom(16)
        ep_mac = "https://web.push.apple.com/QMacDeviceEndpointSecret"
        ep_phone = "https://web.push.apple.com/QPhoneDeviceEndpointSecret"

        # Seed trusted_devices.json so subscriptions inherit the exact Settings -> Devices label!
        _write_json(
            self.sd / "trusted_devices.json",
            {
                "enrolled": [
                    {"stable_id": "dev-mac-1", "label": "Work Mac Studio", "os": "macOS"},
                    {"stable_id": "dev-phone-1", "label": "Owner Phone 16", "os": "iOS"},
                ],
                "pending": [],
            },
        )
        sub_mac = webpush.register_push_subscription(
            {"endpoint": ep_mac, "keys": {"p256dh": webpush.b64url_encode(pub_mac), "auth": webpush.b64url_encode(auth_mac)}},
            device_id="dev-mac-1",
            label="Browser",
            state_dir=self.sd,
            now=1000.0,
        )
        sub_phone = webpush.register_push_subscription(
            {"endpoint": ep_phone, "keys": {"p256dh": webpush.b64url_encode(pub_phone), "auth": webpush.b64url_encode(auth_phone)}},
            device_id="dev-phone-1",
            label="Browser",
            state_dir=self.sd,
            now=1001.0,
        )

        # Pinned Vault LaunchAgent script (`tools/vapid_mint_cache.py`) pre-warms 12h cache via `vault run`
        repo_root = Path(__file__).resolve().parent.parent
        mint_script = repo_root / "tools" / "vapid_mint_cache.py"
        r_mint = subprocess.run(
            [
                str(self.fake_vault),
                "run",
                "-k",
                "fleet/VAPID_PRIVATE_KEY=FLEET_VAPID_PRIVATE_KEY",
                "--",
                sys.executable,
                "-P",
                str(mint_script),
                "--state-dir",
                str(self.sd),
            ],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(r_mint.returncode, 0, r_mint.stderr)
        cache_file = self.sd / "webpush-jwt-cache.json"
        self.assertTrue(cache_file.is_file())
        self.assertEqual(cache_file.stat().st_mode & 0o777, 0o600)

        # Audit log contains ONLY "signed for web.push.apple.com" (zero private key, zero JWT)
        audit_text = (self.sd / "logs" / "webpush-audit.jsonl").read_text(encoding="utf-8")
        self.assertIn("signed for web.push.apple.com", audit_text)
        self.assertNotIn("QMacDeviceEndpointSecret", audit_text)
        stored_priv = json.loads((self.vault_store / "keys.json").read_text(encoding="utf-8")).get("fleet/VAPID_PRIVATE_KEY", "")
        self.assertTrue(stored_priv)
        self.assertNotIn(stored_priv, audit_text)

        # Sending with cache warm makes ZERO Vault signer calls!
        signer_calls: list[str] = []

        def _counting_signer(aud: str, sub: str, exp: int) -> str:
            signer_calls.append(aud)
            raise AssertionError("Should have hit 12h JWT cache instead of calling Vault!")

        # A1: Prove Mac ONLY -> Phone stays proven=False; `subscriptions[]` exposes per-sub proof with ZERO endpoints
        rec_mac = webpush.schedule_test_alert(delay_sec=0.0, sub_id=sub_mac["id"], state_dir=self.sd, now=1010.0)
        sent_urls: list[str] = []

        def _post_ok(url: str, _b: bytes, _h: dict[str, str], _t: float) -> tuple[int, str]:
            sent_urls.append(url)
            return 201, "Created"

        d_mac = webpush.deliver_scheduled_test_alert(
            rec_mac["id"],
            state_dir=self.sd,
            jwt_signer=_counting_signer,
            http_post_fn=_post_ok,
            now=1010.0,
        )
        self.assertTrue(d_mac["ok"])
        self.assertEqual(signer_calls, [])
        self.assertEqual(sent_urls, [ep_mac])  # targeted Mac ONLY!
        # Idempotent /api/push/opened: arriving TWICE (SW + opened page) returns 200 both times!
        c_op1, d_op1 = await self._req("POST", "/api/push/opened", headers=self._remote_headers(), body={"test_id": rec_mac["id"]})
        self.assertEqual(c_op1, 200, d_op1)
        self.assertFalse(d_op1.get("already_opened"))
        c_op2, d_op2 = await self._req("POST", "/api/push/opened", headers=self._remote_headers(), body={"test_id": rec_mac["id"]})
        self.assertEqual(c_op2, 200, d_op2)
        self.assertTrue(d_op2.get("already_opened"))
        self.assertEqual(d_op2["opened_at"], d_op1["opened_at"])

        c_ps, ps_body = await self._req("GET", "/api/push/status")
        self.assertEqual(c_ps, 200, ps_body)
        self.assertNotIn(ep_mac, json.dumps(ps_body))
        self.assertNotIn(ep_phone, json.dumps(ps_body))
        self.assertTrue(ps_body["proven"])
        self.assertFalse(ps_body["all_proven"])
        self.assertEqual(ps_body["proven_count"], 1)
        self.assertEqual(ps_body["summary"], "proven on 1 of 2 devices")
        self.assertEqual(ps_body["last_test"]["subscription_id"], sub_mac["id"])
        subs_by_id = {s["id"]: s for s in ps_body["subscriptions"]}
        self.assertTrue(subs_by_id[sub_mac["id"]]["proven"])
        self.assertEqual(subs_by_id[sub_mac["id"]]["label"], "Work Mac Studio")
        self.assertFalse(subs_by_id[sub_phone["id"]]["proven"])
        self.assertEqual(subs_by_id[sub_phone["id"]]["label"], "Owner Phone 16")

        # A2: Broadcast test where Mac gets 201 and Phone gets 403 -> state MUST be "failed", error_code="refused"!
        # A3: Quick tap during the send (inside Phone's HTTP callback right after Mac returned 201) MUST succeed!
        rec_both = webpush.schedule_test_alert(delay_sec=0.0, sub_id=None, state_dir=self.sd, now=1020.0)
        quick_tap_result: dict[str, Any] = {}

        def _post_mac_201_phone_403_with_quick_tap(url: str, _b: bytes, _h: dict[str, str], _t: float) -> tuple[int, str]:
            if url == ep_mac:
                return 201, "Created"
            # Mid-send quick tap on Mac right after Mac accepted -> must NOT hit 400!
            quick_tap_result.update(
                webpush.record_test_alert_opened(rec_both["id"], sub_id=sub_mac["id"], state_dir=self.sd, now=1020.5)
            )
            return 403, "Forbidden"

        d_mix = webpush.deliver_scheduled_test_alert(
            rec_both["id"],
            state_dir=self.sd,
            jwt_signer=_counting_signer,
            http_post_fn=_post_mac_201_phone_403_with_quick_tap,
            now=1020.0,
        )
        self.assertTrue(quick_tap_result.get("ok"))
        self.assertFalse(d_mix["all_ok"])
        self.assertEqual(d_mix["error_code"], "refused")

        # Targeted test on Phone returning 403 -> state="failed", error_code="refused"
        rec_ph = webpush.schedule_test_alert(delay_sec=0.0, sub_id=sub_phone["id"], state_dir=self.sd, now=1030.0)
        d_ph = webpush.deliver_scheduled_test_alert(
            rec_ph["id"],
            state_dir=self.sd,
            jwt_signer=_counting_signer,
            http_post_fn=lambda _u, _b, _h, _t: (403, "Forbidden"),
            now=1030.0,
        )
        self.assertEqual(d_ph["state"], "failed")
        self.assertEqual(d_ph["error_code"], "refused")

        # A1 pruning: when Mac (the only proven device) gets 410, Mac is pruned and aggregate `proven` drops to False!
        res_410 = webpush.send_webpush_notification(
            {"kind": "alert"},
            sub_id=sub_mac["id"],
            state_dir=self.sd,
            jwt_signer=_counting_signer,
            http_post_fn=lambda _u, _b, _h, _t: (410, "Gone"),
            now=1040.0,
        )
        self.assertEqual(res_410["pruned"], 1)
        self.assertEqual(res_410["error_code"], "gone")
        st_after_prune = webpush.build_push_state_payload(state_dir=self.sd, now=1041.0)
        self.assertFalse(st_after_prune["proven"])
        self.assertEqual([s["id"] for s in st_after_prune["subscriptions"]], [sub_phone["id"]])

        # A5: Vault missing/unexecutable error -> error_code="vault", ZERO raw "[Errno 2]" or file paths in /api/push/status!
        cache_file.unlink()
        rec_v = webpush.schedule_test_alert(delay_sec=0.0, sub_id=sub_phone["id"], state_dir=self.sd, now=1050.0)
        d_v = webpush.deliver_scheduled_test_alert(
            rec_v["id"],
            state_dir=self.sd,
            vault_bin="/nonexistent/secret-dir/missing-bin",
            http_post_fn=_post_ok,
            now=1050.0,
        )
        self.assertEqual(d_v["state"], "failed")
        self.assertEqual(d_v["error_code"], "vault")
        c_ps2, ps2 = await self._req("GET", "/api/push/status")
        self.assertEqual(c_ps2, 200)
        self.assertEqual(ps2["last_test"]["error_code"], "vault")
        self.assertNotIn("Errno", json.dumps(ps2))
        self.assertNotIn("/nonexistent", json.dumps(ps2))

        # A4: Overdue `scheduled` test (> 120s past scheduled_for) reports state="failed", error_code="interrupted"
        webpush.schedule_test_alert(delay_sec=60.0, sub_id=sub_phone["id"], state_dir=self.sd, now=2000.0)
        st_overdue = webpush.build_push_state_payload(state_dir=self.sd, now=2000.0 + 7200.0)
        self.assertEqual(st_overdue["last_test"]["state"], "failed")
        self.assertEqual(st_overdue["last_test"]["error_code"], "interrupted")

    async def test_09_push_routes_fail_closed_on_agent_browser_and_peer_check_unavailable(self) -> None:
        """Loopback browser requests to /api/push/* must fail closed: agent -> 403, could_not_check -> 503."""
        _, ua_pub = webpush.generate_p256_keypair()
        sub_body = {
            "subscription": {
                "endpoint": "https://web.push.apple.com/loopback-check-endpoint",
                "keys": {"p256dh": webpush.b64url_encode(ua_pub), "auth": webpush.b64url_encode(os.urandom(16))},
            },
            "label": "Loopback Check",
        }
        browser_hdrs = {
            "Origin": f"http://127.0.0.1:{self.port}",
            "Sec-Fetch-Site": "same-origin",
        }
        routes = (
            ("POST", "/api/push/subscribe", sub_body),
            ("DELETE", "/api/push/subscribe", {"id": "sub-1"}),
            ("POST", "/api/push/unsubscribe", {"id": "sub-1"}),
            ("POST", "/api/push/test", {"delay_sec": 60}),
            ("POST", "/api/push/opened", {"test_id": "push-test-fake"}),
        )
        with patch.object(
            server,
            "classify_loopback_peer",
            return_value={"outcome": "agent", "label": "agent-browser"},
        ):
            for meth, pth, bd in routes:
                code, data = await self._req(meth, pth, headers=browser_hdrs, body=bd)
                self.assertEqual(code, 403, (meth, pth, data))
                self.assertEqual(data.get("reason"), "agent_caller_refused")

        with patch.object(
            server,
            "classify_loopback_peer",
            return_value={"outcome": "could_not_check", "reason": "lsof_timeout"},
        ):
            for meth, pth, bd in routes:
                code, data = await self._req(meth, pth, headers=browser_hdrs, body=bd)
                self.assertEqual(code, 503, (meth, pth, data))
                self.assertEqual(data.get("reason"), "peer_check_unavailable")

    async def test_10_auto_vapid_on_server_start_zero_mac_steps_and_no_secret_leak(self) -> None:
        """fleetd auto-creates 0600 VAPID keys under state_dir on first start; works with no Mac step and leaks 0 secrets."""
        with tempfile.TemporaryDirectory(prefix="fleet-auto-vapid-") as td:
            sd2 = Path(td) / "state"
            sd2.mkdir(parents=True, mode=0o700)
            _write_json(sd2 / "accounts.json", [])
            prev_sd = os.environ.get("FLEET_STATE_DIR")
            os.environ["FLEET_STATE_DIR"] = str(sd2)
            srv2 = server.FleetHTTPServer(host="127.0.0.1", port=0)
            srv2._allow_loopback_peer_auth = False
            try:
                await srv2.start()
                pub_p = sd2 / "webpush-public.json"
                priv_p = sd2 / "webpush-vapid-private.json"
                self.assertTrue(pub_p.is_file())
                self.assertTrue(priv_p.is_file())
                self.assertEqual(pub_p.stat().st_mode & 0o777, 0o600)
                self.assertEqual(priv_p.stat().st_mode & 0o777, 0o600)

                priv_doc = json.loads(priv_p.read_text(encoding="utf-8"))
                priv_secret = priv_doc["private_key"]
                self.assertTrue(priv_secret)
                pub_text = pub_p.read_text(encoding="utf-8")
                self.assertNotIn(priv_secret, pub_text)

                # Local state-file signing works end-to-end with ZERO Vault CLI!
                ua_priv, ua_pub = webpush.generate_p256_keypair()
                ua_auth = os.urandom(16)
                ep = "https://web.push.apple.com/auto-vapid-endpoint-1"
                webpush.register_push_subscription(
                    {"endpoint": ep, "keys": {"p256dh": webpush.b64url_encode(ua_pub), "auth": webpush.b64url_encode(ua_auth)}},
                    state_dir=sd2,
                )
                captured: list[tuple[str, bytes, dict[str, str]]] = []
                res = webpush.send_webpush_notification(
                    {"id": "one-tap-1", "kind": "one_tap", "tab": "onetap", "title": "One Tap", "body": "Tap now"},
                    state_dir=sd2,
                    vault_bin="/nonexistent/vault",
                    http_post_fn=lambda u, b, h, _t: (captured.append((u, b, h)) or (201, "Created")),
                )
                self.assertTrue(res["ok"], res)
                self.assertEqual(len(captured), 1)
                dec = json.loads(
                    webpush.decrypt_webpush_payload(captured[0][1], ua_private_bytes=ua_priv, auth_secret_bytes=ua_auth).decode("utf-8")
                )
                self.assertEqual(dec["tab"], "onetap")
                self.assertEqual(dec["id"], "one-tap-1")

                # State payload & audit log contain ZERO private key bytes!
                st_payload = webpush.build_push_state_payload(state_dir=sd2)
                self.assertTrue(st_payload["configured"])
                self.assertNotIn(priv_secret, json.dumps(st_payload))
                audit_txt = (sd2 / "logs" / "webpush-audit.jsonl").read_text(encoding="utf-8")
                self.assertNotIn(priv_secret, audit_txt)
                self.assertIn("vapid_auto_created", audit_txt)

                # Migrating to Vault via setup_vapid_in_vault deletes the local private key file!
                fake_v, _ = _make_fake_vault_cli(Path(td))
                webpush.setup_vapid_in_vault(
                    subject="mailto:alerts@example.com",
                    state_dir=sd2,
                    vault_bin=str(fake_v),
                    launch_agents_dir=Path(td) / "LaunchAgents",
                    launchctl_run_fn=_make_fake_launchctl_run(),
                )
                self.assertFalse(priv_p.exists())
                self.assertEqual(webpush.load_vapid_public_config(state_dir=sd2)["key_storage"], "vault")
            finally:
                await srv2.close()
                if prev_sd is None:
                    os.environ.pop("FLEET_STATE_DIR", None)
                else:
                    os.environ["FLEET_STATE_DIR"] = prev_sd

    def test_11_auto_vapid_reads_repo_local_git_email_only_and_never_leaks_it(self) -> None:
        """Auto-VAPID takes mailto:<repo-local git user.email>, ignores global gitconfig, falls back to placeholder, and leaks 0 email."""
        with tempfile.TemporaryDirectory(prefix="fleet-vapid-git-") as td:
            root = Path(td)
            repo_a = root / "repo-with-local"
            repo_a.mkdir()
            subprocess.run(["git", "init", "-q", str(repo_a)], check=True)
            demo_email = "999999+demo-org" + "@" + "users.noreply.github.com"
            subprocess.run(["git", "-C", str(repo_a), "config", "--local", "user.email", demo_email], check=True)

            sd_a = root / "state-a"
            sd_a.mkdir(mode=0o700)
            res_a = webpush.ensure_vapid_configured(state_dir=sd_a, repo_dir=repo_a)
            self.assertTrue(res_a["created"])
            self.assertFalse(res_a["subject_is_placeholder"])
            pub_a = webpush.load_vapid_public_config(state_dir=sd_a)
            self.assertEqual(pub_a["subject"], f"mailto:{demo_email}")

            # Email MUST NEVER appear in /api/state payload, Deck sanitizer, or audit log!
            st_a = webpush.build_push_state_payload(state_dir=sd_a)
            self.assertFalse(st_a["subject_is_placeholder"])
            deck_a = server.sanitize_deck_state_payload({"push": st_a})
            self.assertFalse(deck_a["push"]["subject_is_placeholder"])
            audit_a = (sd_a / "logs" / "webpush-audit.jsonl").read_text(encoding="utf-8")
            for blob in (json.dumps(st_a), json.dumps(deck_a), audit_a):
                self.assertNotIn(demo_email, blob)

            # Repo WITHOUT local user.email MUST ignore global gitconfig and fall back to placeholder!
            repo_b = root / "repo-no-local"
            repo_b.mkdir()
            subprocess.run(["git", "init", "-q", str(repo_b)], check=True)
            global_cfg = root / "global.gitconfig"
            global_cfg.write_text("[user]\n\temail = private-global@personal.invalid\n", encoding="utf-8")
            sd_b = root / "state-b"
            sd_b.mkdir(mode=0o700)
            with patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(global_cfg)}):
                res_b = webpush.ensure_vapid_configured(state_dir=sd_b, repo_dir=repo_b)
            self.assertTrue(res_b["subject_is_placeholder"])
            pub_b = webpush.load_vapid_public_config(state_dir=sd_b)
            self.assertEqual(pub_b["subject"], webpush.DEFAULT_VAPID_SUBJECT)
            self.assertNotIn("private-global@personal.invalid", json.dumps(pub_b))
            st_b = webpush.build_push_state_payload(state_dir=sd_b)
            self.assertTrue(st_b["subject_is_placeholder"])
            audit_b = (sd_b / "logs" / "webpush-audit.jsonl").read_text(encoding="utf-8")
            self.assertIn("vapid subject not set", audit_b)
            self.assertNotIn("private-global@personal.invalid", audit_b)

            # Repo with a non-noreply personal local email MUST ALSO be refused (stays placeholder, never leaked)!
            subprocess.run(["git", "-C", str(repo_b), "config", "--local", "user.email", "someone@personal-domain.example"], check=True)
            res_b_pers = webpush.ensure_vapid_configured(state_dir=sd_b, repo_dir=repo_b)
            self.assertTrue(res_b_pers["subject_is_placeholder"])
            pub_b_pers = webpush.load_vapid_public_config(state_dir=sd_b)
            self.assertEqual(pub_b_pers["subject"], webpush.DEFAULT_VAPID_SUBJECT)
            self.assertNotIn("someone@personal-domain.example", json.dumps(pub_b_pers))

            # Configuring repo-local GitHub noreply email later upgrades placeholder subject WITHOUT rotating public_key!
            orig_pub_key = pub_b["public_key"]
            subprocess.run(["git", "-C", str(repo_b), "config", "--local", "user.email", demo_email], check=True)
            res_b2 = webpush.ensure_vapid_configured(state_dir=sd_b, repo_dir=repo_b)
            self.assertFalse(res_b2["created"])
            self.assertFalse(res_b2["subject_is_placeholder"])
            pub_b2 = webpush.load_vapid_public_config(state_dir=sd_b)
            self.assertEqual(pub_b2["public_key"], orig_pub_key)
            self.assertEqual(pub_b2["subject"], f"mailto:{demo_email}")


if __name__ == "__main__":
    unittest.main()
