"""Pure-stdlib FIDO2 / WebAuthn (ES256 P-256, Face ID / Touch ID) passkey module for Fleet Deck."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .config import ensure_dirs, get_state_dir, read_json, state_lock, write_json_atomic

# ASN.1 SubjectPublicKeyInfo prefix for uncompressed EC P-256 (prime256v1) 65-byte point (0x04 || X || Y)
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

_CHALLENGE_LOCK = threading.Lock()
_REG_CHALLENGES: dict[str, tuple[float, str]] = {}  # challenge_b64 -> (expires_at, rp_id)
_ASSERT_CHALLENGES: dict[str, tuple[float, str, str]] = {}  # challenge_b64 -> (expires_at, rp_id, action)
_STEPUP_PROOFS: dict[str, tuple[float, str, str]] = {}  # proof_tok -> (expires_at, action, cred_id)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    s = (text or "").strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def cbor_decode(buf: bytes, offset: int = 0) -> tuple[Any, int]:
    """Minimal RFC 8949 CBOR decoder covering WebAuthn attestationObject & COSE keys."""
    if offset >= len(buf):
        raise ValueError("Unexpected end of CBOR data")
    initial = buf[offset]
    offset += 1
    major = initial >> 5
    ai = initial & 0x1F

    def _read_uint(ai_val: int, off: int) -> tuple[int, int]:
        if ai_val < 24:
            return ai_val, off
        if ai_val == 24:
            return buf[off], off + 1
        if ai_val == 25:
            return struct.unpack("!H", buf[off : off + 2])[0], off + 2
        if ai_val == 26:
            return struct.unpack("!I", buf[off : off + 4])[0], off + 4
        if ai_val == 27:
            return struct.unpack("!Q", buf[off : off + 8])[0], off + 8
        raise ValueError(f"Unsupported CBOR additional info: {ai_val}")

    if major == 0:  # unsigned int
        return _read_uint(ai, offset)
    if major == 1:  # negative int
        val, offset = _read_uint(ai, offset)
        return -1 - val, offset
    if major == 2:  # byte string
        ln, offset = _read_uint(ai, offset)
        return buf[offset : offset + ln], offset + ln
    if major == 3:  # text string
        ln, offset = _read_uint(ai, offset)
        return buf[offset : offset + ln].decode("utf-8", errors="replace"), offset + ln
    if major == 4:  # array
        ln, offset = _read_uint(ai, offset)
        arr = []
        for _ in range(ln):
            item, offset = cbor_decode(buf, offset)
            arr.append(item)
        return arr, offset
    if major == 5:  # map
        ln, offset = _read_uint(ai, offset)
        mp: dict[Any, Any] = {}
        for _ in range(ln):
            k, offset = cbor_decode(buf, offset)
            v, offset = cbor_decode(buf, offset)
            mp[k] = v
        return mp, offset
    if major == 6:  # tag
        _, offset = _read_uint(ai, offset)
        return cbor_decode(buf, offset)
    if major == 7:  # simple/float
        if ai == 20:
            return False, offset
        if ai == 21:
            return True, offset
        if ai == 22:
            return None, offset
        if ai == 23:
            return None, offset
        if ai == 25:
            return struct.unpack("!e", buf[offset : offset + 2])[0], offset + 2
        if ai == 26:
            return struct.unpack("!f", buf[offset : offset + 4])[0], offset + 4
        if ai == 27:
            return struct.unpack("!d", buf[offset : offset + 8])[0], offset + 8
        raise ValueError(f"Unsupported CBOR simple value: {ai}")
    raise ValueError(f"Unsupported CBOR major type: {major}")


def cose_p256_to_pem(cose_key: dict[Any, Any]) -> str:
    """Convert a COSE EC2 P-256 public key map to a PEM SubjectPublicKeyInfo string."""
    if not isinstance(cose_key, dict):
        raise ValueError("Invalid COSE key")
    kty = cose_key.get(1)
    alg = cose_key.get(3)
    crv = cose_key.get(-1)
    x = cose_key.get(-2)
    y = cose_key.get(-3)
    if kty != 2 or alg != -7 or crv != 1:
        raise ValueError(f"Unsupported passkey algorithm (expected ES256/P-256, got kty={kty}, alg={alg}, crv={crv})")
    if not (isinstance(x, (bytes, bytearray)) and isinstance(y, (bytes, bytearray)) and len(x) == 32 and len(y) == 32):
        raise ValueError("Invalid P-256 coordinate lengths")
    spki_der = _P256_SPKI_PREFIX + b"\x04" + bytes(x) + bytes(y)
    b64 = base64.encodebytes(spki_der).decode("ascii").strip()
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n"


def verify_es256_signature(public_key_pem: str, payload: bytes, signature_der: bytes) -> bool:
    """Verify an ECDSA P-256 SHA-256 DER signature using macOS built-in `/usr/bin/openssl`."""
    try:
        with tempfile.TemporaryDirectory(prefix="fleet-wa-") as td:
            pub_p = os.path.join(td, "pub.pem")
            msg_p = os.path.join(td, "msg.bin")
            sig_p = os.path.join(td, "sig.der")
            Path(pub_p).write_text(public_key_pem, encoding="utf-8")
            Path(msg_p).write_bytes(payload)
            Path(sig_p).write_bytes(signature_der)
            r = subprocess.run(
                ["/usr/bin/openssl", "dgst", "-sha256", "-verify", pub_p, "-signature", sig_p, msg_p],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            return r.returncode == 0 and "Verified OK" in (r.stdout + r.stderr)
    except Exception:
        return False


def _passkeys_file() -> Path:
    ensure_dirs()
    return get_state_dir() / "passkeys.json"


def load_passkeys() -> list[dict[str, Any]]:
    data = read_json(_passkeys_file(), [])
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []


def save_passkeys(items: list[dict[str, Any]]) -> None:
    with state_lock("passkeys"):
        write_json_atomic(_passkeys_file(), items, mode=0o600)


def has_registered_passkeys() -> bool:
    return len(load_passkeys()) > 0


def _is_local_rp(rp_id: str) -> bool:
    rp = (rp_id or "").strip().lower()
    return rp in {"localhost", "127.0.0.1", "::1"} or rp.endswith(".localhost")


def check_passkey_rp_match(
    rp_id: str,
    *,
    https_dns: str | None = None,
    items: list[dict[str, Any]] | None = None,
) -> tuple[bool, str | None]:
    """Check whether any registered passkey can assert on `rp_id`.

    Returns `(matched, use_url)`:
    - `(True, None)` when 0 passkeys exist or at least one key can assert on `rp_id`.
    - `(False, "https://<host>")` (or `(False, None)` if only a local key exists)
      when registered passkeys belong to another domain so callers return a helpful
      `428 passkey_rp_mismatch` instead of dead-ending WebAuthn.
    """
    pks = load_passkeys() if items is None else items
    if not pks:
        return True, None
    target = (rp_id or "").strip().lower()
    dns = (https_dns or "").strip().rstrip(".").lower()

    matching: list[dict[str, Any]] = []
    other_https_rps: list[str] = []
    for p in pks:
        if not isinstance(p, dict):
            continue
        prp = str(p.get("rp_id") or "").strip().lower()
        if prp:
            if prp == target:
                matching.append(p)
            elif not _is_local_rp(prp):
                other_https_rps.append(prp)
        else:
            # Legacy pre-rp_id record (unknown origin). When Tailscale HTTPS is active,
            # pre-rp_id passkeys on macOS/iOS were registered on the HTTPS tailnet host
            # and cannot assert on http://localhost.
            if _is_local_rp(target) and dns:
                continue
            matching.append(p)

    if matching:
        return True, None

    if dns and dns != target:
        return False, f"https://{dns}"
    if other_https_rps:
        return False, f"https://{other_https_rps[0]}"
    return False, None


def list_passkeys_public() -> list[dict[str, Any]]:
    """Return passkey metadata safe to send to Fleet Deck UI (omits PEM)."""
    return [
        {
            "id": p.get("id"),
            "label": p.get("label") or "Passkey",
            "created_at": p.get("created_at"),
            "last_used_at": p.get("last_used_at"),
            "sign_count": p.get("sign_count", 0),
        }
        for p in load_passkeys()
    ]


def revoke_passkey(cred_id: str) -> bool:
    cid = (cred_id or "").strip()
    items = load_passkeys()
    kept = [p for p in items if p.get("id") != cid]
    if len(kept) == len(items):
        return False
    save_passkeys(kept)
    return True


def _prune_challenges(now: float) -> None:
    for store in (_REG_CHALLENGES, _ASSERT_CHALLENGES, _STEPUP_PROOFS):
        dead = [k for k, v in store.items() if v[0] < now]
        for k in dead:
            store.pop(k, None)


def begin_registration(rp_id: str, *, user_name: str = "owner", rp_name: str = "Fleet Deck") -> dict[str, Any]:
    """Create WebAuthn `PublicKeyCredentialCreationOptions` (Face ID / Touch ID required)."""
    now = time.time()
    chal = b64url_encode(secrets.token_bytes(32))
    with _CHALLENGE_LOCK:
        _prune_challenges(now)
        _REG_CHALLENGES[chal] = (now + 300.0, rp_id)
    existing = [{"type": "public-key", "id": p["id"]} for p in load_passkeys() if p.get("id")]
    return {
        "challenge": chal,
        "rp": {"name": rp_name, "id": rp_id},
        "user": {
            "id": b64url_encode(hashlib.sha256(user_name.encode("utf-8")).digest()[:16]),
            "name": user_name,
            "displayName": user_name,
        },
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "timeout": 120000,
        "attestation": "none",
        "excludeCredentials": existing,
        "authenticatorSelection": {
            "residentKey": "preferred",
            "userVerification": "required",
        },
    }


def _reject_simulated_credential(payload: Any) -> None:
    """Hard guardrail: live WebAuthn verification must NEVER accept simulated demo credentials."""
    if not isinstance(payload, dict):
        return
    if payload.get("simulated"):
        raise ValueError("Simulated passkey credentials are not accepted on live Fleet")
    resp = payload.get("response")
    if isinstance(resp, dict) and resp.get("simulated"):
        raise ValueError("Simulated passkey credentials are not accepted on live Fleet")


def finish_registration(
    payload: dict[str, Any],
    *,
    expected_rp_id: str,
    expected_origins: set[str],
    label: str = "",
) -> dict[str, Any]:
    """Verify WebAuthn registration response and persist the Secure Enclave ES256 public key."""
    _reject_simulated_credential(payload)
    resp = payload.get("response") or {}
    client_data_bytes = b64url_decode(str(resp.get("clientDataJSON") or ""))
    client_data = json.loads(client_data_bytes.decode("utf-8"))
    if client_data.get("simulated"):
        raise ValueError("Simulated passkey credentials are not accepted on live Fleet")

    if client_data.get("type") != "webauthn.create":
        raise ValueError("Invalid clientDataJSON type (expected webauthn.create)")
    origin = str(client_data.get("origin") or "")
    if origin not in expected_origins:
        raise ValueError(f"Origin mismatch: '{origin}' not in {sorted(expected_origins)}")

    chal = str(client_data.get("challenge") or "")
    now = time.time()
    with _CHALLENGE_LOCK:
        _prune_challenges(now)
        entry = _REG_CHALLENGES.pop(chal, None)
    if not entry or entry[0] < now or entry[1] != expected_rp_id:
        raise ValueError("Registration challenge missing, expired, or already used")

    att_bytes = b64url_decode(str(resp.get("attestationObject") or ""))
    att_obj, _ = cbor_decode(att_bytes, 0)
    if not isinstance(att_obj, dict) or not isinstance(att_obj.get("authData"), (bytes, bytearray)):
        raise ValueError("Invalid attestationObject")
    auth_data = bytes(att_obj["authData"])
    if len(auth_data) < 55:
        raise ValueError("authenticatorData too short")

    rp_hash = auth_data[:32]
    if rp_hash != hashlib.sha256(expected_rp_id.encode("utf-8")).digest():
        raise ValueError("rpIdHash mismatch")
    flags = auth_data[32]
    if not (flags & 0x01):
        raise ValueError("User Presence (UP) flag not set")
    if not (flags & 0x04):
        raise ValueError("User Verification (UV / Face ID) flag not set")
    if not (flags & 0x40):
        raise ValueError("Attested credential data (AT) flag not set")
    sign_count = struct.unpack("!I", auth_data[33:37])[0]

    # Parse attested credential data: 16-byte AAGUID + 2-byte credIdLen + credId + COSE key
    cred_id_len = struct.unpack("!H", auth_data[53:55])[0]
    cred_id_bytes = auth_data[55 : 55 + cred_id_len]
    cose_key, _ = cbor_decode(auth_data, 55 + cred_id_len)
    pub_pem = cose_p256_to_pem(cose_key)
    cred_id_b64 = b64url_encode(cred_id_bytes)

    rec = {
        "id": cred_id_b64,
        "label": (label or "Owner Passkey").strip()[:60],
        "rp_id": (expected_rp_id or "").strip().lower() or None,
        "public_key_pem": pub_pem,
        "sign_count": sign_count,
        "created_at": now,
        "last_used_at": now,
    }
    items = [p for p in load_passkeys() if p.get("id") != cred_id_b64]
    items.append(rec)
    save_passkeys(items)
    return {
        "ok": True,
        "passkey": {k: v for k, v in rec.items() if k != "public_key_pem"},
    }


def begin_assertion(rp_id: str, *, action: str = "high_impact") -> dict[str, Any]:
    """Create WebAuthn `PublicKeyCredentialRequestOptions` for Face ID / Touch ID step-up."""
    items = load_passkeys()
    if not items:
        raise ValueError("No passkeys registered yet")
    target = (rp_id or "").strip().lower()
    matching = [
        p
        for p in items
        if p.get("id") and (not p.get("rp_id") or str(p.get("rp_id")).strip().lower() == target)
    ]
    if not matching:
        raise ValueError(f"No passkey registered for {rp_id}")
    now = time.time()
    chal = b64url_encode(secrets.token_bytes(32))
    with _CHALLENGE_LOCK:
        _prune_challenges(now)
        _ASSERT_CHALLENGES[chal] = (now + 180.0, rp_id, action)
    return {
        "challenge": chal,
        "rpId": rp_id,
        "timeout": 120000,
        "userVerification": "required",
        "allowCredentials": [{"type": "public-key", "id": p["id"]} for p in matching],
    }


def finish_assertion(
    payload: dict[str, Any],
    *,
    expected_rp_id: str,
    expected_origins: set[str],
) -> dict[str, Any]:
    """Verify WebAuthn Face ID / Touch ID assertion and issue a single-use step-up proof token."""
    _reject_simulated_credential(payload)
    cred_id = str(payload.get("id") or payload.get("rawId") or "").strip()
    resp = payload.get("response") or {}
    client_data_bytes = b64url_decode(str(resp.get("clientDataJSON") or ""))
    client_data = json.loads(client_data_bytes.decode("utf-8"))
    if client_data.get("simulated"):
        raise ValueError("Simulated passkey credentials are not accepted on live Fleet")

    if client_data.get("type") != "webauthn.get":
        raise ValueError("Invalid clientDataJSON type (expected webauthn.get)")
    origin = str(client_data.get("origin") or "")
    if origin not in expected_origins:
        raise ValueError(f"Origin mismatch: '{origin}' not in {sorted(expected_origins)}")

    chal = str(client_data.get("challenge") or "")
    now = time.time()
    with _CHALLENGE_LOCK:
        _prune_challenges(now)
        entry = _ASSERT_CHALLENGES.pop(chal, None)
    if not entry or entry[0] < now or entry[1] != expected_rp_id:
        raise ValueError("Assertion challenge missing, expired, or already used")
    action = entry[2]

    items = load_passkeys()
    cred = next((p for p in items if p.get("id") == cred_id), None)
    if not cred:
        raise ValueError("Unknown passkey credential ID")

    auth_data = b64url_decode(str(resp.get("authenticatorData") or ""))
    if len(auth_data) < 37:
        raise ValueError("authenticatorData too short")
    if auth_data[:32] != hashlib.sha256(expected_rp_id.encode("utf-8")).digest():
        raise ValueError("rpIdHash mismatch")
    flags = auth_data[32]
    if not (flags & 0x01) or not (flags & 0x04):
        raise ValueError("Passkey User Presence / Face ID verification (UV) required")
    sign_count = struct.unpack("!I", auth_data[33:37])[0]
    prev_count = int(cred.get("sign_count") or 0)
    if prev_count > 0 and sign_count > 0 and sign_count <= prev_count:
        raise ValueError("Passkey signCount did not advance (possible cloned authenticator)")

    sig_der = b64url_decode(str(resp.get("signature") or ""))
    signed_payload = auth_data + hashlib.sha256(client_data_bytes).digest()
    if not verify_es256_signature(str(cred["public_key_pem"]), signed_payload, sig_der):
        raise ValueError("Invalid passkey cryptographic signature")

    cred["sign_count"] = max(prev_count, sign_count)
    cred["last_used_at"] = now
    if not cred.get("rp_id") and expected_rp_id:
        cred["rp_id"] = expected_rp_id.strip().lower()
    save_passkeys(items)

    proof = secrets.token_urlsafe(32)
    with _CHALLENGE_LOCK:
        _prune_challenges(now)
        _STEPUP_PROOFS[proof] = (now + 120.0, action, cred_id)
    return {
        "ok": True,
        "proof": proof,
        "action": action,
        "credential_id": cred_id,
        "label": cred.get("label") or "Passkey",
        "expires_in": 120,
    }


def verify_bound_assertion(
    proof: dict[str, Any],
    *,
    expected_rp_id: str,
    expected_origins: set[str],
    expected_challenge: str,
) -> dict[str, Any]:
    """Verify a WebAuthn assertion bound to an externally issued challenge (e.g. Vault approval-challenge)."""
    if not isinstance(proof, dict):
        raise ValueError("Missing WebAuthn proof payload")
    _reject_simulated_credential(proof)
    cred_id = str(proof.get("credentialId") or proof.get("id") or "").strip()
    if not cred_id:
        raise ValueError("Missing credentialId in proof")
    client_data_bytes = b64url_decode(str(proof.get("clientDataJSON") or ""))
    client_data = json.loads(client_data_bytes.decode("utf-8"))
    if client_data.get("simulated"):
        raise ValueError("Simulated passkey credentials are not accepted on live Fleet")

    if client_data.get("type") != "webauthn.get":
        raise ValueError("Invalid clientDataJSON type (expected webauthn.get)")
    origin = str(client_data.get("origin") or "")
    if origin not in expected_origins:
        raise ValueError(f"Origin mismatch: '{origin}' not in {sorted(expected_origins)}")
    if str(client_data.get("challenge") or "") != str(expected_challenge):
        raise ValueError("Bound challenge mismatch")

    items = load_passkeys()
    cred = next((p for p in items if p.get("id") == cred_id), None)
    if not cred:
        raise ValueError("Unknown passkey credential ID")

    auth_data = b64url_decode(str(proof.get("authenticatorData") or ""))
    if len(auth_data) < 37:
        raise ValueError("authenticatorData too short")
    if auth_data[:32] != hashlib.sha256(expected_rp_id.encode("utf-8")).digest():
        raise ValueError("rpIdHash mismatch")
    flags = auth_data[32]
    if not (flags & 0x01) or not (flags & 0x04):
        raise ValueError("Passkey User Presence / Face ID verification (UV) required")
    sign_count = struct.unpack("!I", auth_data[33:37])[0]
    prev_count = int(cred.get("sign_count") or 0)
    if prev_count > 0 and sign_count > 0 and sign_count <= prev_count:
        raise ValueError("Passkey signCount did not advance")

    sig_der = b64url_decode(str(proof.get("signature") or ""))
    signed_payload = auth_data + hashlib.sha256(client_data_bytes).digest()
    if not verify_es256_signature(str(cred["public_key_pem"]), signed_payload, sig_der):
        raise ValueError("Invalid passkey cryptographic signature")

    now = time.time()
    cred["sign_count"] = max(prev_count, sign_count)
    cred["last_used_at"] = now
    if not cred.get("rp_id") and expected_rp_id:
        cred["rp_id"] = expected_rp_id.strip().lower()
    save_passkeys(items)
    return {
        "ok": True,
        "credential_id": cred_id,
        "label": cred.get("label") or "Passkey",
    }


def consume_step_up_proof_detail(
    proof: str | None,
    *,
    expected_action: str | None = None,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Validate and consume a single-use WebAuthn step-up proof token with optional strict action binding.

    Returns `(entry_dict_or_none, failure_reason_or_none, actual_action_or_none)`:
      - When `expected_action` is set and the proof belongs to a DIFFERENT action, refuses it with
        `failure_reason="proof_payload_mismatch"` and returns `actual_action` so callers can also
        detect preserved-mtime file hash drift.
    """
    tok = (proof or "").strip()
    if not tok:
        return None, "missing_proof", None
    now = time.time()
    with _CHALLENGE_LOCK:
        _prune_challenges(now)
        entry = _STEPUP_PROOFS.get(tok)
        if not entry or entry[0] < now:
            _STEPUP_PROOFS.pop(tok, None)
            return None, "expired_or_unknown", None
        exp_ts, act, cred_id = entry
        if expected_action is not None and str(act) != str(expected_action):
            _STEPUP_PROOFS.pop(tok, None)
            return None, "proof_payload_mismatch", str(act)
        _STEPUP_PROOFS.pop(tok, None)
    return {"expires_at": exp_ts, "action": str(act), "credential_id": str(cred_id)}, None, str(act)


def consume_step_up_proof(proof: str | None) -> bool:
    """Validate and consume a single-use WebAuthn step-up proof token."""
    entry, _reason, _act = consume_step_up_proof_detail(proof)
    return entry is not None
