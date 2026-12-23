"""Pure-stdlib W3C Web Push (RFC 8030, RFC 8291 aes128gcm, RFC 8292 VAPID).

Zero third-party runtime dependencies:
  - NIST P-256 (secp256r1) curve arithmetic, ECDH, and RFC 6979 deterministic ES256 signing/verification
  - HKDF-SHA256 (RFC 5869)
  - AES-128-GCM (NIST SP 800-38D)
  - Web Push content encryption (`aes128gcm`, RFC 8291 + RFC 8188)
  - VAPID JWT (`ES256`, RFC 8292) signed in-process from `<FLEET_STATE_DIR>/webpush-vapid-private.json`
    (mode `0600`) by default, or exclusively via Vault (`vault run -k fleet/VAPID_PRIVATE_KEY=...`)
    after running `fleet push setup`

Security & privacy invariants:
  - By default, `fleetd` writes the VAPID private key to `<FLEET_STATE_DIR>/webpush-vapid-private.json`
    (mode `0600`, never in temp files, API responses, or logs) and drops key bytes immediately after
    signing. Vault-only storage (where the private key lives ONLY in Vault and is never written to
    `<FLEET_STATE_DIR>/`) applies after running `fleet push setup`.
  - Subscription endpoints (`https://...`), `p256dh`, and `auth` are stored in `push-subscriptions.json`
    (mode `0600`), linked to trusted device revocation, and NEVER surfaced in `/api/state`, responses, or logs.
  - Test alert proof stays `proven=False` ("unproven") until an owner notification tap records `opened`.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import plistlib
import queue
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import REPO_ROOT, ensure_dirs, get_state_dir, read_json, state_lock, write_json_atomic
from .launchd import launchctl_job, launchctl_kickstart_async
from .webauthn import b64url_decode, b64url_encode

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VAULT_VAPID_KEY_NAME = "fleet/VAPID_PRIVATE_KEY"
VAULT_VAPID_ENV_VAR = "FLEET_VAPID_PRIVATE_KEY"
VAULT_VAPID_SERVICE_NAME = "fleet-webpush"
VAULT_VAPID_LAUNCHD_LABEL = "com.imaginativeprompting.fleet-vapid-signer"
VAULT_REAPPROVE_COMMAND = f"vault service add {VAULT_VAPID_SERVICE_NAME} --label {VAULT_VAPID_LAUNCHD_LABEL}"
VAULT_APPROVAL_TIMEOUT_SEC = 330.0
VAULT_LAUNCHCTL_TIMEOUT_SEC = 25.0
VAULT_SETUP_VERIFY_TIMEOUT_SEC = 30.0
VAULT_KICKSTART_WAIT_SEC = 25.0
VAULT_SIGNER_FAILURE_COOLDOWN_SEC = 60.0
VAULT_EXIT_WAITING_APPROVAL = 3
DEFAULT_VAPID_SUBJECT = "mailto:alerts@example.com"
DEFAULT_TEST_ALERT_DELAY_SEC = 60
MAX_TEST_ALERT_DELAY_SEC = 300
TEST_ALERT_OVERDUE_GRACE_SEC = 120.0
DEFAULT_WEBPUSH_TTL_SEC = 3600
VAPID_JWT_TTL_SEC = 12 * 3600  # 12 hours (<= 24 h per RFC 8292; cached per origin)
VAPID_JWT_MIN_REMAINING_SEC = 3600  # Refresh cached JWT when < 1 h remains
DEFAULT_PUSH_ORIGINS: tuple[str, ...] = (
    "https://web.push.apple.com",
    "https://fcm.googleapis.com",
    "https://updates.push.services.mozilla.com",
)
MAX_WEBPUSH_PAYLOAD_BYTES = 3072
WEBPUSH_RECORD_SIZE = 4096

# Note on side-channel properties: pure-Python P-256 scalar multiplication is NOT constant-time.
# It is used exclusively for this Mac's VAPID key. By default `fleetd` reads the key from
# `<FLEET_STATE_DIR>/webpush-vapid-private.json` (mode `0600`) and drops it immediately after
# signing; Vault-only mode (private scalar only inside the short-lived `vault run` child process,
# never in `fleetd` memory or state files) applies after `fleet push setup`.

# ASN.1 SubjectPublicKeyInfo prefix for uncompressed EC P-256 (prime256v1) 65-byte point
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

# ---------------------------------------------------------------------------
# Pure-Python NIST P-256 (secp256r1 / prime256v1)
# ---------------------------------------------------------------------------

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_G: tuple[int, int] = (_P256_GX, _P256_GY)


def p256_is_on_curve(pt: tuple[int, int] | None) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < _P256_P and 0 <= y < _P256_P):
        return False
    return (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _p256_point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P)) % _P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, _P256_P)) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _p256_scalar_mult(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    k = k % _P256_N
    if k == 0 or pt is None:
        return None
    # Montgomery-ladder-like double-and-add (always executes branch structure cleanly)
    r0: tuple[int, int] | None = None
    r1: tuple[int, int] | None = pt
    for i in range(k.bit_length() - 1, -1, -1):
        if (k >> i) & 1:
            r0 = _p256_point_add(r0, r1)
            r1 = _p256_point_add(r1, r1)
        else:
            r1 = _p256_point_add(r0, r1)
            r0 = _p256_point_add(r0, r0)
    return r0


def encode_p256_public_point(pt: tuple[int, int]) -> bytes:
    x, y = pt
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def decode_p256_public_point(raw: bytes) -> tuple[int, int]:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 65 or raw[0] != 0x04:
        raise ValueError("Expected 65-byte uncompressed P-256 public key (0x04 || X || Y)")
    x = int.from_bytes(raw[1:33], "big")
    y = int.from_bytes(raw[33:65], "big")
    pt = (x, y)
    if not p256_is_on_curve(pt):
        raise ValueError("P-256 public key point is not on curve")
    return pt


def p256_public_from_private(priv_bytes: bytes) -> bytes:
    if len(priv_bytes) != 32:
        raise ValueError("P-256 private scalar must be 32 bytes")
    d = int.from_bytes(priv_bytes, "big")
    if not (1 <= d < _P256_N):
        raise ValueError("P-256 private scalar out of range [1, n-1]")
    pt = _p256_scalar_mult(d, _P256_G)
    if pt is None or not p256_is_on_curve(pt):
        raise ValueError("Failed to derive P-256 public key")
    return encode_p256_public_point(pt)


def generate_p256_keypair() -> tuple[bytes, bytes]:
    """Generate `(private_32bytes, public_65bytes)` on NIST P-256."""
    d = secrets.randbelow(_P256_N - 1) + 1
    priv = d.to_bytes(32, "big")
    pub = p256_public_from_private(priv)
    return priv, pub


def p256_ecdh(priv_bytes: bytes, peer_pub_bytes: bytes) -> bytes:
    """Compute 32-byte ECDH shared secret (x-coordinate of `d * peer_pub`)."""
    if len(priv_bytes) != 32:
        raise ValueError("P-256 private scalar must be 32 bytes")
    d = int.from_bytes(priv_bytes, "big")
    if not (1 <= d < _P256_N):
        raise ValueError("P-256 private scalar out of range")
    peer_pt = decode_p256_public_point(peer_pub_bytes)
    shared = _p256_scalar_mult(d, peer_pt)
    if shared is None:
        raise ValueError("ECDH produced point at infinity")
    return shared[0].to_bytes(32, "big")


def p256_public_bytes_to_pem(pub_bytes: bytes) -> str:
    """Convert 65-byte uncompressed P-256 public key to PEM SubjectPublicKeyInfo."""
    decode_p256_public_point(pub_bytes)
    spki_der = _P256_SPKI_PREFIX + bytes(pub_bytes)
    b64 = base64.encodebytes(spki_der).decode("ascii").strip()
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n"


def p1363_sig_to_der(sig64: bytes) -> bytes:
    """Convert raw 64-byte IEEE P1363 `(r || s)` ECDSA P-256 signature to ASN.1 DER."""
    if len(sig64) != 64:
        raise ValueError("Expected 64-byte P1363 ECDSA P-256 signature")

    def _enc_int(val_bytes: bytes) -> bytes:
        v = val_bytes.lstrip(b"\x00") or b"\x00"
        if v[0] & 0x80:
            v = b"\x00" + v
        return bytes([0x02, len(v)]) + v

    body = _enc_int(sig64[:32]) + _enc_int(sig64[32:])
    return bytes([0x30, len(body)]) + body


def _rfc6979_k(priv_int: int, h1: bytes) -> int:
    """Deterministic ECDSA nonce `k` per RFC 6979 Section 3.2 (SHA-256, P-256)."""
    qlen = _P256_N.bit_length()
    rlen = (qlen + 7) // 8
    x_oct = priv_int.to_bytes(rlen, "big")
    h1_int = int.from_bytes(h1, "big") % _P256_N
    h1_oct = h1_int.to_bytes(rlen, "big")

    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x_oct + h1_oct, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x_oct + h1_oct, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        t = b""
        while len(t) < rlen:
            v = hmac.new(k, v, hashlib.sha256).digest()
            t += v
        cand = int.from_bytes(t[:rlen], "big")
        if 1 <= cand < _P256_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_p256_sign(priv_bytes: bytes, message: bytes) -> bytes:
    """Sign `message` with ES256 (ECDSA P-256 + SHA-256, RFC 6979) returning 64-byte `r || s`."""
    if len(priv_bytes) != 32:
        raise ValueError("P-256 private scalar must be 32 bytes")
    d = int.from_bytes(priv_bytes, "big")
    if not (1 <= d < _P256_N):
        raise ValueError("P-256 private scalar out of range")
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big")
    k = _rfc6979_k(d, digest)
    pt = _p256_scalar_mult(k, _P256_G)
    if pt is None:
        raise RuntimeError("ECDSA signing produced point at infinity")
    r = pt[0] % _P256_N
    if r == 0:
        raise RuntimeError("ECDSA signing produced r=0")
    s = (pow(k, -1, _P256_N) * (z + r * d)) % _P256_N
    if s == 0:
        raise RuntimeError("ECDSA signing produced s=0")
    # Canonical low-S normalization
    if s > _P256_N // 2:
        s = _P256_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_p256_verify(pub_bytes: bytes, message: bytes, sig64: bytes) -> bool:
    """Verify a 64-byte IEEE P1363 `(r || s)` ES256 signature on `message`."""
    if len(sig64) != 64:
        return False
    try:
        q_pt = decode_p256_public_point(pub_bytes)
    except ValueError:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    p1 = _p256_scalar_mult(u1, _P256_G)
    p2 = _p256_scalar_mult(u2, q_pt)
    pt = _p256_point_add(p1, p2)
    if pt is None:
        return False
    return (pt[0] % _P256_N) == r


# ---------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869)
# ---------------------------------------------------------------------------


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    s = salt if salt else (b"\x00" * 32)
    return hmac.new(s, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 32:
        raise ValueError(f"Invalid HKDF length: {length}")
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


# ---------------------------------------------------------------------------
# Pure-Python AES-128-GCM (NIST SP 800-38D)
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes128_expand_key(key: bytes) -> list[bytes]:
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[(j + 1) % 4]] for j in range(4)]
            temp[0] ^= _AES_RCON[i // 4]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [bytes(w[r * 4] + w[r * 4 + 1] + w[r * 4 + 2] + w[r * 4 + 3]) for r in range(11)]


def _aes128_encrypt_block(round_keys: list[bytes], block: bytes) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 10):
        # SubBytes + ShiftRows
        t0 = _AES_SBOX[s[0]]; t1 = _AES_SBOX[s[5]]; t2 = _AES_SBOX[s[10]]; t3 = _AES_SBOX[s[15]]
        t4 = _AES_SBOX[s[4]]; t5 = _AES_SBOX[s[9]]; t6 = _AES_SBOX[s[14]]; t7 = _AES_SBOX[s[3]]
        t8 = _AES_SBOX[s[8]]; t9 = _AES_SBOX[s[13]]; t10 = _AES_SBOX[s[2]]; t11 = _AES_SBOX[s[7]]
        t12 = _AES_SBOX[s[12]]; t13 = _AES_SBOX[s[1]]; t14 = _AES_SBOX[s[6]]; t15 = _AES_SBOX[s[11]]
        rk = round_keys[rnd]
        # MixColumns + AddRoundKey
        out = [0] * 16
        cols = ((t0, t1, t2, t3), (t4, t5, t6, t7), (t8, t9, t10, t11), (t12, t13, t14, t15))
        for c, (a0, a1, a2, a3) in enumerate(cols):
            u = a0 ^ a1 ^ a2 ^ a3
            base = c * 4
            out[base + 0] = a0 ^ u ^ _xtime(a0 ^ a1) ^ rk[base + 0]
            out[base + 1] = a1 ^ u ^ _xtime(a1 ^ a2) ^ rk[base + 1]
            out[base + 2] = a2 ^ u ^ _xtime(a2 ^ a3) ^ rk[base + 2]
            out[base + 3] = a3 ^ u ^ _xtime(a3 ^ a0) ^ rk[base + 3]
        s = out
    # Final round (no MixColumns)
    rk10 = round_keys[10]
    return bytes(
        (
            _AES_SBOX[s[0]] ^ rk10[0], _AES_SBOX[s[5]] ^ rk10[1], _AES_SBOX[s[10]] ^ rk10[2], _AES_SBOX[s[15]] ^ rk10[3],
            _AES_SBOX[s[4]] ^ rk10[4], _AES_SBOX[s[9]] ^ rk10[5], _AES_SBOX[s[14]] ^ rk10[6], _AES_SBOX[s[3]] ^ rk10[7],
            _AES_SBOX[s[8]] ^ rk10[8], _AES_SBOX[s[13]] ^ rk10[9], _AES_SBOX[s[2]] ^ rk10[10], _AES_SBOX[s[7]] ^ rk10[11],
            _AES_SBOX[s[12]] ^ rk10[12], _AES_SBOX[s[1]] ^ rk10[13], _AES_SBOX[s[6]] ^ rk10[14], _AES_SBOX[s[11]] ^ rk10[15],
        )
    )


def _gf128_mul(x: int, y: int) -> int:
    """Multiply two 128-bit elements in GF(2^128) with NIST SP 800-38D polynomial R=0xE1<<120."""
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ (0xE1 << 120)
        else:
            v >>= 1
    return z


def _ghash(h_int: int, aad: bytes, ciphertext: bytes) -> bytes:
    y = 0
    for data in (aad, ciphertext):
        for off in range(0, len(data), 16):
            blk = data[off : off + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            y = _gf128_mul(y ^ int.from_bytes(blk, "big"), h_int)
    len_blk = struct.pack("!QQ", len(aad) * 8, len(ciphertext) * 8)
    y = _gf128_mul(y ^ int.from_bytes(len_blk, "big"), h_int)
    return y.to_bytes(16, "big")


def _gcm_j0(h_int: int, iv: bytes) -> bytes:
    if len(iv) == 12:
        return iv + b"\x00\x00\x00\x01"
    return _ghash(h_int, b"", iv)


def _gcm_inc32(counter_block: bytes) -> bytes:
    ctr = (struct.unpack("!I", counter_block[12:16])[0] + 1) & 0xFFFFFFFF
    return counter_block[:12] + struct.pack("!I", ctr)


def _gctr(round_keys: list[bytes], icb: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    out = bytearray()
    cb = icb
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        ks = _aes128_encrypt_block(round_keys, cb)
        out.extend(bytes(a ^ b for a, b in zip(chunk, ks)))
        cb = _gcm_inc32(cb)
    return bytes(out)


def aes128_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Encrypt with AES-128-GCM (NIST SP 800-38D), returning `(ciphertext, tag16)`."""
    if not iv:
        raise ValueError("AES-GCM IV must be non-empty")
    rks = _aes128_expand_key(key)
    h_int = int.from_bytes(_aes128_encrypt_block(rks, b"\x00" * 16), "big")
    j0 = _gcm_j0(h_int, iv)
    ct = _gctr(rks, _gcm_inc32(j0), plaintext)
    s_blk = _ghash(h_int, aad, ct)
    tag = _gctr(rks, j0, s_blk)
    return ct, tag


def aes128_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """Decrypt with AES-128-GCM, raising `ValueError` on authentication tag mismatch."""
    if len(tag) != 16:
        raise ValueError("AES-GCM tag must be 16 bytes")
    if not iv:
        raise ValueError("AES-GCM IV must be non-empty")
    rks = _aes128_expand_key(key)
    h_int = int.from_bytes(_aes128_encrypt_block(rks, b"\x00" * 16), "big")
    j0 = _gcm_j0(h_int, iv)
    s_blk = _ghash(h_int, aad, ciphertext)
    expected_tag = _gctr(rks, j0, s_blk)
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("AES-GCM authentication tag verification failed")
    return _gctr(rks, _gcm_inc32(j0), ciphertext)


# ---------------------------------------------------------------------------
# RFC 8291 Web Push Content Encryption (`aes128gcm`)
# ---------------------------------------------------------------------------


def derive_rfc8291_keys(
    *,
    ua_public: bytes,
    as_public: bytes,
    ecdh_secret: bytes,
    auth_secret: bytes,
    salt: bytes,
) -> dict[str, bytes]:
    """Derive RFC 8291 Section 3.3 & 3.4 keying material (`prk_key`, `ikm`, `prk`, `cek`, `nonce`)."""
    if len(ua_public) != 65 or len(as_public) != 65:
        raise ValueError("P-256 public keys must be 65 bytes uncompressed")
    if len(auth_secret) != 16:
        raise ValueError("Web Push auth secret must be 16 bytes")
    if len(salt) != 16:
        raise ValueError("Web Push salt must be 16 bytes")

    prk_key = hkdf_extract(auth_secret, ecdh_secret)
    key_info = b"WebPush: info\x00" + ua_public + as_public
    ikm = hkdf_expand(prk_key, key_info, 32)

    prk = hkdf_extract(salt, ikm)
    cek = hkdf_expand(prk, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = hkdf_expand(prk, b"Content-Encoding: nonce\x00", 12)
    return {
        "ecdh_secret": ecdh_secret,
        "prk_key": prk_key,
        "ikm": ikm,
        "prk": prk,
        "cek": cek,
        "nonce": nonce,
    }


def encrypt_webpush_payload(
    plaintext: bytes,
    *,
    ua_public_bytes: bytes,
    auth_secret_bytes: bytes,
    as_private_bytes: bytes | None = None,
    salt: bytes | None = None,
    record_size: int = WEBPUSH_RECORD_SIZE,
    pad_len: int = 0,
) -> bytes:
    """Encrypt `plaintext` per RFC 8291 + RFC 8188 (`Content-Encoding: aes128gcm`)."""
    if len(plaintext) > MAX_WEBPUSH_PAYLOAD_BYTES:
        raise ValueError(f"Web Push payload exceeds {MAX_WEBPUSH_PAYLOAD_BYTES} bytes")
    if pad_len < 0:
        raise ValueError("pad_len must be >= 0")
    decode_p256_public_point(ua_public_bytes)
    if len(auth_secret_bytes) != 16:
        raise ValueError("Web Push auth secret must be 16 bytes")

    if as_private_bytes is None:
        as_priv, as_pub = generate_p256_keypair()
    else:
        as_priv = bytes(as_private_bytes)
        as_pub = p256_public_from_private(as_priv)
    eff_salt = secrets.token_bytes(16) if salt is None else bytes(salt)
    if len(eff_salt) != 16:
        raise ValueError("Salt must be 16 bytes")

    ecdh_secret = p256_ecdh(as_priv, ua_public_bytes)
    km = derive_rfc8291_keys(
        ua_public=ua_public_bytes,
        as_public=as_pub,
        ecdh_secret=ecdh_secret,
        auth_secret=auth_secret_bytes,
        salt=eff_salt,
    )
    padded_record = plaintext + b"\x02" + (b"\x00" * pad_len)
    if len(padded_record) + 16 > record_size:
        raise ValueError("Record exceeds RFC 8188 record size")
    ct, tag = aes128_gcm_encrypt(km["cek"], km["nonce"], padded_record, aad=b"")
    header = eff_salt + struct.pack("!IB", int(record_size), len(as_pub)) + as_pub
    return header + ct + tag


def decrypt_webpush_payload(
    encrypted_body: bytes,
    *,
    ua_private_bytes: bytes,
    auth_secret_bytes: bytes,
) -> bytes:
    """Decrypt an RFC 8291 `aes128gcm` Web Push body (used for self-test & RFC vector verification)."""
    if len(encrypted_body) < 21 + 65 + 17:
        raise ValueError("Encrypted aes128gcm body is too short")
    salt = encrypted_body[0:16]
    _rs, idlen = struct.unpack("!IB", encrypted_body[16:21])
    if idlen != 65:
        raise ValueError(f"Unexpected keyid length: {idlen}")
    as_pub = encrypted_body[21 : 21 + idlen]
    ct_and_tag = encrypted_body[21 + idlen :]
    if len(ct_and_tag) < 17:
        raise ValueError("Missing ciphertext or GCM tag")
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]

    ua_pub = p256_public_from_private(ua_private_bytes)
    ecdh_secret = p256_ecdh(ua_private_bytes, as_pub)
    km = derive_rfc8291_keys(
        ua_public=ua_pub,
        as_public=as_pub,
        ecdh_secret=ecdh_secret,
        auth_secret=auth_secret_bytes,
        salt=salt,
    )
    padded = aes128_gcm_decrypt(km["cek"], km["nonce"], ct, tag, aad=b"")
    # Strip trailing 0x00 padding then verify final-record delimiter 0x02
    trimmed = padded.rstrip(b"\x00")
    if not trimmed or trimmed[-1] != 0x02:
        raise ValueError("Invalid RFC 8188 final-record delimiter")
    return trimmed[:-1]


# ---------------------------------------------------------------------------
# RFC 8292 VAPID JWT (`ES256`)
# ---------------------------------------------------------------------------


def extract_push_audience(endpoint: str) -> str:
    """Extract RFC 8292 `aud` origin (`https://host[:port]`) from a push subscription endpoint."""
    parsed = urllib.parse.urlsplit(str(endpoint or "").strip())
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("Invalid push subscription endpoint URL")
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    if parsed.port and not ((parsed.scheme == "https" and parsed.port == 443) or (parsed.scheme == "http" and parsed.port == 80)):
        return f"{parsed.scheme}://{host}:{parsed.port}"
    return f"{parsed.scheme}://{host}"


def parse_vapid_private_key(raw_text: str) -> bytes:
    """Parse a 32-byte P-256 private scalar from base64url/hex text."""
    s = str(raw_text or "").strip()
    if not s:
        raise ValueError("Empty VAPID private key")
    if len(s) == 64:
        try:
            raw = bytes.fromhex(s)
            if len(raw) == 32:
                return raw
        except ValueError:
            pass
    raw = b64url_decode(s)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte P-256 private key, got {len(raw)} bytes")
    return raw


def build_vapid_jwt(
    *,
    aud: str,
    sub: str,
    exp: int,
    private_key_bytes: bytes,
) -> str:
    """Build and sign an RFC 8292 VAPID ES256 JWT purely in memory."""
    clean_aud = str(aud or "").strip()
    clean_sub = str(sub or "").strip()
    if not clean_aud or not clean_sub:
        raise ValueError("VAPID JWT requires non-empty aud and sub")
    if not (clean_sub.startswith("mailto:") or clean_sub.startswith("https://")):
        raise ValueError("VAPID subject must start with 'mailto:' or 'https://'")
    hdr_b64 = b64url_encode(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode("utf-8"))
    pay_b64 = b64url_encode(
        json.dumps({"aud": clean_aud, "exp": int(exp), "sub": clean_sub}, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
    sig64 = ecdsa_p256_sign(private_key_bytes, signing_input)
    return f"{hdr_b64}.{pay_b64}.{b64url_encode(sig64)}"


def verify_vapid_jwt(
    jwt_token: str,
    *,
    public_key_bytes: bytes,
    expected_aud: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify an RFC 8292 VAPID JWT signature and claims, returning decoded claims."""
    parts = str(jwt_token or "").strip().split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT (expected 3 dot-separated parts)")
    hdr_b64, pay_b64, sig_b64 = parts
    hdr = json.loads(b64url_decode(hdr_b64).decode("utf-8"))
    claims = json.loads(b64url_decode(pay_b64).decode("utf-8"))
    if hdr.get("typ") != "JWT" or hdr.get("alg") != "ES256":
        raise ValueError(f"Unsupported VAPID JWT header: {hdr!r}")
    sig64 = b64url_decode(sig_b64)
    signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
    if not ecdsa_p256_verify(public_key_bytes, signing_input, sig64):
        raise ValueError("VAPID JWT ES256 signature verification failed")
    if expected_aud and claims.get("aud") != expected_aud:
        raise ValueError(f"VAPID JWT audience mismatch: expected {expected_aud!r}, got {claims.get('aud')!r}")
    if now is not None:
        exp_val = int(claims.get("exp") or 0)
        if exp_val < int(now):
            raise ValueError("VAPID JWT has expired")
    return claims


def vapid_authorization_header(jwt_token: str, public_key_b64u: str) -> str:
    """Format RFC 8292 `Authorization: vapid t=<jwt>, k=<pub_b64u>` header value."""
    return f"vapid t={jwt_token}, k={public_key_b64u}"


# ---------------------------------------------------------------------------
# Vault VAPID integration (zero private key bytes in Fleet state or logs!)
# ---------------------------------------------------------------------------


def _resolve_state_dir(state_dir: Path | str | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir)
    ensure_dirs()
    return get_state_dir()


def _public_config_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / "webpush-public.json"


def _private_key_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / "webpush-vapid-private.json"


def _subscriptions_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / "push-subscriptions.json"


def _proof_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / "webpush-proof.json"


def _jwt_cache_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / "webpush-jwt-cache.json"


def _signer_pins_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / "webpush-signer-pins.json"


def _signer_status_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / "webpush-signer-status.json"


def _vault_pending_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / "webpush-vault-pending.json"


def _audit_log_path(state_dir: Path | str | None = None) -> Path:
    return _resolve_state_dir(state_dir) / "logs" / "webpush-audit.jsonl"


def _append_push_audit(state_dir: Path, event: str, **fields: Any) -> None:
    """Append a privacy-safe Web Push audit line (NEVER logs endpoints, p256dh, auth, or VAPID private key)."""
    forbidden_keys = {"endpoint", "p256dh", "auth", "keys", "private_key", "vapid_private_key", "jwt", "authorization"}
    clean = {k: v for k, v in fields.items() if str(k).lower() not in forbidden_keys}
    p = _audit_log_path(state_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": round(time.time(), 3), "event": event, **clean}
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def _path_is_within(path: Path | str, root: Path | str) -> bool:
    try:
        Path(path).expanduser().resolve().relative_to(Path(root).expanduser().resolve())
        return True
    except (ValueError, OSError):
        return False


def _find_vault_bin(vault_bin: str | None = None) -> str | None:
    if vault_bin:
        return vault_bin if Path(vault_bin).is_file() else shutil.which(vault_bin)
    vth = (os.environ.get("VAULT_TEST_HOME") or "").strip()
    ftr = (os.environ.get("FLEET_TEST_ROOT") or "").strip()
    if ftr and not vth:
        # Under FLEET_TEST_ROOT, never touch the host Mac's real Vault binary; only allow a test binary inside FLEET_TEST_ROOT.
        cand = shutil.which("vault")
        if cand and _path_is_within(cand, ftr):
            return cand
        return None
    if os.environ.get("FLEET_ISOLATED") == "1" and not vth:
        return None
    if vth:
        cand = shutil.which("vault")
        if cand and Path(cand).is_file():
            return cand
    for cand in (
        "/Applications/Vault.app/Contents/Helpers/vault",
        str(Path.home() / "Applications" / "Vault.app" / "Contents" / "Helpers" / "vault"),
        str(Path.home() / ".local" / "bin" / "vault"),
        "/opt/homebrew/bin/vault",
        "/usr/local/bin/vault",
    ):
        if Path(cand).is_file():
            return cand
    return shutil.which("vault")


def _can_invoke_launchctl(
    *,
    launchctl_bin: str | None = None,
    launchctl_run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
) -> bool:
    if launchctl_run_fn is not None:
        return True
    ftr = (os.environ.get("FLEET_TEST_ROOT") or "").strip()
    vth = (os.environ.get("VAULT_TEST_HOME") or "").strip()
    if not ftr or vth:
        return True
    eff = launchctl_bin or shutil.which("launchctl") or "/bin/launchctl"
    return _path_is_within(eff, ftr)


def _default_launch_agents_dir(launch_agents_dir: Path | str | None = None) -> Path:
    """Resolve the LaunchAgents folder matching Vault's `Broker.launchAgentsDir()`."""
    if launch_agents_dir is not None:
        return Path(launch_agents_dir).expanduser().resolve()
    vth = (os.environ.get("VAULT_TEST_HOME") or "").strip()
    if vth:
        return (Path(vth).expanduser() / "LaunchAgents").resolve()
    ftr = (os.environ.get("FLEET_TEST_ROOT") or "").strip()
    if ftr:
        return (Path(ftr).expanduser() / "LaunchAgents").resolve()
    return (Path.home() / "Library" / "LaunchAgents").resolve()


def _vapid_plist_path(launch_agents_dir: Path | str | None = None) -> Path:
    return _default_launch_agents_dir(launch_agents_dir) / f"{VAULT_VAPID_LAUNCHD_LABEL}.plist"


def _write_bytes_atomic(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _python_version_at_least(py_path: str, min_ver: tuple[int, int] = (3, 11)) -> bool:
    if not py_path or not os.path.isfile(py_path) or not os.access(py_path, os.X_OK):
        return False
    try:
        if os.path.realpath(py_path) == os.path.realpath(sys.executable):
            return sys.version_info[:2] >= min_ver
    except OSError:
        pass
    try:
        r = subprocess.run(
            [py_path, "-c", "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=5.0,
        )
        if r.returncode != 0:
            return False
        parts = (r.stdout or "").strip().split(".")
        if len(parts) < 2:
            return False
        return (int(parts[0]), int(parts[1])) >= min_ver
    except Exception:
        return False


def _find_python311_bin(python_bin: str | None = None) -> str:
    """Return a stable absolute path to Python 3.11+ (required for `-P`), preferring Homebrew's stable symlink."""
    if python_bin is not None:
        cand = os.path.abspath(os.path.expanduser(str(python_bin)))
        if not _python_version_at_least(cand, (3, 11)):
            raise RuntimeError(
                f"Python 3.11 or newer is required for the VAPID signer LaunchAgent (got {python_bin!r})."
            )
        return cand

    raw_cands = [
        (os.environ.get("FLEETD_PYTHON") or "").strip(),
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        sys.executable,
        shutil.which("python3.14") or "",
        shutil.which("python3.13") or "",
        shutil.which("python3.12") or "",
        shutil.which("python3.11") or "",
    ]
    seen: set[str] = set()
    for raw in raw_cands:
        if not raw:
            continue
        cand = os.path.abspath(os.path.expanduser(raw))
        if cand in seen:
            continue
        seen.add(cand)
        if _python_version_at_least(cand, (3, 11)):
            return cand
    raise RuntimeError(
        "Python 3.11 or newer is required for the VAPID signer LaunchAgent "
        "(macOS /usr/bin/python3 3.9 lacks -P)."
    )


def _sha256_file(path: Path | str) -> str | None:
    """Return hex SHA-256 of a file using bounded 64 KiB reads, or None if unreadable."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _vault_service_list(vbin_abs: str) -> list[dict[str, Any]] | None:
    """Return parsed `vault service ls --json` entries, or None when Vault is unreachable/unparseable."""
    try:
        r = subprocess.run(
            [vbin_abs, "service", "ls", "--json"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=15.0,
        )
        if r.returncode != 0 or not (r.stdout or "").strip():
            return None
        data = json.loads(r.stdout)
    except Exception:
        return None

    if isinstance(data, dict):
        items = data.get("data") if isinstance(data.get("data"), list) else data.get("services")
    elif isinstance(data, list):
        items = data
    else:
        items = None
    if not isinstance(items, list):
        return None
    return [svc for svc in items if isinstance(svc, dict)]


def _vault_service_already_pinned(
    vbin_abs: str,
    plist_path: Path,
    plist_obj: dict[str, Any],
) -> bool:
    """Return True when Vault's `service ls --json` already approves this exact job argv and file pins."""
    items = _vault_service_list(vbin_abs)
    if not items:
        return False

    want_argv = list(plist_obj.get("ProgramArguments") or [])
    for svc in items:
        if svc.get("name") != VAULT_VAPID_SERVICE_NAME or svc.get("label") != VAULT_VAPID_LAUNCHD_LABEL:
            continue
        if list(svc.get("argv") or []) != want_argv:
            continue
        pins = svc.get("pins")
        if not isinstance(pins, dict) or not pins:
            continue
        if all(_sha256_file(p) == str(sha) for p, sha in pins.items()):
            return True
    return False


def build_vapid_signer_plist(
    *,
    vault_bin: str,
    python_bin: str,
    signer_script: Path | str,
    state_dir: Path | str,
    vault_key: str = VAULT_VAPID_KEY_NAME,
) -> dict[str, Any]:
    """Build the LaunchAgent plist dict for `com.imaginativeprompting.fleet-vapid-signer`.

    Every path in the plist is absolute, Python is validated >= 3.11 (supports `-P`), and the
    command starts with the resolved Vault CLI so Vault's `service add` pins plist + Python + signer.
    """
    vbin_abs = str(Path(vault_bin).expanduser().resolve())
    py_abs = _find_python311_bin(python_bin)
    script_abs = str(Path(signer_script).expanduser().resolve())
    sd_abs = str(Path(state_dir).expanduser().resolve())
    if not os.path.isfile(script_abs):
        raise RuntimeError(f"VAPID signer script not found: {script_abs}")
    log_abs = str(Path(sd_abs) / "logs" / "vapid-signer.log")
    env_vars: dict[str, str] = {"FLEET_STATE_DIR": sd_abs}
    vth = (os.environ.get("VAULT_TEST_HOME") or "").strip()
    if vth:
        env_vars["VAULT_TEST_HOME"] = str(Path(vth).expanduser().resolve())
    return {
        "Label": VAULT_VAPID_LAUNCHD_LABEL,
        "ProgramArguments": [
            vbin_abs,
            "run",
            "-k",
            f"{vault_key}={VAULT_VAPID_ENV_VAR}",
            "--",
            py_abs,
            "-P",
            script_abs,
            "--state-dir",
            sd_abs,
        ],
        "EnvironmentVariables": env_vars,
        "WorkingDirectory": sd_abs,
        "RunAtLoad": True,
        "StartInterval": 21600,
        "StandardOutPath": log_abs,
        "StandardErrorPath": log_abs,
    }


def load_vapid_public_config(*, state_dir: Path | str | None = None) -> dict[str, Any] | None:
    """Load ONLY the public VAPID metadata from `<state_dir>/webpush-public.json`."""
    raw = read_json(_public_config_path(state_dir), None)
    if not isinstance(raw, dict):
        return None
    pub = str(raw.get("public_key") or "").strip()
    sub = str(raw.get("subject") or "").strip()
    if not pub:
        return None
    try:
        decode_p256_public_point(b64url_decode(pub))
    except Exception:
        return None
    key_storage = str(raw.get("key_storage") or "vault").strip().lower()
    if key_storage not in ("vault", "state_file"):
        key_storage = "vault"
    return {
        "version": int(raw.get("version") or 1),
        "public_key": pub,
        "subject": sub or DEFAULT_VAPID_SUBJECT,
        "key_storage": key_storage,
        "vault_key": str(raw.get("vault_key") or VAULT_VAPID_KEY_NAME).strip() or VAULT_VAPID_KEY_NAME,
        "created_at": raw.get("created_at"),
    }


_SAFE_VAPID_EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")
_PLACEHOLDER_VAPID_HOSTS = frozenset({"example.com", "example.org", "example.net", "example.invalid", "localhost"})


def _is_placeholder_vapid_subject(subject: str | None) -> bool:
    s = str(subject or "").strip().lower()
    if not s:
        return True
    if s.startswith("mailto:"):
        addr = s[len("mailto:") :].strip()
        if "@" not in addr:
            return True
        host = addr.rsplit("@", 1)[1].strip(".")
        return (not host) or ("." not in host) or (host in _PLACEHOLDER_VAPID_HOSTS)
    if s.startswith("https://"):
        host = (urllib.parse.urlsplit(s).hostname or "").strip().lower().strip(".")
        return (not host) or ("." not in host) or (host in _PLACEHOLDER_VAPID_HOSTS)
    return True


def resolve_default_vapid_subject(*, repo_dir: Path | str | None = None) -> str:
    """Resolve the default VAPID `sub` URI from the repo's own local git `user.email` (never global `~/.gitconfig`).

    Falls back to `DEFAULT_VAPID_SUBJECT` (`mailto:alerts@example.com`) when no repo-local email is set.
    """
    if repo_dir is None and (os.environ.get("FLEET_TEST_ROOT") or os.environ.get("FLEET_ISOLATED") == "1"):
        return DEFAULT_VAPID_SUBJECT
    target_repo = Path(repo_dir).expanduser() if repo_dir is not None else REPO_ROOT
    if not (target_repo / ".git").exists():
        return DEFAULT_VAPID_SUBJECT
    try:
        r = subprocess.run(
            ["git", "-C", str(target_repo), "config", "--local", "--get", "user.email"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        return DEFAULT_VAPID_SUBJECT
    if r.returncode != 0:
        return DEFAULT_VAPID_SUBJECT
    email = (r.stdout or "").strip()
    if not email or not _SAFE_VAPID_EMAIL_RE.fullmatch(email):
        return DEFAULT_VAPID_SUBJECT
    # Accept ONLY a GitHub noreply address so a personal email is never sent to push services.
    if not email.lower().endswith("@users.noreply.github.com"):
        return DEFAULT_VAPID_SUBJECT
    cand = f"mailto:{email}"
    if _is_placeholder_vapid_subject(cand):
        return DEFAULT_VAPID_SUBJECT
    return cand


def ensure_vapid_configured(
    *,
    subject: str | None = None,
    state_dir: Path | str | None = None,
    repo_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Ensure a VAPID keypair exists (auto-creating a 0600 state-dir keypair on first start if missing).

    Zero Mac CLI steps required: `fleetd` calls this on startup so phone subscribe works immediately.
    Takes its VAPID subject from the repo's own local git `user.email` (`mailto:<that>`), falling back
    to `mailto:alerts@example.com` only when unavailable. Private key and subject email NEVER appear in
    `/api/state`, `/api/push/*`, or logs.
    """
    sd = _resolve_state_dir(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    clean_sub = str(subject or "").strip()
    if not (clean_sub.startswith("mailto:") or clean_sub.startswith("https://")):
        clean_sub = resolve_default_vapid_subject(repo_dir=repo_dir)
    with state_lock("webpush"):
        existing = load_vapid_public_config(state_dir=sd)
        if existing is not None:
            ks = existing.get("key_storage", "vault")
            if ks == "vault" or (ks == "state_file" and _private_key_path(sd).is_file()):
                eff_sub = existing["subject"]
                if (
                    ks == "state_file"
                    and _is_placeholder_vapid_subject(eff_sub)
                    and not _is_placeholder_vapid_subject(clean_sub)
                ):
                    upgraded = {
                        "version": int(existing.get("version") or 1),
                        "public_key": existing["public_key"],
                        "subject": clean_sub,
                        "key_storage": ks,
                        "created_at": existing.get("created_at") or round(time.time(), 3),
                    }
                    write_json_atomic(_public_config_path(sd), upgraded, mode=0o600)
                    eff_sub = clean_sub
                    _append_push_audit(sd, "vapid_subject_upgraded", key_storage=ks)
                return {
                    "ok": True,
                    "created": False,
                    "key_storage": ks,
                    "public_key": existing["public_key"],
                    "subject_is_placeholder": _is_placeholder_vapid_subject(eff_sub),
                }

        priv_bytes, pub_bytes = generate_p256_keypair()
        priv_b64u = b64url_encode(priv_bytes)
        pub_b64u = b64url_encode(pub_bytes)
        now_ts = round(time.time(), 3)
        try:
            write_json_atomic(
                _private_key_path(sd),
                {
                    "version": 1,
                    "private_key": priv_b64u,
                    "public_key": pub_b64u,
                    "created_at": now_ts,
                },
                mode=0o600,
            )
            write_json_atomic(
                _public_config_path(sd),
                {
                    "version": 1,
                    "public_key": pub_b64u,
                    "subject": clean_sub,
                    "key_storage": "state_file",
                    "created_at": now_ts,
                },
                mode=0o600,
            )
        finally:
            priv_b64u = ""
            priv_bytes = b""
        is_ph = _is_placeholder_vapid_subject(clean_sub)
        _append_push_audit(
            sd,
            "vapid_auto_created",
            key_storage="state_file",
            subject_is_placeholder=is_ph,
            detail=("vapid subject not set; using placeholder" if is_ph else "vapid subject configured"),
        )
        return {
            "ok": True,
            "created": True,
            "key_storage": "state_file",
            "public_key": pub_b64u,
            "subject_is_placeholder": is_ph,
        }


def _sign_vapid_jwt_from_state_file(
    *,
    aud: str,
    sub: str,
    exp: int,
    expected_public_key: str,
    state_dir: Path,
) -> str:
    """Sign an RFC 8292 VAPID JWT from `<state_dir>/webpush-vapid-private.json` and immediately drop key bytes."""
    raw = read_json(_private_key_path(state_dir), None)
    if not isinstance(raw, dict):
        raise RuntimeError("Local VAPID private key file is missing")
    priv_raw = str(raw.get("private_key") or "").strip()
    raw.clear()
    if not priv_raw:
        raise RuntimeError("Local VAPID private key file is empty")
    priv_bytes = b""
    try:
        priv_bytes = parse_vapid_private_key(priv_raw)
        priv_raw = ""
        derived_pub = b64url_encode(p256_public_from_private(priv_bytes))
        if expected_public_key and derived_pub != expected_public_key:
            raise RuntimeError("Local VAPID private key does not match public key")
        return build_vapid_jwt(aud=aud, sub=sub, exp=exp, private_key_bytes=priv_bytes)
    finally:
        priv_raw = ""
        priv_bytes = b""


def _verify_fresh_jwt_cache(
    *,
    cache_path: Path,
    pub_b64u: str,
    pub_bytes: bytes,
    expected_sub: str,
    now_ts: float,
    min_signed_at: float = 0.0,
) -> tuple[bool, list[str], str]:
    """Verify `webpush-jwt-cache.json` contains fresh ES256 JWTs signed after `min_signed_at`."""
    raw = read_json(cache_path, None)
    if not isinstance(raw, dict):
        return False, [], "signer did not write webpush-jwt-cache.json"
    if str(raw.get("public_key") or "") != pub_b64u:
        return False, [], "cached JWT public_key does not match the configured VAPID public key"
    if min_signed_at > 0.0:
        upd_at = float(raw.get("updated_at") or 0.0)
        if upd_at < min_signed_at:
            return False, [], "cached signature predates LaunchAgent start (not proof from the Vault job)"
    origins = raw.get("origins")
    if not isinstance(origins, dict) or not origins:
        return False, [], "webpush-jwt-cache.json has no signed origins"
    for req_aud in DEFAULT_PUSH_ORIGINS:
        if req_aud not in origins:
            return False, [], f"webpush-jwt-cache.json is missing required origin {req_aud}"
    verified_hosts: list[str] = []
    for aud, entry in origins.items():
        if not isinstance(entry, dict):
            return False, [], f"malformed cache entry for {aud}"
        if min_signed_at > 0.0:
            signed_at = float(entry.get("signed_at") or 0.0)
            if signed_at < min_signed_at:
                return False, [], "cached signature predates LaunchAgent start (not proof from the Vault job)"
        tok = str(entry.get("jwt") or "")
        try:
            claims = verify_vapid_jwt(tok, public_key_bytes=pub_bytes, expected_aud=str(aud), now=now_ts)
        except Exception as exc:
            return False, [], f"signature verification failed for {aud}: {exc}"
        if str(claims.get("sub") or "") != expected_sub:
            return False, [], f"VAPID subject mismatch in signed JWT for {aud}"
        if int(claims.get("exp") or 0) <= int(now_ts) + 300:
            return False, [], f"signed JWT for {aud} is already expired or too short-lived"
        host = urllib.parse.urlsplit(str(aud)).hostname or str(aud)
        verified_hosts.append(host)
    return True, sorted(set(verified_hosts)), ""


def setup_vapid_in_vault(
    *,
    subject: str | None = None,
    vault_key: str = VAULT_VAPID_KEY_NAME,
    state_dir: Path | str | None = None,
    vault_bin: str | None = None,
    register_service: bool = True,
    launch_agents_dir: Path | str | None = None,
    python_bin: str | None = None,
    signer_script: Path | str | None = None,
    launchctl_bin: str | None = None,
    launchctl_run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    verify_timeout_sec: float | None = None,
    approval_timeout_sec: float = VAULT_APPROVAL_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Migrate (or create) the VAPID key in Vault, install & prove the signer LaunchAgent, then switch modes.

    Real-Vault behavior & transactional guarantees:
      - Keeps the existing local key pair if one is present so enrolled phones keep working.
      - Order: write plist -> `vault service add` (handling exit code 3 as approval-waiting, not failure)
        -> load & run via `fleetd/launchd.py` ONLY after approval -> verify a fresh signature with
        `signed_at` after the job started -> ONLY THEN switch to `vault` mode and delete the local key.
      - On any failure, unloads the job, removes/restores the plist, attempts `vault service rm`,
        restores Fleet files, and plainly states if the Vault registration or key copy remains in Vault.
    """
    sd = _resolve_state_dir(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    (sd / "logs").mkdir(parents=True, exist_ok=True)

    if not register_service:
        raise RuntimeError(
            "Step failed (pre-flight): Vault mode requires registering the pinned signer service. "
            "Nothing changed in Fleet; alerts still work as before."
        )

    vbin = _find_vault_bin(vault_bin)
    if not vbin:
        raise RuntimeError(
            "Step failed (pre-flight): Vault CLI not found; install Vault before running `fleet push setup`. "
            "Nothing changed in Fleet; alerts still work as before."
        )
    vbin_abs = str(Path(vbin).expanduser().resolve())
    py_abs = _find_python311_bin(python_bin)
    script_path = Path(signer_script) if signer_script is not None else (REPO_ROOT / "tools" / "vapid_mint_cache.py")
    script_abs = str(script_path.expanduser().resolve())
    if not os.path.isfile(script_abs):
        raise RuntimeError(
            f"Step failed (pre-flight): VAPID signer script missing at {script_abs}. "
            "Nothing changed in Fleet; alerts still work as before."
        )

    if not _can_invoke_launchctl(launchctl_bin=launchctl_bin, launchctl_run_fn=launchctl_run_fn):
        raise RuntimeError(
            "Refusing to invoke real launchctl under FLEET_TEST_ROOT without a test launchctl binary or launchctl_run_fn."
        )

    pub_path = _public_config_path(sd)
    priv_path = _private_key_path(sd)
    cache_path = _jwt_cache_path(sd)
    plist_path = _vapid_plist_path(launch_agents_dir)

    orig_pub_bytes = pub_path.read_bytes() if pub_path.is_file() else None
    orig_plist_bytes = plist_path.read_bytes() if plist_path.is_file() else None

    existing_pub = load_vapid_public_config(state_dir=sd)
    if subject is not None and str(subject).strip():
        clean_sub = str(subject).strip()
    elif existing_pub and existing_pub.get("subject"):
        clean_sub = str(existing_pub["subject"]).strip()
        if _is_placeholder_vapid_subject(clean_sub):
            cand_sub = resolve_default_vapid_subject()
            if not _is_placeholder_vapid_subject(cand_sub):
                clean_sub = cand_sub
    else:
        clean_sub = resolve_default_vapid_subject()
    if not (clean_sub.startswith("mailto:") or clean_sub.startswith("https://")):
        raise ValueError("VAPID subject must start with 'mailto:' or 'https://'")

    # Determine key pair: ALWAYS preserve existing local key (or existing Vault key) so phones stay working!
    priv_bytes: bytes | None = None
    pub_bytes: bytes
    pub_b64u: str
    reused_existing_key = False
    store_in_vault = True

    if priv_path.is_file():
        raw_priv_doc = read_json(priv_path, None)
        if not isinstance(raw_priv_doc, dict) or not str(raw_priv_doc.get("private_key") or "").strip():
            raise RuntimeError(
                "Step failed (read local key): local VAPID private key file is unreadable. "
                "Nothing changed in Fleet; alerts still work as before."
            )
        priv_raw = str(raw_priv_doc.get("private_key") or "").strip()
        raw_priv_doc.clear()
        try:
            priv_bytes = parse_vapid_private_key(priv_raw)
        finally:
            priv_raw = ""
        pub_bytes = p256_public_from_private(priv_bytes)
        pub_b64u = b64url_encode(pub_bytes)
        if existing_pub and existing_pub.get("public_key") and existing_pub["public_key"] != pub_b64u:
            priv_bytes = None
            raise RuntimeError(
                "Step failed (read local key): local VAPID private key does not match webpush-public.json. "
                "Nothing changed in Fleet; alerts still work as before."
            )
        reused_existing_key = True
    elif existing_pub and existing_pub.get("key_storage") == "vault":
        pub_b64u = str(existing_pub["public_key"])
        pub_bytes = b64url_decode(pub_b64u)
        reused_existing_key = True
        store_in_vault = False
    else:
        priv_bytes, pub_bytes = generate_p256_keypair()
        pub_b64u = b64url_encode(pub_bytes)
        reused_existing_key = False

    run_fn = launchctl_run_fn or subprocess.run
    was_already_vault = bool(existing_pub and existing_pub.get("key_storage") == "vault")
    pending_path = _vault_pending_path(sd)

    def _lc(action: str, *, plist: Path | None = None) -> subprocess.CompletedProcess[Any]:
        try:
            return launchctl_job(
                action,
                VAULT_VAPID_LAUNCHD_LABEL,
                plist=plist,
                kickstart_k=False,
                launchctl_bin=launchctl_bin,
                timeout=VAULT_LAUNCHCTL_TIMEOUT_SEC,
                run_fn=run_fn,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Step failed (launchctl {action}): timed out waiting for launchd after "
                f"{int(VAULT_LAUNCHCTL_TIMEOUT_SEC)} s."
            ) from exc

    plist_written = False
    service_added_by_this_run = False
    key_stored_in_vault = False
    job_booted_out = False
    job_loaded = False
    pub_staged = False
    cache_backup_ready = False
    orig_cache_bytes: bytes | None = None

    def _rollback() -> tuple[str, bool]:
        """Restore pre-run state; returns `(extra_notes, alerts_preserved)`."""
        notes: list[str] = []
        alerts_preserved = True

        if was_already_vault:
            # Already in Vault mode: NEVER unregister the Vault service or leave the working job unloaded.
            if plist_written:
                if job_loaded:
                    try:
                        _lc("bootout")
                        job_booted_out_local = True
                    except Exception:
                        job_booted_out_local = False
                else:
                    job_booted_out_local = job_booted_out
                try:
                    if orig_plist_bytes is not None:
                        _write_bytes_atomic(plist_path, orig_plist_bytes, mode=0o644)
                    else:
                        plist_path.unlink(missing_ok=True)
                except OSError:
                    pass
                if (job_loaded or job_booted_out_local) and orig_plist_bytes is not None and plist_path.is_file():
                    try:
                        r_re = _lc("bootstrap", plist=plist_path)
                        if r_re.returncode != 0:
                            alerts_preserved = False
                            notes.append(
                                "Could not reload the previous signer LaunchAgent; re-run `fleet push setup`."
                            )
                    except Exception:
                        alerts_preserved = False
                        notes.append(
                            "Could not reload the previous signer LaunchAgent; re-run `fleet push setup`."
                        )
            elif job_booted_out and not job_loaded and plist_path.is_file():
                try:
                    r_re = _lc("bootstrap", plist=plist_path)
                    if r_re.returncode != 0:
                        alerts_preserved = False
                        notes.append(
                            "Could not reload the previous signer LaunchAgent; re-run `fleet push setup`."
                        )
                except Exception:
                    alerts_preserved = False
                    notes.append(
                        "Could not reload the previous signer LaunchAgent; re-run `fleet push setup`."
                    )
            if cache_backup_ready:
                try:
                    if orig_cache_bytes is not None:
                        _write_bytes_atomic(cache_path, orig_cache_bytes, mode=0o600)
                    else:
                        cache_path.unlink(missing_ok=True)
                except OSError:
                    pass
        else:
            if job_loaded:
                try:
                    _lc("bootout")
                except Exception:
                    pass
            if cache_backup_ready:
                try:
                    if orig_cache_bytes is not None:
                        _write_bytes_atomic(cache_path, orig_cache_bytes, mode=0o600)
                    else:
                        cache_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if plist_written:
                try:
                    if orig_plist_bytes is not None:
                        _write_bytes_atomic(plist_path, orig_plist_bytes, mode=0o644)
                    else:
                        plist_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if service_added_by_this_run:
                rm_ok = False
                try:
                    r_rm = subprocess.run(
                        [vbin_abs, "service", "rm", VAULT_VAPID_SERVICE_NAME],
                        capture_output=True,
                        text=True,
                        stdin=subprocess.DEVNULL,
                        timeout=min(eff_approval_timeout, 60.0),
                    )
                    rm_ok = r_rm.returncode == 0
                except Exception:
                    rm_ok = False
                if not rm_ok:
                    notes.append(
                        "The Vault service registration stayed in Vault (it does nothing without the LaunchAgent)."
                    )
            if key_stored_in_vault and reused_existing_key:
                notes.append("A copy of the local key remains stored in Vault.")

        if pub_staged:
            try:
                if orig_pub_bytes is not None:
                    _write_bytes_atomic(pub_path, orig_pub_bytes, mode=0o600)
                else:
                    pub_path.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            pending_path.unlink(missing_ok=True)
        except OSError:
            pass
        return ((" " + " ".join(notes)) if notes else ""), alerts_preserved

    eff_approval_timeout = max(5.0, float(approval_timeout_sec))

    try:
        # Step 1: Prepare & write LaunchAgent plist (idempotent if exact bytes already on disk from a waiting run)
        plist_obj = build_vapid_signer_plist(
            vault_bin=vbin_abs,
            python_bin=py_abs,
            signer_script=script_abs,
            state_dir=sd,
            vault_key=vault_key,
        )
        plist_bytes = plistlib.dumps(plist_obj, fmt=plistlib.FMT_XML)
        if orig_plist_bytes != plist_bytes:
            _write_bytes_atomic(plist_path, plist_bytes, mode=0o644)
            plist_written = True

        # Check if Vault ALREADY approved this exact pinned service (e.g. second run after approval or already in Vault)
        already_pinned = _vault_service_already_pinned(vbin_abs, plist_path, plist_obj)

        # Only skip storing the local private key when we know this EXACT public key was already stored
        # during an earlier pending-approval run (never skip after `--local` created a new key pair!).
        pending_doc = read_json(pending_path, None)
        known_same_key_in_vault = bool(
            already_pinned
            and isinstance(pending_doc, dict)
            and str(pending_doc.get("public_key") or "") == pub_b64u
        )

        # Step 2: Store private key in Vault via stdin (skipped if already in Vault mode or same pending key)
        if store_in_vault and priv_bytes is not None and not known_same_key_in_vault:
            priv_b64u = b64url_encode(priv_bytes)
            try:
                r_add = subprocess.run(
                    [
                        vbin_abs,
                        "add",
                        vault_key,
                        "--stdin",
                        "--project",
                        "fleet",
                        "--purpose",
                        "Fleet Deck Web Push VAPID private key (RFC 8292)",
                        "--replace",
                    ],
                    input=priv_b64u + "\n",
                    capture_output=True,
                    text=True,
                    timeout=eff_approval_timeout,
                )
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(
                    f"Step failed (vault add): timed out waiting for Vault approval after "
                    f"{int(eff_approval_timeout)} s."
                ) from exc
            finally:
                priv_b64u = ""
                priv_bytes = None
            if r_add.returncode == VAULT_EXIT_WAITING_APPROVAL:
                detail = (r_add.stdout or r_add.stderr or "").strip()[:200] or "approval waiting"
                _append_push_audit(sd, "vapid_setup_waiting_approval", step="vault_add")
                return {
                    "ok": False,
                    "waiting_approval": True,
                    "step": "vault_add",
                    "key_storage": (existing_pub or {}).get("key_storage") or "state_file",
                    "plist_path": str(plist_path),
                    "approval_detail": detail,
                    "message": (
                        f"Waiting for your Vault approval ({detail}). "
                        "Alerts are still working on the local key; run `fleet push setup` again after approving."
                    ),
                }
            if r_add.returncode != 0:
                detail = (r_add.stderr or r_add.stdout or "").strip()[:200]
                raise RuntimeError(
                    f"Step failed (vault add): Vault refused to store VAPID private key (rc={r_add.returncode}): "
                    f"{detail}."
                )
            key_stored_in_vault = True
        else:
            priv_bytes = None

        # Step 3: Register the pinned LaunchAgent service with Vault (BEFORE loading into launchd!)
        if not already_pinned:
            try:
                r_svc = subprocess.run(
                    [vbin_abs, "service", "add", VAULT_VAPID_SERVICE_NAME, "--label", VAULT_VAPID_LAUNCHD_LABEL],
                    capture_output=True,
                    text=True,
                    timeout=eff_approval_timeout,
                )
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(
                    f"Step failed (vault service add): timed out waiting for Vault approval after "
                    f"{int(eff_approval_timeout)} s."
                ) from exc
            if r_svc.returncode == VAULT_EXIT_WAITING_APPROVAL:
                # Keep plist on disk so Vault's pending approval hashes remain valid; DO NOT load into launchd yet!
                if key_stored_in_vault:
                    try:
                        write_json_atomic(
                            pending_path,
                            {"public_key": pub_b64u, "ts": round(time.time(), 3)},
                            mode=0o600,
                        )
                    except OSError:
                        pass
                detail = (r_svc.stdout or r_svc.stderr or "").strip()[:200] or "approval waiting"
                _append_push_audit(sd, "vapid_setup_waiting_approval", step="vault_service_add")
                return {
                    "ok": False,
                    "waiting_approval": True,
                    "step": "vault_service_add",
                    "key_storage": (existing_pub or {}).get("key_storage") or "state_file",
                    "plist_path": str(plist_path),
                    "approval_detail": detail,
                    "message": (
                        f"Waiting for your Vault approval ({detail}). "
                        "Alerts are still working on the local key; run `fleet push setup` again after approving."
                    ),
                }
            if r_svc.returncode != 0:
                detail = (r_svc.stderr or r_svc.stdout or "").strip()[:200]
                raise RuntimeError(
                    f"Step failed (vault service add): {detail or f'exit {r_svc.returncode}'}."
                )
            service_added_by_this_run = True

        # Ensure webpush-public.json exists with `clean_sub` for the signer to read, WITHOUT switching key_storage yet.
        if orig_pub_bytes is None or not existing_pub or existing_pub.get("subject") != clean_sub:
            staged_pub = {
                "version": int((existing_pub or {}).get("version") or 1),
                "public_key": pub_b64u,
                "subject": clean_sub,
                "key_storage": (existing_pub or {}).get("key_storage") or "state_file",
                "created_at": (existing_pub or {}).get("created_at") or round(time.time(), 3),
            }
            write_json_atomic(pub_path, staged_pub, mode=0o600)
            pub_staged = True

        # Step 4: ONLY AFTER approval, load & trigger LaunchAgent via fleetd.launchd and require a FRESH signature
        # (`signed_at >= job_started_at` and strictly newer than any pre-existing local-mode cached signature!).
        try:
            orig_cache_bytes = cache_path.read_bytes() if cache_path.is_file() else None
        except FileNotFoundError:
            orig_cache_bytes = None
        cache_backup_ready = True
        prev_cache = read_json(cache_path, None)
        prev_max_signed = 0.0
        if isinstance(prev_cache, dict):
            prev_max_signed = max(prev_max_signed, float(prev_cache.get("updated_at") or 0.0))
            for ent in (prev_cache.get("origins") or {}).values():
                if isinstance(ent, dict):
                    prev_max_signed = max(prev_max_signed, float(ent.get("signed_at") or 0.0))
        job_started_at = round(time.time(), 3)
        if prev_max_signed >= job_started_at:
            time.sleep(0.01)
            job_started_at = round(time.time(), 3)
        min_signed_at = max(job_started_at, prev_max_signed + 0.001)

        try:
            _lc("bootout")
            job_booted_out = True
        except Exception:
            pass

        r_boot = _lc("bootstrap", plist=plist_path)
        if r_boot.returncode != 0:
            detail = (r_boot.stderr or r_boot.stdout or "").strip()[:200]
            raise RuntimeError(
                f"Step failed (launchctl bootstrap): {detail or f'exit {r_boot.returncode}'}."
            )
        job_loaded = True

        # `bootstrap` already launches the job on real macOS launchd (`RunAtLoad=True`).
        # Only kickstart (WITHOUT `-k`, so we never kill the running `RunAtLoad` process or hit 10 s throttle!)
        # if `RunAtLoad` has not already written a verified fresh cache.
        verified_ok = False
        verified_hosts: list[str] = []
        last_verify_err = "timed out waiting for signer LaunchAgent to write a fresh signature"
        if cache_path.is_file():
            ok_v, hosts_v, err_v = _verify_fresh_jwt_cache(
                cache_path=cache_path,
                pub_b64u=pub_b64u,
                pub_bytes=pub_bytes,
                expected_sub=clean_sub,
                now_ts=time.time(),
                min_signed_at=min_signed_at,
            )
            if ok_v:
                verified_ok = True
                verified_hosts = hosts_v
            else:
                last_verify_err = err_v

        if not verified_ok:
            r_kick = _lc("kickstart")
            if r_kick.returncode != 0:
                detail = (r_kick.stderr or r_kick.stdout or "").strip()[:200]
                raise RuntimeError(
                    f"Step failed (launchctl kickstart): {detail or f'exit {r_kick.returncode}'}."
                )

            # Wait up to verify_timeout_sec for the LaunchAgent to write a fresh, verifiable signature
            eff_verify_timeout = (
                float(verify_timeout_sec)
                if verify_timeout_sec is not None
                else float(os.environ.get("FLEET_PUSH_VERIFY_TIMEOUT_SEC") or VAULT_SETUP_VERIFY_TIMEOUT_SEC)
            )
            deadline = time.monotonic() + max(0.3, eff_verify_timeout)
            while True:
                if cache_path.is_file():
                    ok_v, hosts_v, err_v = _verify_fresh_jwt_cache(
                        cache_path=cache_path,
                        pub_b64u=pub_b64u,
                        pub_bytes=pub_bytes,
                        expected_sub=clean_sub,
                        now_ts=time.time(),
                        min_signed_at=min_signed_at,
                    )
                    if ok_v:
                        verified_ok = True
                        verified_hosts = hosts_v
                        break
                    last_verify_err = err_v
                    if err_v.startswith(("signature verification failed", "cached JWT public_key does not match")):
                        break
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.1)

        if not verified_ok:
            raise RuntimeError(f"Step failed (verify first signature): {last_verify_err}.")

        # Step 5: Verified! Only NOW switch key_storage to "vault", record pinned hashes, and delete the local key.
        pins_doc = {
            "version": 1,
            "recorded_at": round(time.time(), 3),
            "files": {
                "plist": {"path": str(plist_path), "sha256": _sha256_file(plist_path)},
                "python": {"path": py_abs, "sha256": _sha256_file(py_abs)},
                "signer": {"path": script_abs, "sha256": _sha256_file(script_abs)},
            },
        }
        pub_doc = {
            "version": 1,
            "public_key": pub_b64u,
            "subject": clean_sub,
            "key_storage": "vault",
            "vault_key": vault_key,
            "created_at": (existing_pub or {}).get("created_at") or round(time.time(), 3),
            "migrated_to_vault_at": round(time.time(), 3),
        }
        with state_lock("webpush"):
            write_json_atomic(_signer_pins_path(sd), pins_doc, mode=0o600)
            for stale in (_signer_status_path(sd), pending_path):
                try:
                    stale.unlink(missing_ok=True)
                except OSError:
                    pass
            write_json_atomic(pub_path, pub_doc, mode=0o600)
            try:
                priv_path.unlink(missing_ok=True)
            except OSError:
                pass
        _append_push_audit(
            sd,
            "vapid_setup_completed",
            vault_key=vault_key,
            service_registered=True,
            reused_existing_key=reused_existing_key,
            verified=True,
        )
        return {
            "ok": True,
            "waiting_approval": False,
            "key_storage": "vault",
            "public_key": pub_b64u,
            "subject": clean_sub,
            "subject_is_placeholder": _is_placeholder_vapid_subject(clean_sub),
            "vault_key": vault_key,
            "reused_existing_key": reused_existing_key,
            "service_registered": True,
            "plist_path": str(plist_path),
            "verified_origins": verified_hosts,
        }
    except Exception as exc:
        priv_bytes = None
        extra_note, alerts_preserved = _rollback()
        _append_push_audit(sd, "vapid_setup_failed", error=type(exc).__name__)
        msg = str(exc)
        if alerts_preserved:
            if was_already_vault:
                raw_c = read_json(cache_path, None)
                c_upd = float(raw_c.get("updated_at") or 0.0) if isinstance(raw_c, dict) else 0.0
                pin_bad, _, _ = _detect_vault_signer_pin_change(sd, cache_updated_at=c_upd)
                if pin_bad:
                    msg = (
                        f"{msg} Nothing changed in Fleet; Vault is currently refusing the signer "
                        f"until you re-approve it ({VAULT_REAPPROVE_COMMAND}).{extra_note}"
                    )
                    raise RuntimeError(msg) from exc
            if "alerts still work as before" not in msg:
                msg = f"{msg} Nothing changed in Fleet; alerts still work as before.{extra_note}"
        else:
            msg = f"{msg}{extra_note}"
        raise RuntimeError(msg) from exc


def setup_vapid_local(
    *,
    subject: str | None = None,
    state_dir: Path | str | None = None,
    vault_bin: str | None = None,
    launch_agents_dir: Path | str | None = None,
    launchctl_bin: str | None = None,
    launchctl_run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    repo_dir: Path | str | None = None,
    approval_timeout_sec: float = VAULT_APPROVAL_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Return Web Push signing to the local 0600 key file (`fleet push setup --local`).

    Validates `--subject` FIRST and writes the new local 0600 key pair BEFORE unloading or removing
    the Vault LaunchAgent so a bad flag or declined Vault removal can never leave alerts broken.
    ALWAYS generates a new P-256 key pair (Vault never exports secrets back out, and Fleet never
    ships a job that writes Vault secrets to disk), then unloads & deletes the LaunchAgent plist,
    best-effort deregisters the Vault service, and tells the owner each phone must toggle alerts.
    """
    sd = _resolve_state_dir(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    pub_path = _public_config_path(sd)
    priv_path = _private_key_path(sd)
    cache_path = _jwt_cache_path(sd)
    plist_path = _vapid_plist_path(launch_agents_dir)

    # Step 1: Validate subject BEFORE changing any file, LaunchAgent, or Vault registration.
    existing_pub = load_vapid_public_config(state_dir=sd)
    was_already_vault = bool(existing_pub and existing_pub.get("key_storage") == "vault")
    if subject is not None and str(subject).strip():
        clean_sub = str(subject).strip()
    elif existing_pub and existing_pub.get("subject"):
        clean_sub = str(existing_pub["subject"]).strip()
    else:
        clean_sub = resolve_default_vapid_subject(repo_dir=repo_dir)
    if not (clean_sub.startswith("mailto:") or clean_sub.startswith("https://")):
        raise ValueError("VAPID subject must start with 'mailto:' or 'https://'")

    # Step 2: Generate & atomically install the new local key pair BEFORE taking away the Vault job.
    now_ts = round(time.time(), 3)
    priv_bytes, pub_bytes = generate_p256_keypair()
    priv_b64u = b64url_encode(priv_bytes)
    pub_b64u = b64url_encode(pub_bytes)
    with state_lock("webpush"):
        try:
            write_json_atomic(
                priv_path,
                {
                    "version": 1,
                    "private_key": priv_b64u,
                    "public_key": pub_b64u,
                    "created_at": now_ts,
                },
                mode=0o600,
            )
        finally:
            priv_b64u = ""
            priv_bytes = b""
        for stale in (cache_path, _signer_pins_path(sd), _signer_status_path(sd), _vault_pending_path(sd)):
            try:
                stale.unlink(missing_ok=True)
            except OSError:
                pass
        write_json_atomic(
            pub_path,
            {
                "version": 1,
                "public_key": pub_b64u,
                "subject": clean_sub,
                "key_storage": "state_file",
                "created_at": now_ts,
            },
            mode=0o600,
        )

    # Step 3: Unload & delete the LaunchAgent plist, then best-effort deregister the Vault service.
    if _can_invoke_launchctl(launchctl_bin=launchctl_bin, launchctl_run_fn=launchctl_run_fn):
        try:
            launchctl_job(
                "bootout",
                VAULT_VAPID_LAUNCHD_LABEL,
                launchctl_bin=launchctl_bin,
                timeout=VAULT_LAUNCHCTL_TIMEOUT_SEC,
                run_fn=(launchctl_run_fn or subprocess.run),
            )
        except Exception:
            pass
    try:
        plist_path.unlink(missing_ok=True)
    except OSError:
        pass

    vbin = _find_vault_bin(vault_bin)
    service_removed = False
    service_still_in_vault = False
    if vbin:
        vbin_abs = str(Path(vbin).expanduser().resolve())
        svcs = _vault_service_list(vbin_abs)
        service_listed: bool | None = (
            any(s.get("name") == VAULT_VAPID_SERVICE_NAME for s in svcs) if svcs is not None else None
        )
        if service_listed is not False:
            try:
                r_rm = subprocess.run(
                    [vbin_abs, "service", "rm", VAULT_VAPID_SERVICE_NAME],
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    timeout=max(5.0, float(approval_timeout_sec)),
                )
                service_removed = r_rm.returncode == 0
                if not service_removed and (service_listed or was_already_vault):
                    service_still_in_vault = True
            except Exception:
                if service_listed or was_already_vault:
                    service_still_in_vault = True

    _append_push_audit(
        sd,
        "vapid_switched_to_local",
        key_storage="state_file",
        new_keypair=True,
        service_removed=service_removed,
        service_still_in_vault=service_still_in_vault,
    )
    msg = (
        "Switched Web Push back to the local 0600 key file with a new key pair "
        "(Vault never gives a key back). Turn alerts off and on again on each phone."
    )
    if service_still_in_vault:
        msg += (
            f" Note: Vault still has the {VAULT_VAPID_SERVICE_NAME} service registration "
            f"(it does nothing without the LaunchAgent; remove it anytime with: "
            f"vault service rm {VAULT_VAPID_SERVICE_NAME})."
        )
    return {
        "ok": True,
        "key_storage": "state_file",
        "public_key": pub_b64u,
        "new_keypair": True,
        "resubscribe_required": True,
        "service_removed": service_removed,
        "service_still_in_vault": service_still_in_vault,
        "message": msg,
    }


def sign_vapid_jwt_via_vault(
    *,
    aud: str,
    sub: str,
    exp: int,
    vault_key: str = VAULT_VAPID_KEY_NAME,
    vault_bin: str | None = None,
    timeout_sec: float = 15.0,
) -> str:
    """Sign an RFC 8292 VAPID JWT via Vault's normal `vault run` approval path.

    Vault injects the private key ONLY into the ephemeral child's environment (`FLEET_VAPID_PRIVATE_KEY`)
    and scrubs stdout/stderr. Only the signed public JWT string is returned to `fleetd`.
    """
    vbin = _find_vault_bin(vault_bin)
    if not vbin:
        raise RuntimeError("Vault CLI unavailable for VAPID signing")
    repo_root = str(Path(__file__).resolve().parent.parent)
    env = dict(os.environ)
    env["PYTHONPATH"] = repo_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    cmd = [
        vbin,
        "run",
        "-k",
        f"{vault_key}={VAULT_VAPID_ENV_VAR}",
        "--",
        sys.executable,
        "-P",
        "-m",
        "fleetd.webpush",
        "sign-jwt",
        "--aud",
        str(aud),
        "--sub",
        str(sub),
        "--exp",
        str(int(exp)),
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env, timeout=timeout_sec)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"Vault VAPID signing unavailable: {type(exc).__name__}") from exc
    if r.returncode != 0:
        err = (r.stderr or r.stdout or "").strip()
        raise RuntimeError(f"Vault VAPID signing failed (rc={r.returncode}): {err[:200]}")
    tok = (r.stdout or "").strip().splitlines()[-1].strip() if (r.stdout or "").strip() else ""
    if tok.count(".") != 2:
        raise RuntimeError("Vault VAPID signer returned malformed JWT")
    return tok


def _load_jwt_cache_unlocked(state_dir: Path) -> dict[str, dict[str, Any]]:
    raw = read_json(_jwt_cache_path(state_dir), {})
    if not isinstance(raw, dict):
        return {}
    entries = raw.get("origins")
    if not isinstance(entries, dict):
        return {}
    return {str(k): dict(v) for k, v in entries.items() if isinstance(v, dict) and v.get("jwt")}


def _save_jwt_cache_unlocked(state_dir: Path, entries: dict[str, dict[str, Any]], *, public_key: str) -> None:
    write_json_atomic(
        _jwt_cache_path(state_dir),
        {"version": 1, "public_key": public_key, "origins": entries, "updated_at": round(time.time(), 3)},
        mode=0o600,
    )


def _record_signer_status(
    sd: Path,
    *,
    status: str,
    detail: str,
    changed_files: list[str] | None = None,
    last_kick_ts: float | None = None,
) -> None:
    now_ts = round(time.time(), 3)
    doc: dict[str, Any] = {
        "ts": now_ts,
        "status": str(status),
        "detail": str(detail)[:240],
        "changed_files": list(changed_files or []),
        "last_kick_ts": round(float(last_kick_ts), 3) if last_kick_ts is not None else now_ts,
    }
    try:
        write_json_atomic(_signer_status_path(sd), doc, mode=0o600)
    except OSError:
        pass


@contextlib.contextmanager
def _state_dir_lock(sd: Path, name: str) -> Iterator[None]:
    """Advisory file lock scoped to the explicit state dir `sd` (`<sd>/.<name>.lock`)."""
    sd.mkdir(parents=True, exist_ok=True)
    lock_path = sd / f".{name}.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _read_new_pin_refusal_in_log(sd: Path, *, start_offset: int, max_bytes: int = 4096) -> str | None:
    """Return a newly-appended Vault pin-change refusal line in `logs/vapid-signer.log`, if any (bounded)."""
    stderr_file = sd / "logs" / "vapid-signer.log"
    try:
        size = stderr_file.stat().st_size
        if size <= start_offset:
            return None
        read_start = max(start_offset, size - max_bytes)
        with open(stderr_file, "rb") as f:
            f.seek(read_start)
            chunk = f.read(max_bytes).decode("utf-8", errors="ignore")
    except OSError:
        return None
    for raw_ln in reversed(chunk.splitlines()):
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith("{") and ln.endswith("}"):
            try:
                rec = json.loads(ln)
            except Exception:
                rec = None
            if isinstance(rec, dict) and rec.get("ok") is True and "signed_hosts" in rec:
                return None
        low_ln = ln.lower()
        if "changed since the owner approved" in low_ln or "approve it again" in low_ln:
            return ln[:220]
    return None


def _read_valid_cached_jwt(
    sd: Path,
    *,
    aud: str,
    sub: str,
    public_key: str,
    now_ts: float,
    min_remaining_sec: float = 30.0,
) -> str | None:
    raw_cache = read_json(_jwt_cache_path(sd), {})
    if isinstance(raw_cache, dict) and str(raw_cache.get("public_key") or "") == public_key:
        entry = (raw_cache.get("origins") or {}).get(aud)
        if isinstance(entry, dict):
            tok = str(entry.get("jwt") or "")
            exp = float(entry.get("exp") or 0.0)
            c_sub = str(entry.get("sub") or "")
            if tok.count(".") == 2 and c_sub == sub and (exp - now_ts) >= min_remaining_sec:
                return tok
    return None


def _trigger_background_kickstart(
    *,
    launchctl_bin: str | None = None,
    launchctl_run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
) -> None:
    """Best-effort non-blocking `launchctl kickstart` (NEVER `-k`) so alerts recover after re-approval."""
    if launchctl_run_fn is not None:
        def _bg() -> None:
            try:
                launchctl_job(
                    "kickstart",
                    VAULT_VAPID_LAUNCHD_LABEL,
                    kickstart_k=False,
                    launchctl_bin=launchctl_bin,
                    timeout=VAULT_LAUNCHCTL_TIMEOUT_SEC,
                    run_fn=launchctl_run_fn,
                )
            except Exception:
                pass

        threading.Thread(target=_bg, daemon=True).start()
        return
    try:
        launchctl_kickstart_async(VAULT_VAPID_LAUNCHD_LABEL, launchctl_bin=launchctl_bin)
    except Exception:
        pass


def _kickstart_vault_signer_and_wait(
    *,
    sd: Path,
    aud: str,
    sub: str,
    public_key: str,
    now_ts: float,
    launchctl_bin: str | None = None,
    launchctl_run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    wait_sec: float | None = None,
) -> str:
    """Start the pinned LaunchAgent via `fleetd.launchd` to refresh Vault JWT cache (NEVER calls `vault run`).

    Serialized via `_state_dir_lock(sd, "webpush-signer")` (separate from `.webpush.lock`) and invoked
    WITHOUT `-k` so concurrent alerts reuse a single refresh instead of killing each other or hitting
    launchd's 10 s throttle. After a signer failure, alerts within the 60 s cooldown still trigger a
    non-blocking background kickstart (so alerts self-recover after re-approval) without waiting again.
    """
    if not _can_invoke_launchctl(launchctl_bin=launchctl_bin, launchctl_run_fn=launchctl_run_fn):
        raise RuntimeError(
            "Vault VAPID JWT cache is expired or missing and launchctl is unavailable in test mode."
        )
    eff_wait = (
        float(wait_sec)
        if wait_sec is not None
        else float(os.environ.get("FLEET_PUSH_KICKSTART_WAIT_SEC") or VAULT_KICKSTART_WAIT_SEC)
    )
    eff_cooldown = float(os.environ.get("FLEET_PUSH_SIGNER_COOLDOWN_SEC") or VAULT_SIGNER_FAILURE_COOLDOWN_SEC)
    bg_min_interval = min(5.0, max(0.2, eff_wait))

    with _state_dir_lock(sd, "webpush-signer"):
        # Double-check after acquiring lock: a concurrent alert or background kickstart may have refreshed the cache.
        existing_tok = _read_valid_cached_jwt(sd, aud=aud, sub=sub, public_key=public_key, now_ts=now_ts)
        if existing_tok is not None:
            try:
                _signer_status_path(sd).unlink(missing_ok=True)
            except OSError:
                pass
            return existing_tok

        # If the signer failed recently (within cooldown), still start the job in the background without waiting!
        st_doc = read_json(_signer_status_path(sd), None)
        if isinstance(st_doc, dict) and str(st_doc.get("status") or "") in (
            "no_fresh_signature",
            "kickstart_failed",
            "pin_changed",
        ):
            fail_ts = float(st_doc.get("ts") or 0.0)
            now_wall = time.time()
            if fail_ts > 0.0 and 0.0 <= (now_wall - fail_ts) < eff_cooldown:
                last_kick = float(st_doc.get("last_kick_ts") or 0.0)
                if (now_wall - last_kick) >= bg_min_interval:
                    _trigger_background_kickstart(
                        launchctl_bin=launchctl_bin,
                        launchctl_run_fn=launchctl_run_fn,
                    )
                    st_doc["last_kick_ts"] = round(now_wall, 3)
                    try:
                        write_json_atomic(_signer_status_path(sd), st_doc, mode=0o600)
                    except OSError:
                        pass
                raise RuntimeError(
                    "Vault signer LaunchAgent recently failed; triggered background refresh without waiting."
                )

        kick_started_ts = round(time.time(), 3)
        stderr_file = sd / "logs" / "vapid-signer.log"
        try:
            log_offset_before = stderr_file.stat().st_size if stderr_file.is_file() else 0
        except OSError:
            log_offset_before = 0

        try:
            r_kick = launchctl_job(
                "kickstart",
                VAULT_VAPID_LAUNCHD_LABEL,
                kickstart_k=False,
                launchctl_bin=launchctl_bin,
                timeout=VAULT_LAUNCHCTL_TIMEOUT_SEC,
                run_fn=(launchctl_run_fn or subprocess.run),
            )
        except subprocess.TimeoutExpired as exc:
            _record_signer_status(
                sd,
                status="kickstart_failed",
                detail=f"launchctl kickstart timed out after {int(VAULT_LAUNCHCTL_TIMEOUT_SEC)} s",
                last_kick_ts=kick_started_ts,
            )
            raise RuntimeError(
                "Vault signer LaunchAgent timed out while refreshing the VAPID cache; "
                "fleetd never calls `vault run` directly."
            ) from exc

        err_txt = (r_kick.stderr or r_kick.stdout or "").strip()
        low_err = err_txt.lower()
        if r_kick.returncode != 0:
            if "changed since the owner approved" in low_err or "approve it again" in low_err:
                _record_signer_status(sd, status="pin_changed", detail=err_txt[:220], last_kick_ts=kick_started_ts)
                raise RuntimeError(
                    f"Vault refused the signer job because a pinned file changed; re-approve with: {VAULT_REAPPROVE_COMMAND}"
                )
            _record_signer_status(
                sd,
                status="kickstart_failed",
                detail=err_txt[:220] or f"exit {r_kick.returncode}",
                last_kick_ts=kick_started_ts,
            )
            raise RuntimeError(
                f"Vault signer LaunchAgent could not refresh the VAPID cache (rc={r_kick.returncode}); "
                "fleetd never calls `vault run` directly."
            )

        deadline = time.monotonic() + max(0.2, eff_wait)
        while True:
            tok = _read_valid_cached_jwt(sd, aud=aud, sub=sub, public_key=public_key, now_ts=now_ts)
            if tok is not None:
                try:
                    _signer_status_path(sd).unlink(missing_ok=True)
                except OSError:
                    pass
                return tok
            refusal_line = _read_new_pin_refusal_in_log(sd, start_offset=log_offset_before)
            if refusal_line:
                _record_signer_status(sd, status="pin_changed", detail=refusal_line, last_kick_ts=kick_started_ts)
                raise RuntimeError(
                    f"Vault refused the signer job because a pinned file changed; re-approve with: {VAULT_REAPPROVE_COMMAND}"
                )
            if time.monotonic() >= deadline:
                break
            time.sleep(0.1)

        _record_signer_status(
            sd,
            status="no_fresh_signature",
            detail="Vault signer job did not produce a fresh cached JWT",
            last_kick_ts=kick_started_ts,
        )
        raise RuntimeError(
            "Vault signer LaunchAgent did not produce a fresh VAPID JWT; "
            "fleetd never calls `vault run` directly."
        )


def get_cached_or_sign_vapid_jwt(
    *,
    aud: str,
    sub: str,
    public_key: str,
    key_storage: str = "vault",
    vault_key: str = VAULT_VAPID_KEY_NAME,
    state_dir: Path | str | None = None,
    vault_bin: str | None = None,
    jwt_signer: Callable[[str, str, int], str] | None = None,
    launchctl_bin: str | None = None,
    launchctl_run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    vault_kickstart_wait_sec: float | None = None,
    ttl_sec: int = VAPID_JWT_TTL_SEC,
    now: float | None = None,
) -> str:
    """Return a cached per-origin VAPID JWT (<=12 h life) or refresh via state-file or LaunchAgent.

    In Vault mode, `fleetd` NEVER calls `vault run` directly — if the cache is empty or expired,
    it starts `com.imaginativeprompting.fleet-vapid-signer` through `fleetd.launchd` and reports
    an error if no fresh signature appears.
    """
    sd = _resolve_state_dir(state_dir)
    now_ts = time.time() if now is None else float(now)
    ks = str(key_storage or "vault").strip().lower()
    raw_cache = read_json(_jwt_cache_path(sd), {})
    if isinstance(raw_cache, dict) and str(raw_cache.get("public_key") or "") == public_key:
        entry = (raw_cache.get("origins") or {}).get(aud)
        if isinstance(entry, dict):
            tok = str(entry.get("jwt") or "")
            exp = float(entry.get("exp") or 0.0)
            c_sub = str(entry.get("sub") or "")
            min_rem = 30.0 if (ks == "vault" and jwt_signer is None) else float(VAPID_JWT_MIN_REMAINING_SEC)
            if tok.count(".") == 2 and c_sub == sub and (exp - now_ts) >= min_rem:
                return tok

    eff_ttl = max(300, min(24 * 3600, int(ttl_sec)))
    exp_ts = int(now_ts) + eff_ttl
    if jwt_signer is not None:
        tok = jwt_signer(aud, sub, exp_ts)
    elif ks == "state_file":
        tok = _sign_vapid_jwt_from_state_file(
            aud=aud,
            sub=sub,
            exp=exp_ts,
            expected_public_key=public_key,
            state_dir=sd,
        )
    else:
        return _kickstart_vault_signer_and_wait(
            sd=sd,
            aud=aud,
            sub=sub,
            public_key=public_key,
            now_ts=now_ts,
            launchctl_bin=launchctl_bin,
            launchctl_run_fn=launchctl_run_fn,
            wait_sec=vault_kickstart_wait_sec,
        )
    origin_host = urllib.parse.urlsplit(aud).hostname or aud
    with state_lock("webpush"):
        cur = _load_jwt_cache_unlocked(sd)
        if isinstance(read_json(_jwt_cache_path(sd), {}), dict) and read_json(_jwt_cache_path(sd), {}).get("public_key") != public_key:
            cur = {}
        cur[aud] = {"jwt": tok, "exp": exp_ts, "sub": sub, "signed_at": round(now_ts, 3)}
        _save_jwt_cache_unlocked(sd, cur, public_key=public_key)
    _append_push_audit(sd, "webpush_vapid_signed", detail=f"signed for {origin_host}", origin_host=origin_host)
    return tok


def mint_vapid_jwt_cache_from_env(
    *,
    state_dir: Path | str | None = None,
    extra_origins: list[str] | None = None,
    ttl_sec: int = VAPID_JWT_TTL_SEC,
    now: float | None = None,
) -> dict[str, Any]:
    """Run inside the pinned `vault run` LaunchAgent child: mint 12 h JWTs for all push origins and exit.

    The private scalar is popped from `FLEET_VAPID_PRIVATE_KEY` in this short-lived child process only
    and NEVER enters `fleetd` memory or any file on disk.
    """
    raw_priv = os.environ.pop(VAULT_VAPID_ENV_VAR, "")
    if not raw_priv:
        raise RuntimeError(f"Missing {VAULT_VAPID_ENV_VAR} in environment")
    priv_bytes = parse_vapid_private_key(raw_priv)
    pub_b64u = b64url_encode(p256_public_from_private(priv_bytes))

    sd = _resolve_state_dir(state_dir)
    pub_cfg = load_vapid_public_config(state_dir=sd)
    subject = (pub_cfg or {}).get("subject") or DEFAULT_VAPID_SUBJECT
    now_ts = time.time() if now is None else float(now)
    eff_ttl = max(300, min(24 * 3600, int(ttl_sec)))
    exp_ts = int(now_ts) + eff_ttl

    origins: set[str] = set(DEFAULT_PUSH_ORIGINS)
    for o in extra_origins or []:
        if str(o).strip():
            origins.add(extract_push_audience(str(o).strip()))
    for sub in load_push_subscriptions(state_dir=sd):
        try:
            origins.add(extract_push_audience(str(sub.get("endpoint") or "")))
        except ValueError:
            pass

    minted: dict[str, dict[str, Any]] = {}
    signed_hosts: list[str] = []
    for aud in sorted(origins):
        tok = build_vapid_jwt(aud=aud, sub=subject, exp=exp_ts, private_key_bytes=priv_bytes)
        minted[aud] = {"jwt": tok, "exp": exp_ts, "sub": subject, "signed_at": round(now_ts, 3)}
        host = urllib.parse.urlsplit(aud).hostname or aud
        signed_hosts.append(host)
        _append_push_audit(sd, "webpush_vapid_signed", detail=f"signed for {host}", origin_host=host)

    with state_lock("webpush"):
        _save_jwt_cache_unlocked(sd, minted, public_key=pub_b64u)
    return {"ok": True, "origins_count": len(minted), "signed_hosts": signed_hosts, "exp": exp_ts}


def _classify_push_error(status_code: int, raw_detail: str = "") -> tuple[str, str]:
    """Map HTTP status or exception to a structured, path-free `(error_code, safe_message)` pair."""
    low = str(raw_detail or "").lower()
    if status_code in (404, 410):
        return "gone", "Push subscription expired and was removed"
    if status_code in (401, 403):
        return "refused", "Push service refused the alert"
    if "vault" in low or "not_configured" in low or "vapid" in low:
        return "vault", "Vault signing unavailable"
    if "interrupt" in low or "overdue" in low:
        return "interrupted", "Test alert was interrupted before sending"
    return "unreachable", "Push service could not be reached"


# ---------------------------------------------------------------------------
# Subscription store (`push-subscriptions.json`, 0600, privacy-isolated)
# ---------------------------------------------------------------------------


def load_push_subscriptions(*, state_dir: Path | str | None = None) -> list[dict[str, Any]]:
    raw = read_json(_subscriptions_path(state_dir), [])
    return [d for d in raw if isinstance(d, dict) and d.get("endpoint")] if isinstance(raw, list) else []


def _save_push_subscriptions(items: list[dict[str, Any]], *, state_dir: Path) -> None:
    write_json_atomic(_subscriptions_path(state_dir), items, mode=0o600)


def validate_subscription_input(
    subscription: dict[str, Any],
    *,
    allow_insecure_endpoint: bool = False,
) -> tuple[str, bytes, bytes]:
    """Validate Web Push subscription object (`endpoint`, `keys.p256dh`, `keys.auth`)."""
    if not isinstance(subscription, dict):
        raise ValueError("Subscription must be a JSON object")
    endpoint = str(subscription.get("endpoint") or "").strip()
    parsed = urllib.parse.urlsplit(endpoint)
    if not parsed.hostname:
        raise ValueError("Subscription endpoint must be a valid URL")
    if parsed.scheme != "https":
        if not (allow_insecure_endpoint and parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost")):
            raise ValueError("Subscription endpoint must use https://")
    keys = subscription.get("keys")
    if not isinstance(keys, dict):
        raise ValueError("Subscription must include keys.p256dh and keys.auth")
    p256dh_b64 = str(keys.get("p256dh") or "").strip()
    auth_b64 = str(keys.get("auth") or "").strip()
    if not p256dh_b64 or not auth_b64:
        raise ValueError("Subscription keys.p256dh and keys.auth are required")
    ua_pub = b64url_decode(p256dh_b64)
    decode_p256_public_point(ua_pub)
    auth_bytes = b64url_decode(auth_b64)
    if len(auth_bytes) != 16:
        raise ValueError("Subscription keys.auth must decode to 16 bytes")
    return endpoint, ua_pub, auth_bytes


def register_push_subscription(
    subscription: dict[str, Any],
    *,
    device_id: str = "",
    label: str = "",
    state_dir: Path | str | None = None,
    allow_insecure_endpoint: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Persist a Web Push subscription in `push-subscriptions.json` (0600) without returning or logging secrets."""
    sd = _resolve_state_dir(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    endpoint, ua_pub, auth_bytes = validate_subscription_input(
        subscription, allow_insecure_endpoint=allow_insecure_endpoint
    )
    now_ts = time.time() if now is None else float(now)
    ep_host = urllib.parse.urlsplit(endpoint).hostname or ""
    clean_dev = str(device_id or "").strip()
    clean_lbl = str(label or "").strip()[:80] or "Browser"

    with state_lock("webpush"):
        items = load_push_subscriptions(state_dir=sd)
        existing = next((it for it in items if it.get("endpoint") == endpoint), None)
        if existing is not None:
            existing["keys"] = {"p256dh": b64url_encode(ua_pub), "auth": b64url_encode(auth_bytes)}
            if clean_dev:
                existing["device_id"] = clean_dev
            if label:
                existing["label"] = clean_lbl
            existing["updated_at"] = round(now_ts, 3)
            sub_id = str(existing["id"])
        else:
            sub_id = f"sub-{uuid.uuid4().hex[:8]}"
            items.append(
                {
                    "id": sub_id,
                    "device_id": clean_dev,
                    "label": clean_lbl,
                    "endpoint": endpoint,
                    "keys": {"p256dh": b64url_encode(ua_pub), "auth": b64url_encode(auth_bytes)},
                    "created_at": round(now_ts, 3),
                    "updated_at": round(now_ts, 3),
                    "proven": False,
                    "last_opened_at": None,
                    "last_sent_at": None,
                    "last_status": None,
                }
            )
        _save_push_subscriptions(items, state_dir=sd)
        count = len(items)

    _append_push_audit(sd, "subscription_registered", sub_id=sub_id, endpoint_host=ep_host, has_device_id=bool(clean_dev))
    return {"id": sub_id, "label": clean_lbl, "subscription_count": count}


def remove_push_subscription(
    *,
    sub_id: str | None = None,
    endpoint: str | None = None,
    device_id: str | None = None,
    state_dir: Path | str | None = None,
) -> int:
    """Remove matching push subscriptions (by id, endpoint, or revoked device_id). Returns removed count."""
    sd = _resolve_state_dir(state_dir)
    if not _subscriptions_path(sd).is_file():
        return 0
    removed = 0
    with state_lock("webpush"):
        items = load_push_subscriptions(state_dir=sd)
        kept: list[dict[str, Any]] = []
        for it in items:
            match = False
            if sub_id and str(it.get("id") or "") == str(sub_id):
                match = True
            if endpoint and str(it.get("endpoint") or "") == str(endpoint):
                match = True
            if device_id and str(it.get("device_id") or "") == str(device_id):
                match = True
            if match:
                removed += 1
            else:
                kept.append(it)
        if removed:
            _save_push_subscriptions(kept, state_dir=sd)
            # Recompute aggregate proof flag strictly from remaining subscriptions
            if _proof_path(sd).is_file():
                proof = _load_proof_unlocked(sd)
                any_proven = any(bool(s.get("proven")) for s in kept)
                if proof.get("proven") != any_proven:
                    proof["proven"] = any_proven
                    if not any_proven:
                        proof["last_opened_at"] = None
                    write_json_atomic(_proof_path(sd), proof, mode=0o600)
    if removed:
        _append_push_audit(sd, "subscription_removed", removed_count=removed, by_device=bool(device_id))
    return removed


# ---------------------------------------------------------------------------
# Proof state (`webpush-proof.json`, unproven until owner taps opened!)
# ---------------------------------------------------------------------------


def _default_proof() -> dict[str, Any]:
    return {
        "version": 1,
        "proven": False,
        "last_opened_at": None,
        "last_opened_test_id": None,
        "last_test": None,
        "tests": {},
    }


def _load_proof_unlocked(state_dir: Path) -> dict[str, Any]:
    raw = read_json(_proof_path(state_dir), None)
    if not isinstance(raw, dict):
        return _default_proof()
    out = _default_proof()
    out["proven"] = bool(raw.get("proven"))
    out["last_opened_at"] = raw.get("last_opened_at")
    out["last_opened_test_id"] = raw.get("last_opened_test_id")
    out["last_test"] = raw.get("last_test") if isinstance(raw.get("last_test"), dict) else None
    out["tests"] = dict(raw.get("tests") or {}) if isinstance(raw.get("tests"), dict) else {}
    return out


def _enrolled_device_labels_by_id(state_dir: Path) -> dict[str, str]:
    """Read enrolled device display names from `<state_dir>/trusted_devices.json` (read-only)."""
    raw = read_json(state_dir / "trusted_devices.json", None)
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for dev in raw.get("enrolled") or []:
        if not isinstance(dev, dict):
            continue
        sid = str(dev.get("stable_id") or "").strip()
        lbl = str(dev.get("label") or "").strip()
        if sid and lbl:
            out[sid] = lbl
    return out


def _read_bounded_tail(path: Path, max_bytes: int = 4096) -> str:
    """Read at most the last `max_bytes` of a small stderr file."""
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
            return f.read(max_bytes).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _detect_vault_signer_pin_change(sd: Path, *, cache_updated_at: float) -> tuple[bool, list[str], str]:
    """Detect if Python, the signer script, or the plist changed since Vault approval (strictly read-only)."""
    changed_files: list[str] = []
    pins_doc = read_json(_signer_pins_path(sd), None)
    if isinstance(pins_doc, dict) and isinstance(pins_doc.get("files"), dict):
        for role_key, info in pins_doc["files"].items():
            if not isinstance(info, dict):
                continue
            p_str = str(info.get("path") or "")
            want_sha = str(info.get("sha256") or "")
            if not p_str or not want_sha:
                continue
            cur_sha = _sha256_file(p_str)
            if cur_sha != want_sha:
                changed_files.append(Path(p_str).name or str(role_key))
        if changed_files:
            what = ", ".join(changed_files)
            return (
                True,
                changed_files,
                f"Vault will refuse the signer job because {what} changed since approval; re-approve with: {VAULT_REAPPROVE_COMMAND}",
            )

    st_doc = read_json(_signer_status_path(sd), None)
    if isinstance(st_doc, dict) and str(st_doc.get("status") or "") == "pin_changed":
        st_ts = float(st_doc.get("ts") or 0.0)
        if st_ts >= cache_updated_at:
            detail = str(st_doc.get("detail") or "pinned file changed")
            return (
                True,
                list(st_doc.get("changed_files") or []),
                f"Vault refused the signer job ({detail}); re-approve with: {VAULT_REAPPROVE_COMMAND}",
            )

    stderr_file = sd / "logs" / "vapid-signer.log"
    if stderr_file.is_file():
        try:
            err_mtime = stderr_file.stat().st_mtime
        except OSError:
            err_mtime = 0.0
        if err_mtime >= cache_updated_at:
            tail = _read_bounded_tail(stderr_file, 4096)
            # Scan newest line first: a successful signer JSON output supersedes any earlier Vault refusal.
            for raw_ln in reversed(tail.splitlines()):
                ln = raw_ln.strip()
                if not ln:
                    continue
                if ln.startswith("{") and ln.endswith("}"):
                    try:
                        rec = json.loads(ln)
                    except Exception:
                        rec = None
                    if isinstance(rec, dict) and rec.get("ok") is True and "signed_hosts" in rec:
                        break
                low_ln = ln.lower()
                if "changed since the owner approved" in low_ln or "approve it again" in low_ln:
                    return (
                        True,
                        [],
                        f"Vault refused the signer job ({ln[:160]}); re-approve with: {VAULT_REAPPROVE_COMMAND}",
                    )
    return False, [], ""


def _vault_jwt_cache_status(
    state_dir: Path,
    pub: dict[str, Any],
    subs: list[dict[str, Any]],
    *,
    now_ts: float,
) -> tuple[bool, float | None, float]:
    """Read-only Vault JWT cache health check (never invokes Vault CLI, never hangs)."""
    req_origins: set[str] = set()
    for s in subs:
        try:
            req_origins.add(extract_push_audience(str(s.get("endpoint") or "")))
        except ValueError:
            pass
    if not req_origins:
        req_origins = set(DEFAULT_PUSH_ORIGINS)

    raw_cache = read_json(_jwt_cache_path(state_dir), None)
    if not isinstance(raw_cache, dict):
        return False, None, 0.0
    cache_updated_at = float(raw_cache.get("updated_at") or 0.0)
    if str(raw_cache.get("public_key") or "") != str(pub.get("public_key") or ""):
        return False, None, cache_updated_at
    origins = raw_cache.get("origins")
    if not isinstance(origins, dict) or not origins:
        return False, None, cache_updated_at

    expected_sub = str(pub.get("subject") or "")
    valid_exps: list[float] = []
    any_exps: list[float] = []
    all_valid = True
    for aud in sorted(req_origins):
        entry = origins.get(aud)
        if not isinstance(entry, dict):
            all_valid = False
            continue
        tok = str(entry.get("jwt") or "")
        exp = float(entry.get("exp") or 0.0)
        c_sub = str(entry.get("sub") or "")
        if exp > 0.0:
            any_exps.append(exp)
        if tok.count(".") == 2 and c_sub == expected_sub and (exp - now_ts) > 30.0:
            valid_exps.append(exp)
        else:
            all_valid = False

    if all_valid and valid_exps:
        return True, min(valid_exps), cache_updated_at
    return False, (max(any_exps) if any_exps else None), cache_updated_at


def build_push_state_payload(
    *,
    state_dir: Path | str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Privacy-safe push summary for `/api/state` and `/api/push/status` (NEVER includes endpoints or keys).

    Tracks proof strictly per subscription (`subscriptions: [{id, label, created_at, proven, last_opened_at}]`),
    reports top-level `"proven on N of M devices"`, and marks overdue `scheduled` tests as
    `state="failed", error_code="interrupted"`.
    """
    sd = _resolve_state_dir(state_dir)
    now_ts = time.time() if now is None else float(now)
    pub = load_vapid_public_config(state_dir=sd)
    subs = load_push_subscriptions(state_dir=sd)
    proof = _load_proof_unlocked(sd)
    configured = bool(pub and pub.get("public_key"))
    dev_labels = _enrolled_device_labels_by_id(sd)

    pub_subs: list[dict[str, Any]] = []
    proven_opened_times: list[float] = []
    for s in subs:
        s_proven = bool(configured and s.get("proven"))
        s_opened = s.get("last_opened_at") if s_proven else None
        if isinstance(s_opened, (int, float)):
            proven_opened_times.append(float(s_opened))
        s_dev_id = str(s.get("device_id") or "").strip()
        s_label = dev_labels.get(s_dev_id) or str(s.get("label") or "Browser")
        pub_subs.append(
            {
                "id": str(s.get("id") or ""),
                "label": s_label,
                "created_at": s.get("created_at"),
                "proven": s_proven,
                "last_opened_at": s_opened,
            }
        )

    proven_count = sum(1 for s in pub_subs if s["proven"])
    total_subs = len(pub_subs)
    any_proven = bool(configured and proven_count > 0)
    all_proven = bool(configured and total_subs > 0 and proven_count == total_subs)
    last_opened_at = max(proven_opened_times) if proven_opened_times else None
    key_storage = str((pub or {}).get("key_storage") or "vault") if configured else None
    vault_cache_valid: bool | None = None
    vault_cache_expires_at: float | None = None
    signer_status = "not_configured"
    signer_warning: str | None = None
    signer_changed_files: list[str] = []
    reapprove_command: str | None = None
    if configured:
        if key_storage == "vault":
            v_ok, v_exp, cache_upd_at = _vault_jwt_cache_status(sd, pub or {}, subs, now_ts=now_ts)
            vault_cache_valid = v_ok
            vault_cache_expires_at = v_exp
            pin_bad, pin_files, pin_msg = _detect_vault_signer_pin_change(sd, cache_updated_at=cache_upd_at)
            if pin_bad:
                signer_status = "pin_changed"
                signer_changed_files = pin_files
                reapprove_command = VAULT_REAPPROVE_COMMAND
                signer_warning = pin_msg
            elif v_ok:
                signer_status = "ok"
            else:
                signer_status = "cache_expired"
                signer_warning = (
                    "Vault signer cache expired; alerts cannot be signed until the background signer "
                    f"runs (re-approve with `{VAULT_REAPPROVE_COMMAND}` or switch back with `fleet push setup --local`)."
                )
        else:
            if _private_key_path(sd).is_file():
                signer_status = "ok"
            else:
                signer_status = "missing_local_key"
                signer_warning = "Local VAPID private key file is missing; restart Fleet on the Mac to recreate it."

    if not configured:
        summary = "not configured"
    else:
        noun = "device" if total_subs == 1 else "devices"
        summary = f"proven on {proven_count} of {total_subs} {noun}"
        if signer_status == "pin_changed":
            what = ", ".join(signer_changed_files) if signer_changed_files else "pinned file"
            summary = f"{summary}; Vault refused signer ({what} changed — run: {VAULT_REAPPROVE_COMMAND})"
        elif signer_status == "cache_expired":
            summary = f"{summary}; Vault signer cache expired"
        elif signer_status == "missing_local_key":
            summary = f"{summary}; local signing key missing"

    last_test_raw = proof.get("last_test")
    pending_test = None
    if isinstance(last_test_raw, dict):
        st_val = str(last_test_raw.get("state") or "scheduled")
        err_code = last_test_raw.get("error_code")
        err_msg = last_test_raw.get("error")
        sched_for = last_test_raw.get("scheduled_for")
        if (
            st_val == "scheduled"
            and isinstance(sched_for, (int, float))
            and now_ts > float(sched_for) + TEST_ALERT_OVERDUE_GRACE_SEC
        ):
            st_val = "failed"
            err_code = "interrupted"
            err_msg = "Test alert was interrupted before sending"
        target_sid = last_test_raw.get("subscription_id") or last_test_raw.get("sub_id")
        pending_test = {
            "id": last_test_raw.get("id"),
            "subscription_id": target_sid,
            "state": st_val,
            "delay_sec": last_test_raw.get("delay_sec"),
            "requested_at": last_test_raw.get("requested_at"),
            "scheduled_for": sched_for,
            "sent_at": last_test_raw.get("sent_at"),
            "opened_at": last_test_raw.get("opened_at"),
            "error_code": err_code,
            "error": err_msg,
        }
    return {
        "configured": configured,
        "proven": any_proven,
        "all_proven": all_proven,
        "proven_count": proven_count,
        "summary": summary,
        "status": "proven" if any_proven else ("unproven" if configured else "not_configured"),
        "key_storage": key_storage,
        "signer_status": signer_status,
        "vault_cache_valid": vault_cache_valid,
        "vault_cache_expires_at": vault_cache_expires_at,
        "signer_warning": signer_warning,
        "signer_changed_files": signer_changed_files,
        "reapprove_command": reapprove_command,
        "subject_is_placeholder": bool(configured and _is_placeholder_vapid_subject((pub or {}).get("subject"))),
        "subscription_count": total_subs,
        "subscriptions": pub_subs,
        "last_opened_at": last_opened_at,
        "last_test": pending_test,
    }


def schedule_test_alert(
    *,
    delay_sec: float = DEFAULT_TEST_ALERT_DELAY_SEC,
    sub_id: str | None = None,
    state_dir: Path | str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Record a delayed test alert (`state='scheduled'`) to be sent `delay_sec` later (default 60 s)."""
    sd = _resolve_state_dir(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    pub = load_vapid_public_config(state_dir=sd)
    if not pub:
        raise ValueError("Web Push VAPID key is not configured (restart Fleet on the Mac to create keys)")
    subs = load_push_subscriptions(state_dir=sd)
    if not subs:
        raise ValueError("No enrolled phone/browser push subscription found")
    target_sub_id: str | None = None
    if sub_id is not None and str(sub_id).strip():
        cand = str(sub_id).strip()
        if not any(str(s.get("id") or "") == cand for s in subs):
            raise ValueError(f"Unknown push subscription id '{cand}'")
        target_sub_id = cand
    elif len(subs) == 1:
        target_sub_id = str(subs[0].get("id") or "")
    try:
        eff_delay = float(delay_sec)
    except (TypeError, ValueError) as exc:
        raise ValueError("delay_sec must be a number") from exc
    if eff_delay < 0.0 or eff_delay > MAX_TEST_ALERT_DELAY_SEC:
        raise ValueError(f"delay_sec must be between 0 and {MAX_TEST_ALERT_DELAY_SEC}")

    now_ts = time.time() if now is None else float(now)
    test_id = f"push-test-{uuid.uuid4().hex[:8]}"
    rec = {
        "id": test_id,
        "subscription_id": target_sub_id,
        "sub_id": target_sub_id,
        "state": "scheduled",
        "delay_sec": round(eff_delay, 2),
        "requested_at": round(now_ts, 3),
        "scheduled_for": round(now_ts + eff_delay, 3),
        "sent_at": None,
        "sent_sub_ids": [],
        "opened_at": None,
        "error_code": None,
        "error": None,
    }
    with state_lock("webpush"):
        proof = _load_proof_unlocked(sd)
        proof["last_test"] = rec
        tests = proof.get("tests") or {}
        tests[test_id] = rec
        # Keep the 20 most recent test alert records
        if len(tests) > 20:
            ordered = sorted(tests.items(), key=lambda kv: float((kv[1] or {}).get("requested_at") or 0.0))
            tests = dict(ordered[-20:])
        proof["tests"] = tests
        write_json_atomic(_proof_path(sd), proof, mode=0o600)
    _append_push_audit(sd, "test_alert_scheduled", test_id=test_id, subscription_id=target_sub_id, delay_sec=eff_delay)
    return dict(rec)


def record_test_alert_opened(
    test_id: str,
    *,
    sub_id: str | None = None,
    state_dir: Path | str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Record that the owner tapped the delivered test alert -> marks THAT subscription `proven=True`.

    Idempotent: a duplicate call for an already-opened `test_id` (e.g. once from service worker and
    once from the opened Deck page) returns `ok=True` (HTTP 200) without error.
    """
    sd = _resolve_state_dir(state_dir)
    tid = str(test_id or "").strip()
    if not tid:
        raise ValueError("test_id is required")
    now_ts = time.time() if now is None else float(now)

    with state_lock("webpush"):
        proof = _load_proof_unlocked(sd)
        tests = proof.get("tests") or {}
        rec = tests.get(tid)
        if not isinstance(rec, dict):
            raise ValueError(f"Unknown test alert id '{tid}'")
        already_opened = rec.get("state") == "opened"
        sent_subs = [str(x) for x in (rec.get("sent_sub_ids") or []) if str(x)]
        if not already_opened and rec.get("state") == "failed" and not sent_subs:
            raise ValueError(f"Test alert '{tid}' failed to send and cannot be marked opened")
        if not already_opened and rec.get("state") == "scheduled" and not sent_subs:
            # Alert has not been sent yet — refuse premature proof!
            raise ValueError(f"Test alert '{tid}' has not been sent yet")

        eff_sub_id = (
            str(sub_id or "").strip()
            or str(rec.get("subscription_id") or "").strip()
            or str(rec.get("sub_id") or "").strip()
        )
        if not eff_sub_id and len(sent_subs) == 1:
            eff_sub_id = sent_subs[0]

        subs = load_push_subscriptions(state_dir=sd)
        opened_ts = float(rec["opened_at"]) if (already_opened and isinstance(rec.get("opened_at"), (int, float))) else round(now_ts, 3)
        matched_sub = False
        if eff_sub_id:
            for s in subs:
                if str(s.get("id") or "") == eff_sub_id:
                    s["proven"] = True
                    if not s.get("last_opened_at") or not already_opened:
                        s["last_opened_at"] = opened_ts
                    matched_sub = True
                    break
            if not matched_sub and not already_opened:
                raise ValueError(f"Subscription '{eff_sub_id}' is no longer enrolled")
            if matched_sub:
                _save_push_subscriptions(subs, state_dir=sd)
        elif sent_subs:
            for s in subs:
                if str(s.get("id") or "") in sent_subs:
                    s["proven"] = True
                    if not s.get("last_opened_at") or not already_opened:
                        s["last_opened_at"] = opened_ts
                    matched_sub = True
            if matched_sub:
                _save_push_subscriptions(subs, state_dir=sd)

        rec["state"] = "opened"
        rec["opened_at"] = opened_ts
        tests[tid] = rec
        proof["tests"] = tests
        proof["last_test"] = rec
        proof["proven"] = any(bool(s.get("proven")) for s in subs)
        proof["last_opened_at"] = opened_ts
        proof["last_opened_test_id"] = tid
        write_json_atomic(_proof_path(sd), proof, mode=0o600)
    if not already_opened:
        _append_push_audit(sd, "test_alert_opened", test_id=tid, subscription_id=eff_sub_id or None)
    return {
        "ok": True,
        "test_id": tid,
        "subscription_id": eff_sub_id or None,
        "sub_id": eff_sub_id or None,
        "proven": bool(proof["proven"]),
        "opened_at": rec["opened_at"],
        "already_opened": already_opened,
    }


# ---------------------------------------------------------------------------
# HTTP Push Delivery (RFC 8030)
# ---------------------------------------------------------------------------


def _default_http_post(url: str, body: bytes, headers: dict[str, str], timeout_sec: float = 10.0) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            return int(resp.status), ""
    except urllib.error.HTTPError as exc:
        return int(exc.code), str(exc.reason or "")
    except Exception as exc:
        return 0, str(exc)


_ASYNC_PUSH_LOCAL = threading.local()
_ASYNC_PUSH_LOCK = threading.Lock()
_ASYNC_PUSH_QUEUE: queue.Queue[tuple[dict[str, Any], dict[str, Any]]] | None = None
_ASYNC_PUSH_THREAD: threading.Thread | None = None
_ASYNC_PUSH_MAX_QUEUE = 64


def _async_push_worker_loop(q: queue.Queue[tuple[dict[str, Any], dict[str, Any]]]) -> None:
    while True:
        payload, kwargs = q.get()
        try:
            send_webpush_notification(payload, **kwargs)
        except Exception:
            pass
        finally:
            q.task_done()


def _ensure_async_push_worker() -> queue.Queue[tuple[dict[str, Any], dict[str, Any]]]:
    global _ASYNC_PUSH_QUEUE, _ASYNC_PUSH_THREAD
    with _ASYNC_PUSH_LOCK:
        if _ASYNC_PUSH_QUEUE is None:
            _ASYNC_PUSH_QUEUE = queue.Queue(maxsize=_ASYNC_PUSH_MAX_QUEUE)
        if _ASYNC_PUSH_THREAD is None or not _ASYNC_PUSH_THREAD.is_alive():
            _ASYNC_PUSH_THREAD = threading.Thread(
                target=_async_push_worker_loop,
                args=(_ASYNC_PUSH_QUEUE,),
                name="fleet-webpush-worker",
                daemon=True,
            )
            _ASYNC_PUSH_THREAD.start()
        return _ASYNC_PUSH_QUEUE


@contextlib.contextmanager
def nonblocking_alert_delivery() -> Iterator[None]:
    """Defer fire-and-forget `send_webpush_notification` calls in this thread to a background worker thread.

    Used inside `state_worker.py` so Deck state builds and pin/orphan sweeps are NEVER held up by
    Vault signing, launchd throttling, or push-service HTTP timeouts.
    """
    prev = bool(getattr(_ASYNC_PUSH_LOCAL, "enabled", False))
    _ASYNC_PUSH_LOCAL.enabled = True
    try:
        yield
    finally:
        _ASYNC_PUSH_LOCAL.enabled = prev


def send_webpush_notification(
    payload: dict[str, Any],
    *,
    topic: str | None = None,
    ttl_sec: int = DEFAULT_WEBPUSH_TTL_SEC,
    urgency: str = "high",
    sub_id: str | None = None,
    per_sub_payload_fn: Callable[[str], dict[str, Any]] | None = None,
    on_sub_accepted: Callable[[str], None] | None = None,
    state_dir: Path | str | None = None,
    vault_bin: str | None = None,
    jwt_signer: Callable[[str, str, int], str] | None = None,
    http_post_fn: Callable[[str, bytes, dict[str, str], float], tuple[int, str]] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Encrypt & deliver a Web Push notification to enrolled subscription(s) via cached/Vault VAPID signing."""
    if (
        getattr(_ASYNC_PUSH_LOCAL, "enabled", False)
        and per_sub_payload_fn is None
        and on_sub_accepted is None
    ):
        q = _ensure_async_push_worker()
        item = (
            dict(payload),
            {
                "topic": topic,
                "ttl_sec": ttl_sec,
                "urgency": urgency,
                "sub_id": sub_id,
                "state_dir": _resolve_state_dir(state_dir),
                "vault_bin": vault_bin,
                "jwt_signer": jwt_signer,
                "http_post_fn": http_post_fn,
                "now": now,
            },
        )
        try:
            q.put_nowait(item)
        except queue.Full:
            try:
                q.get_nowait()
                q.task_done()
            except queue.Empty:
                pass
            try:
                q.put_nowait(item)
            except queue.Full:
                return {
                    "ok": False,
                    "queued": False,
                    "reason": "push_queue_full",
                    "sent": 0,
                    "failed": 0,
                    "pruned": 0,
                    "sent_sub_ids": [],
                }
        return {
            "ok": True,
            "queued": True,
            "sent": 0,
            "failed": 0,
            "pruned": 0,
            "sent_sub_ids": [],
        }

    sd = _resolve_state_dir(state_dir)
    pub = load_vapid_public_config(state_dir=sd)
    if not pub:
        _append_push_audit(sd, "webpush_skipped_unconfigured")
        return {
            "ok": False,
            "reason": "not_configured",
            "error_code": "vault",
            "error": "Web Push VAPID key is not configured",
            "sent": 0,
            "failed": 0,
            "pruned": 0,
            "sent_sub_ids": [],
        }
    subs = load_push_subscriptions(state_dir=sd)
    if sub_id is not None and str(sub_id).strip():
        subs = [s for s in subs if str(s.get("id") or "") == str(sub_id).strip()]
    if not subs:
        return {
            "ok": False,
            "reason": "no_subscriptions",
            "error_code": "gone",
            "error": "Push subscription not found",
            "sent": 0,
            "failed": 0,
            "pruned": 0,
            "sent_sub_ids": [],
        }

    now_ts = time.time() if now is None else float(now)
    post_fn = http_post_fn or _default_http_post
    pub_b64u = pub["public_key"]
    subject = pub["subject"]
    key_storage = str(pub.get("key_storage") or "vault")
    vault_key = pub["vault_key"]

    sent = 0
    failed = 0
    sent_sub_ids: list[str] = []
    pruned_ids: list[str] = []
    first_err_code: str | None = None
    first_err_msg: str | None = None
    vault_signer_failed = False

    for sub in subs:
        cur_sid = str(sub.get("id") or "")
        endpoint = str(sub.get("endpoint") or "")
        ep_host = urllib.parse.urlsplit(endpoint).hostname or ""
        try:
            aud = extract_push_audience(endpoint)
            if key_storage == "vault" and jwt_signer is None and vault_signer_failed:
                tok = _read_valid_cached_jwt(sd, aud=aud, sub=subject, public_key=pub_b64u, now_ts=now_ts)
                if tok is None:
                    raise RuntimeError("Vault signer LaunchAgent unavailable for this alert")
            else:
                try:
                    tok = get_cached_or_sign_vapid_jwt(
                        aud=aud,
                        sub=subject,
                        public_key=pub_b64u,
                        key_storage=key_storage,
                        vault_key=vault_key,
                        state_dir=sd,
                        vault_bin=vault_bin,
                        jwt_signer=jwt_signer,
                        now=now_ts,
                    )
                except Exception:
                    if key_storage == "vault" and jwt_signer is None:
                        vault_signer_failed = True
                    raise
            sub_payload = per_sub_payload_fn(cur_sid) if per_sub_payload_fn is not None else payload
            payload_bytes = json.dumps(sub_payload, separators=(",", ":")).encode("utf-8")
            if len(payload_bytes) > MAX_WEBPUSH_PAYLOAD_BYTES:
                raise ValueError(f"Web Push JSON payload exceeds {MAX_WEBPUSH_PAYLOAD_BYTES} bytes")
            keys = sub.get("keys") or {}
            ua_pub = b64url_decode(str(keys.get("p256dh") or ""))
            auth_b = b64url_decode(str(keys.get("auth") or ""))
            enc_body = encrypt_webpush_payload(
                payload_bytes,
                ua_public_bytes=ua_pub,
                auth_secret_bytes=auth_b,
            )
            req_headers = {
                "Authorization": vapid_authorization_header(tok, pub_b64u),
                "Content-Type": "application/octet-stream",
                "Content-Encoding": "aes128gcm",
                "TTL": str(max(0, int(ttl_sec))),
                "Urgency": str(urgency or "high"),
            }
            if topic:
                req_headers["Topic"] = str(topic)[:32]
            status_code, err_txt = post_fn(endpoint, enc_body, req_headers, 10.0)
            if status_code in (200, 201, 202):
                sent += 1
                sent_sub_ids.append(cur_sid)
                _append_push_audit(sd, "webpush_sent", sub_id=cur_sid, endpoint_host=ep_host, status=status_code)
                if on_sub_accepted is not None:
                    try:
                        on_sub_accepted(cur_sid)
                    except Exception:
                        pass
            elif status_code in (404, 410):
                pruned_ids.append(cur_sid)
                failed += 1
                ec, em = _classify_push_error(status_code, err_txt)
                if first_err_code is None:
                    first_err_code, first_err_msg = ec, em
                _append_push_audit(sd, "webpush_pruned", sub_id=cur_sid, endpoint_host=ep_host, status=status_code)
            else:
                failed += 1
                ec, em = _classify_push_error(status_code, err_txt)
                if first_err_code is None:
                    first_err_code, first_err_msg = ec, em
                _append_push_audit(sd, "webpush_failed", sub_id=cur_sid, endpoint_host=ep_host, status=status_code, error_code=ec)
        except Exception as exc:
            failed += 1
            ec, em = _classify_push_error(0, str(exc))
            if first_err_code is None:
                first_err_code, first_err_msg = ec, em
            _append_push_audit(sd, "webpush_error", sub_id=cur_sid, endpoint_host=ep_host, error_code=ec, error=type(exc).__name__)

    for pid in pruned_ids:
        remove_push_subscription(sub_id=pid, state_dir=sd)

    all_ok = sent > 0 and failed == 0
    return {
        "ok": all_ok if sub_id else (sent > 0),
        "all_ok": all_ok,
        "sent": sent,
        "failed": failed,
        "pruned": len(pruned_ids),
        "sent_sub_ids": sent_sub_ids,
        "error_code": first_err_code if failed > 0 else None,
        "error": first_err_msg if failed > 0 else None,
    }


def deliver_scheduled_test_alert(
    test_id: str,
    *,
    state_dir: Path | str | None = None,
    vault_bin: str | None = None,
    jwt_signer: Callable[[str, str, int], str] | None = None,
    http_post_fn: Callable[[str, bytes, dict[str, str], float], tuple[int, str]] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Deliver a scheduled test alert; records `sent` per accepted subscription IMMEDIATELY so a quick tap works."""
    sd = _resolve_state_dir(state_dir)
    now_ts = time.time() if now is None else float(now)

    with state_lock("webpush"):
        proof_init = _load_proof_unlocked(sd)
        rec_init = (proof_init.get("tests") or {}).get(test_id)
        target_sub_id = str((rec_init or {}).get("subscription_id") or (rec_init or {}).get("sub_id") or "").strip() or None

    def _payload_for_sub(sid: str) -> dict[str, Any]:
        return {
            "id": test_id,
            "kind": "test_alert",
            "test_id": test_id,
            "sub_id": sid,
            "title": "Fleet Deck test alert",
            "body": "Tap to confirm alerts reach your phone while Fleet Deck is closed.",
            "tab": "settings",
            "ts": int(now_ts),
        }

    def _mark_accepted(accepted_sid: str) -> None:
        # Record `sent` IMMEDIATELY as each subscription accepts so an instant tap never hits 400!
        with state_lock("webpush"):
            proof = _load_proof_unlocked(sd)
            tests = proof.get("tests") or {}
            rec = tests.get(test_id) if isinstance(tests.get(test_id), dict) else {"id": test_id}
            sent_list = list(rec.get("sent_sub_ids") or [])
            if accepted_sid and accepted_sid not in sent_list:
                sent_list.append(accepted_sid)
            rec["sent_sub_ids"] = sent_list
            if rec.get("state") != "opened":
                rec["state"] = "sent"
            if not rec.get("sent_at"):
                rec["sent_at"] = round(now_ts, 3)
            tests[test_id] = rec
            proof["tests"] = tests
            if isinstance(proof.get("last_test"), dict) and proof["last_test"].get("id") == test_id:
                proof["last_test"] = rec
            write_json_atomic(_proof_path(sd), proof, mode=0o600)

    res = send_webpush_notification(
        _payload_for_sub(target_sub_id or ""),
        topic="fleet-test-alert",
        ttl_sec=600,
        urgency="high",
        sub_id=target_sub_id,
        per_sub_payload_fn=_payload_for_sub,
        on_sub_accepted=_mark_accepted,
        state_dir=sd,
        vault_bin=vault_bin,
        jwt_signer=jwt_signer,
        http_post_fn=http_post_fn,
        now=now_ts,
    )
    with state_lock("webpush"):
        proof = _load_proof_unlocked(sd)
        tests = proof.get("tests") or {}
        rec = tests.get(test_id) if isinstance(tests.get(test_id), dict) else {"id": test_id}
        sent_list = list(rec.get("sent_sub_ids") or [])
        for sid in res.get("sent_sub_ids") or []:
            if sid not in sent_list:
                sent_list.append(sid)
        rec["sent_sub_ids"] = sent_list
        # A test targeting a device (or all devices) counts as cleanly sent ONLY if all targeted devices accepted!
        if res.get("all_ok"):
            if rec.get("state") != "opened":
                rec["state"] = "sent"
            rec["sent_at"] = rec.get("sent_at") or round(now_ts, 3)
            rec["error_code"] = None
            rec["error"] = None
        else:
            if rec.get("state") != "opened":
                rec["state"] = "failed"
            rec["error_code"] = res.get("error_code") or "unreachable"
            rec["error"] = res.get("error") or "Push delivery failed"
        tests[test_id] = rec
        proof["tests"] = tests
        if isinstance(proof.get("last_test"), dict) and proof["last_test"].get("id") == test_id:
            proof["last_test"] = rec
        write_json_atomic(_proof_path(sd), proof, mode=0o600)
    return {
        **res,
        "test_id": test_id,
        "subscription_id": target_sub_id,
        "sub_id": target_sub_id,
        "state": rec.get("state"),
        "error_code": rec.get("error_code"),
        "error": rec.get("error"),
    }


# ---------------------------------------------------------------------------
# Ephemeral Vault-injected CLI signer (`python3 -P -m fleetd.webpush sign-jwt | mint-cache`)
# ---------------------------------------------------------------------------


def _cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m fleetd.webpush")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_sign = sub.add_parser("sign-jwt", help="Sign one RFC 8292 VAPID JWT using FLEET_VAPID_PRIVATE_KEY from env")
    p_sign.add_argument("--aud", required=True)
    p_sign.add_argument("--sub", required=True)
    p_sign.add_argument("--exp", type=int, required=True)
    p_mint = sub.add_parser("mint-cache", help="Mint 12 h VAPID JWTs for all push origins into webpush-jwt-cache.json")
    p_mint.add_argument("--state-dir", default=None)
    p_mint.add_argument("--ttl", type=int, default=VAPID_JWT_TTL_SEC)
    args = parser.parse_args(argv)

    if args.cmd == "sign-jwt":
        raw_priv = os.environ.pop(VAULT_VAPID_ENV_VAR, "")
        if not raw_priv:
            sys.stderr.write(f"Missing {VAULT_VAPID_ENV_VAR} in environment\n")
            return 2
        try:
            priv_bytes = parse_vapid_private_key(raw_priv)
            tok = build_vapid_jwt(aud=args.aud, sub=args.sub, exp=args.exp, private_key_bytes=priv_bytes)
        except Exception as exc:
            sys.stderr.write(f"VAPID sign failed: {exc}\n")
            return 1
        sys.stdout.write(tok + "\n")
        return 0
    if args.cmd == "mint-cache":
        try:
            res = mint_vapid_jwt_cache_from_env(state_dir=args.state_dir, ttl_sec=args.ttl)
        except Exception as exc:
            sys.stderr.write(f"VAPID cache mint failed: {exc}\n")
            return 1
        sys.stdout.write(json.dumps(res) + "\n")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli_main())
