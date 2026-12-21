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
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

from .config import REPO_ROOT, ensure_dirs, get_state_dir, read_json, state_lock, write_json_atomic
from .webauthn import b64url_decode, b64url_encode

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VAULT_VAPID_KEY_NAME = "fleet/VAPID_PRIVATE_KEY"
VAULT_VAPID_ENV_VAR = "FLEET_VAPID_PRIVATE_KEY"
VAULT_VAPID_SERVICE_NAME = "fleet-webpush"
VAULT_VAPID_LAUNCHD_LABEL = "com.imaginativeprompting.fleet-vapid-signer"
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


def _find_vault_bin(vault_bin: str | None = None) -> str | None:
    if vault_bin:
        return vault_bin if Path(vault_bin).is_file() else shutil.which(vault_bin)
    if os.environ.get("FLEET_ISOLATED") == "1":
        return None
    for cand in ("/opt/homebrew/bin/vault", "/usr/local/bin/vault", str(Path.home() / ".local" / "bin" / "vault")):
        if Path(cand).is_file():
            return cand
    return shutil.which("vault")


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


def setup_vapid_in_vault(
    *,
    subject: str | None = None,
    vault_key: str = VAULT_VAPID_KEY_NAME,
    state_dir: Path | str | None = None,
    vault_bin: str | None = None,
    register_service: bool = True,
) -> dict[str, Any]:
    """Generate a P-256 VAPID keypair, store the private key ONLY in Vault, and write ONLY public metadata to Fleet state."""
    sd = _resolve_state_dir(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    vbin = _find_vault_bin(vault_bin)
    if not vbin:
        raise RuntimeError("Vault CLI not found; install Vault before running `fleet push setup`.")
    clean_sub = str(subject or "").strip() if subject is not None else resolve_default_vapid_subject()
    if not (clean_sub.startswith("mailto:") or clean_sub.startswith("https://")):
        raise ValueError("VAPID subject must start with 'mailto:' or 'https://'")

    priv_bytes, pub_bytes = generate_p256_keypair()
    priv_b64u = b64url_encode(priv_bytes)
    pub_b64u = b64url_encode(pub_bytes)

    # Store private key exclusively in Vault via stdin (never touches disk or argv)
    r_add = subprocess.run(
        [
            vbin,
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
        timeout=30.0,
    )
    if r_add.returncode != 0:
        raise RuntimeError(f"Vault refused to store VAPID private key (rc={r_add.returncode}): {(r_add.stderr or r_add.stdout).strip()[:200]}")

    service_registered = False
    service_note = ""
    if register_service:
        r_svc = subprocess.run(
            [vbin, "service", "add", VAULT_VAPID_SERVICE_NAME, "--label", VAULT_VAPID_LAUNCHD_LABEL],
            capture_output=True,
            text=True,
            timeout=30.0,
        )
        service_registered = r_svc.returncode == 0
        if not service_registered:
            service_note = (r_svc.stderr or r_svc.stdout).strip()[:200]

    pub_doc = {
        "version": 1,
        "public_key": pub_b64u,
        "subject": clean_sub,
        "key_storage": "vault",
        "vault_key": vault_key,
        "created_at": round(time.time(), 3),
    }
    with state_lock("webpush"):
        write_json_atomic(_public_config_path(sd), pub_doc, mode=0o600)
        try:
            _private_key_path(sd).unlink(missing_ok=True)
        except OSError:
            pass
    _append_push_audit(sd, "vapid_setup_completed", vault_key=vault_key, service_registered=service_registered)
    return {
        "ok": True,
        "public_key": pub_b64u,
        "subject": clean_sub,
        "vault_key": vault_key,
        "service_registered": service_registered,
        "service_note": service_note,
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
        r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout_sec)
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
    ttl_sec: int = VAPID_JWT_TTL_SEC,
    now: float | None = None,
) -> str:
    """Return a cached per-origin VAPID JWT (<=12 h life) or sign a fresh one via state-file or Vault.

    Logs ONLY `"signed for <origin host>"` when a new JWT is minted — never logs the JWT or key.
    """
    sd = _resolve_state_dir(state_dir)
    now_ts = time.time() if now is None else float(now)
    raw_cache = read_json(_jwt_cache_path(sd), {})
    if isinstance(raw_cache, dict) and str(raw_cache.get("public_key") or "") == public_key:
        entry = (raw_cache.get("origins") or {}).get(aud)
        if isinstance(entry, dict):
            tok = str(entry.get("jwt") or "")
            exp = float(entry.get("exp") or 0.0)
            c_sub = str(entry.get("sub") or "")
            if tok.count(".") == 2 and c_sub == sub and (exp - now_ts) >= VAPID_JWT_MIN_REMAINING_SEC:
                return tok

    eff_ttl = max(300, min(24 * 3600, int(ttl_sec)))
    exp_ts = int(now_ts) + eff_ttl
    if jwt_signer is not None:
        tok = jwt_signer(aud, sub, exp_ts)
    elif str(key_storage or "vault").strip().lower() == "state_file":
        tok = _sign_vapid_jwt_from_state_file(
            aud=aud,
            sub=sub,
            exp=exp_ts,
            expected_public_key=public_key,
            state_dir=sd,
        )
    else:
        tok = sign_vapid_jwt_via_vault(
            aud=aud,
            sub=sub,
            exp=exp_ts,
            vault_key=vault_key,
            vault_bin=vault_bin,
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
    if not configured:
        summary = "not configured"
    else:
        noun = "device" if total_subs == 1 else "devices"
        summary = f"proven on {proven_count} of {total_subs} {noun}"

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
        raise ValueError("Web Push VAPID key is not configured (run `fleet push setup` on the Mac)")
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

    for sub in subs:
        cur_sid = str(sub.get("id") or "")
        endpoint = str(sub.get("endpoint") or "")
        ep_host = urllib.parse.urlsplit(endpoint).hostname or ""
        try:
            aud = extract_push_audience(endpoint)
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
