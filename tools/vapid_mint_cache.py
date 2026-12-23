#!/usr/bin/env python3
"""Self-contained Vault background signer for unattended Web Push VAPID JWT caching.

Zero repository imports (pure Python 3.11+ standard library only) so Vault's file pinning of
the LaunchAgent plist, Python binary, and this single script covers 100% of the signing code.

By default `fleetd` signs in-process from `<FLEET_STATE_DIR>/webpush-vapid-private.json` (0600).
Once `fleet push setup` migrates the key into Vault, LaunchAgent
`com.imaginativeprompting.fleet-vapid-signer` invokes this script with absolute paths:
    /Applications/Vault.app/Contents/Helpers/vault run \
        -k fleet/VAPID_PRIVATE_KEY=FLEET_VAPID_PRIVATE_KEY -- \
        /opt/homebrew/bin/python3 -P /path/to/tools/vapid_mint_cache.py \
        --state-dir /path/to/.ip-fleet

Once approved via `vault service add fleet-webpush --label com.imaginativeprompting.fleet-vapid-signer`,
Vault pins the plist, Python executable, and this script's SHA-256 and runs it every 6 hours
unattended, keeping 12-hour RFC 8292 ES256 VAPID JWTs warm per push-service origin in
`<FLEET_STATE_DIR>/webpush-jwt-cache.json` (0600) while the Vault-held private scalar never
enters `fleetd` memory or `<FLEET_STATE_DIR>/`.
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
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterator

VAULT_VAPID_ENV_VAR = "FLEET_VAPID_PRIVATE_KEY"
DEFAULT_VAPID_SUBJECT = "mailto:alerts@example.com"
VAPID_JWT_TTL_SEC = 12 * 3600
DEFAULT_PUSH_ORIGINS: tuple[str, ...] = (
    "https://web.push.apple.com",
    "https://fcm.googleapis.com",
    "https://updates.push.services.mozilla.com",
)

# NIST P-256 (secp256r1 / prime256v1) curve parameters
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_G: tuple[int, int] = (_P256_GX, _P256_GY)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    s = str(raw or "").strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def _p256_is_on_curve(pt: tuple[int, int] | None) -> bool:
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


def _p256_public_from_private(priv_bytes: bytes) -> bytes:
    if len(priv_bytes) != 32:
        raise ValueError("P-256 private scalar must be 32 bytes")
    d = int.from_bytes(priv_bytes, "big")
    if not (1 <= d < _P256_N):
        raise ValueError("P-256 private scalar out of range [1, n-1]")
    pt = _p256_scalar_mult(d, _P256_G)
    if pt is None or not _p256_is_on_curve(pt):
        raise ValueError("Failed to derive P-256 public key")
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def _rfc6979_k(priv_int: int, h1: bytes) -> int:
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


def _ecdsa_p256_sign(priv_bytes: bytes, message: bytes) -> bytes:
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
    if s > _P256_N // 2:
        s = _P256_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _parse_vapid_private_key(raw_text: str) -> bytes:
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
    raw = _b64url_decode(s)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte P-256 private key, got {len(raw)} bytes")
    return raw


def _extract_push_audience(endpoint: str) -> str:
    parsed = urllib.parse.urlsplit(str(endpoint or "").strip())
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("Invalid push subscription endpoint URL")
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    if parsed.port and not (
        (parsed.scheme == "https" and parsed.port == 443)
        or (parsed.scheme == "http" and parsed.port == 80)
    ):
        return f"{parsed.scheme}://{host}:{parsed.port}"
    return f"{parsed.scheme}://{host}"


def _build_vapid_jwt(*, aud: str, sub: str, exp: int, private_key_bytes: bytes) -> str:
    clean_aud = str(aud or "").strip()
    clean_sub = str(sub or "").strip()
    if not clean_aud or not clean_sub:
        raise ValueError("VAPID JWT requires non-empty aud and sub")
    if not (clean_sub.startswith("mailto:") or clean_sub.startswith("https://")):
        raise ValueError("VAPID subject must start with 'mailto:' or 'https://'")
    hdr_b64 = _b64url_encode(
        json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode("utf-8")
    )
    pay_b64 = _b64url_encode(
        json.dumps({"aud": clean_aud, "exp": int(exp), "sub": clean_sub}, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
    sig64 = _ecdsa_p256_sign(private_key_bytes, signing_input)
    return f"{hdr_b64}.{pay_b64}.{_b64url_encode(sig64)}"


def _resolve_state_dir(state_dir: str | None) -> Path:
    if state_dir and str(state_dir).strip():
        return Path(str(state_dir).strip()).expanduser()
    env_dir = (os.environ.get("FLEET_STATE_DIR") or "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".ip-fleet"


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json_atomic(path: Path, data: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


@contextlib.contextmanager
def _webpush_lock(state_dir: Path) -> Iterator[None]:
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = state_dir / ".webpush.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _append_signed_audit(state_dir: Path, host: str) -> None:
    logs_dir = state_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    audit_path = logs_dir / "webpush-audit.jsonl"
    rec = {
        "ts": round(time.time(), 3),
        "event": "webpush_vapid_signed",
        "detail": f"signed for {host}",
        "origin_host": host,
    }
    line = json.dumps(rec, separators=(",", ":")) + "\n"
    try:
        fd = os.open(str(audit_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(audit_path, 0o600)
    except OSError:
        pass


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


def _refresh_signer_pins_unlocked(state_dir: Path, *, now_ts: float) -> None:
    """Refresh recorded pin hashes after a successful Vault-approved sign, and clear stale error status."""
    pins_path = state_dir / "webpush-signer-pins.json"
    pins_doc = _read_json(pins_path, None)
    if isinstance(pins_doc, dict) and isinstance(pins_doc.get("files"), dict):
        updated_files: dict[str, Any] = {}
        changed = False
        for role_key, info in pins_doc["files"].items():
            if not isinstance(info, dict):
                updated_files[role_key] = info
                continue
            p_str = str(info.get("path") or "")
            cur_sha = _sha256_file(p_str) if p_str else None
            if cur_sha and cur_sha != info.get("sha256"):
                updated_files[role_key] = {"path": p_str, "sha256": cur_sha}
                changed = True
            else:
                updated_files[role_key] = dict(info)
        if changed:
            pins_doc["files"] = updated_files
            pins_doc["recorded_at"] = round(now_ts, 3)
            try:
                _write_json_atomic(pins_path, pins_doc, mode=0o600)
            except OSError:
                pass
    try:
        (state_dir / "webpush-signer-status.json").unlink(missing_ok=True)
    except OSError:
        pass


def mint_cache(
    *,
    state_dir: str | None = None,
    ttl_sec: int = VAPID_JWT_TTL_SEC,
    now: float | None = None,
) -> dict[str, Any]:
    """Mint 12 h VAPID JWTs for all push origins using `FLEET_VAPID_PRIVATE_KEY` from env."""
    raw_priv = os.environ.pop(VAULT_VAPID_ENV_VAR, "")
    if not raw_priv:
        raise RuntimeError(f"Missing {VAULT_VAPID_ENV_VAR} in environment")
    priv_bytes = b""
    try:
        priv_bytes = _parse_vapid_private_key(raw_priv)
        raw_priv = ""
        pub_b64u = _b64url_encode(_p256_public_from_private(priv_bytes))

        sd = _resolve_state_dir(state_dir)
        sd.mkdir(parents=True, exist_ok=True)
        pub_cfg = _read_json(sd / "webpush-public.json", {})
        subject = (
            str(pub_cfg.get("subject") or "").strip()
            if isinstance(pub_cfg, dict)
            else ""
        )
        if not (subject.startswith("mailto:") or subject.startswith("https://")):
            subject = DEFAULT_VAPID_SUBJECT

        now_ts = time.time() if now is None else float(now)
        eff_ttl = max(300, min(24 * 3600, int(ttl_sec)))
        exp_ts = int(now_ts) + eff_ttl

        origins: set[str] = set(DEFAULT_PUSH_ORIGINS)
        subs_doc = _read_json(sd / "push-subscriptions.json", [])
        subs = subs_doc if isinstance(subs_doc, list) else (
            subs_doc.get("subscriptions", []) if isinstance(subs_doc, dict) else []
        )
        for sub in subs:
            if not isinstance(sub, dict):
                continue
            try:
                origins.add(_extract_push_audience(str(sub.get("endpoint") or "")))
            except ValueError:
                pass

        minted: dict[str, dict[str, Any]] = {}
        signed_hosts: list[str] = []
        for aud in sorted(origins):
            tok = _build_vapid_jwt(aud=aud, sub=subject, exp=exp_ts, private_key_bytes=priv_bytes)
            minted[aud] = {"jwt": tok, "exp": exp_ts, "sub": subject, "signed_at": round(now_ts, 3)}
            host = urllib.parse.urlsplit(aud).hostname or aud
            signed_hosts.append(host)
            _append_signed_audit(sd, host)

        cache_doc = {
            "version": 1,
            "public_key": pub_b64u,
            "origins": minted,
            "updated_at": round(now_ts, 3),
        }
        with _webpush_lock(sd):
            _write_json_atomic(sd / "webpush-jwt-cache.json", cache_doc, mode=0o600)
            _refresh_signer_pins_unlocked(sd, now_ts=now_ts)

        return {
            "ok": True,
            "origins_count": len(minted),
            "signed_hosts": signed_hosts,
            "signed_at": round(now_ts, 3),
            "exp": exp_ts,
        }
    finally:
        raw_priv = ""
        priv_bytes = b""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vapid_mint_cache.py",
        description="Mint 12 h RFC 8292 VAPID JWTs into webpush-jwt-cache.json using FLEET_VAPID_PRIVATE_KEY.",
    )
    parser.add_argument("--state-dir", default=None)
    parser.add_argument("--ttl", type=int, default=VAPID_JWT_TTL_SEC)
    args = parser.parse_args(argv)
    try:
        res = mint_cache(state_dir=args.state_dir, ttl_sec=args.ttl)
    except Exception as exc:
        sys.stderr.write(f"VAPID cache mint failed: {exc}\n")
        return 1
    sys.stdout.write(json.dumps(res) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
