"""Resumable chunked multi-GB file uploads over Tailscale HTTPS (byte-exact, SHA-256 verified, disk-guarded)."""
from __future__ import annotations

import datetime
import hashlib
import os
import re
import shutil
import time
import uuid
from pathlib import Path
from typing import Any

from .config import get_state_dir, load_settings, read_json, write_json_atomic
from .messaging import send_message

CHUNK_SIZE = 4 * 1024 * 1024          # 4 MiB chunks (resilient on outdoor LTE/5G, fast on Wi-Fi)
MAX_CHUNK_BYTES = 16 * 1024 * 1024    # 16 MiB hard per-request cap
DEFAULT_MIN_FREE_GB = 10.0            # Keep >= 10 GiB free on the Mac SSD

DEFAULT_DEST_SPECS: list[dict[str, str]] = [
    {
        "id": "inbox",
        "label": "General Inbox",
        "rel_root": "inbox",
        "hint": "uploads/inbox/<date>/",
    },
]
DEST_SPECS: list[dict[str, str]] = list(DEFAULT_DEST_SPECS)
DEST_BY_ID: dict[str, dict[str, str]] = {d["id"]: d for d in DEST_SPECS}


def load_upload_destinations() -> list[dict[str, str]]:
    """Return configured upload destinations (defaults to generic 'inbox'; extensible via settings.json['upload_destinations'])."""
    extra = load_settings().get("upload_destinations")
    if isinstance(extra, list) and extra:
        specs: list[dict[str, str]] = []
        seen: set[str] = set()
        for item in extra:
            if not isinstance(item, dict):
                continue
            did = _sanitize_segment(str(item.get("id") or ""))
            rel = str(item.get("rel_root") or did).strip().lstrip("/")
            if not did or not rel or ".." in Path(rel).parts or did in seen:
                continue
            specs.append(
                {
                    "id": did,
                    "label": str(item.get("label") or did).strip() or did,
                    "rel_root": rel,
                    "hint": str(item.get("hint") or f"uploads/{rel}/<date>/").strip(),
                }
            )
            seen.add(did)
        if specs:
            return specs
    return [dict(d) for d in DEFAULT_DEST_SPECS]


def default_upload_destination() -> str:
    """Return configured default upload destination id (defaults to 'inbox')."""
    dests = load_upload_destinations()
    valid_ids = {d["id"] for d in dests}
    cfg_def = str(load_settings().get("default_upload_destination") or "").strip()
    if cfg_def and cfg_def in valid_ids:
        return cfg_def
    return dests[0]["id"] if dests else "inbox"


def _upload_display_prefix() -> str:
    pref = str(load_settings().get("upload_display_prefix") or "uploads").strip().strip("/")
    return pref or "uploads"


class InsufficientDiskError(RuntimeError):
    """Raised when Mac SSD free space would fall below safety reserve."""


def _repo_root() -> Path:
    override = os.environ.get("FLEET_UPLOAD_ROOT")
    if override:
        return Path(override).expanduser().resolve()
    cfg_root = str(load_settings().get("upload_root") or "").strip()
    if cfg_root:
        return Path(cfg_root).expanduser().resolve()
    root = get_state_dir() / "uploads-files"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def _uploads_state_dir() -> Path:
    d = get_state_dir() / "uploads"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _min_free_reserve_bytes() -> int:
    raw = os.environ.get("FLEET_UPLOAD_MIN_FREE_GB")
    if raw is not None:
        try:
            return max(0, int(float(raw) * (1024 ** 3)))
        except ValueError:
            pass
    return int(DEFAULT_MIN_FREE_GB * (1024 ** 3))


def _sanitize_filename(name: str) -> str:
    raw = os.path.basename(str(name or "").replace("\\", "/")).strip()
    raw = re.sub(r"[\x00-\x1f\x7f]", "", raw)
    raw = raw.lstrip(".")
    if not raw or raw in (".", ".."):
        raw = f"capture-{int(time.time())}.bin"
    if len(raw) > 180:
        stem, ext = os.path.splitext(raw)
        raw = stem[:160] + ext[:20]
    return raw


def _sanitize_segment(seg: str, *, max_len: int = 48) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(seg or "").strip()).strip(".-_")
    return cleaned[:max_len]


def _today_str(date_str: str | None = None) -> str:
    if date_str:
        m = re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(date_str).strip())
        if m:
            return m.group(0)
    return datetime.datetime.now().strftime("%Y-%m-%d")


def _resolve_dest_dir(dest_id: str, date_str: str | None = None, subfolder: str = "") -> tuple[dict[str, str], Path, str]:
    dests = {d["id"]: d for d in load_upload_destinations()}
    spec = dests.get((dest_id or "").strip())
    if not spec:
        raise ValueError(f"Unknown destination: {dest_id!r}")
    root = _repo_root()
    day = _today_str(date_str)
    sub = _sanitize_segment(subfolder)
    rel = Path(spec["rel_root"]) / day
    if sub:
        rel = rel / sub
    dest_dir = (root / rel).resolve()
    if not str(dest_dir).startswith(str(root.resolve())):
        raise ValueError("Resolved upload path escapes upload root")
    display_dir = f"{_upload_display_prefix()}/{rel.as_posix()}/"
    return spec, dest_dir, display_dir


def get_disk_info(dest_id: str | None = None) -> dict[str, Any]:
    eff_dest = (dest_id or "").strip() or default_upload_destination()
    root = _repo_root()
    probe = root if root.exists() else Path.home()
    usage = shutil.disk_usage(probe)
    reserve = _min_free_reserve_bytes()
    avail_for_uploads = max(0, usage.free - reserve)
    return {
        "destination": eff_dest,
        "free_bytes": usage.free,
        "total_bytes": usage.total,
        "free_gb": round(usage.free / (1024 ** 3), 2),
        "total_gb": round(usage.total / (1024 ** 3), 2),
        "reserve_bytes": reserve,
        "reserve_gb": round(reserve / (1024 ** 3), 2),
        "available_upload_bytes": avail_for_uploads,
        "available_upload_gb": round(avail_for_uploads / (1024 ** 3), 2),
    }


def _check_disk_space(bytes_needed: int) -> dict[str, Any]:
    disk = get_disk_info()
    needed = max(0, int(bytes_needed))
    if disk["free_bytes"] < needed + disk["reserve_bytes"]:
        need_gb = needed / (1024 ** 3)
        raise InsufficientDiskError(
            f"Not enough free disk space on Mac: {disk['free_gb']:.1f} GB free, "
            f"need {need_gb:.2f} GB plus {disk['reserve_gb']:.0f} GB safety reserve"
        )
    return disk


def _state_path(upload_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", str(upload_id or "")):
        raise ValueError("Invalid upload ID")
    return _uploads_state_dir() / f"{upload_id}.json"


def _load_all_states() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    udir = _uploads_state_dir()
    for p in udir.glob("*.json"):
        st = read_json(p)
        if isinstance(st, dict) and st.get("upload_id"):
            out.append(st)
    out.sort(key=lambda r: float(r.get("updated_at") or r.get("created_at") or 0), reverse=True)
    return out


def list_upload_state() -> dict[str, Any]:
    today = _today_str()
    disk = get_disk_info()
    active: list[dict[str, Any]] = []
    recent: list[dict[str, Any]] = []
    for st in _load_all_states():
        status = str(st.get("status") or "uploading")
        if status == "uploading":
            part_p = Path(str(st.get("part_path") or ""))
            if part_p.is_file():
                actual_sz = part_p.stat().st_size
                active.append(
                    {
                        "upload_id": st["upload_id"],
                        "filename": st.get("filename"),
                        "destination": st.get("destination"),
                        "display_dir": st.get("display_dir"),
                        "size": int(st.get("size") or 0),
                        "received_bytes": actual_sz,
                        "updated_at": st.get("updated_at"),
                    }
                )
        elif status == "done" and len(recent) < 20:
            recent.append(
                {
                    "upload_id": st["upload_id"],
                    "filename": st.get("final_filename") or st.get("filename"),
                    "destination": st.get("destination"),
                    "display_path": st.get("display_path"),
                    "size": int(st.get("size") or 0),
                    "sha256": st.get("sha256") or "",
                    "completed_at": st.get("completed_at"),
                }
            )
    disp_pref = _upload_display_prefix()
    dests = [
        {
            **d,
            "today_path": f"{disp_pref}/{d['rel_root']}/{today}/",
        }
        for d in load_upload_destinations()
    ]
    return {
        "ok": True,
        "today": today,
        "chunk_size": CHUNK_SIZE,
        "max_chunk_bytes": MAX_CHUNK_BYTES,
        "default_destination": default_upload_destination(),
        "destinations": dests,
        "disk": disk,
        "active": active,
        "recent": recent,
    }


def get_upload_status(upload_id: str) -> dict[str, Any]:
    sp = _state_path(upload_id)
    st = read_json(sp)
    if not isinstance(st, dict):
        raise FileNotFoundError(f"Upload not found: {upload_id}")
    if st.get("status") == "uploading":
        part_p = Path(str(st.get("part_path") or ""))
        if part_p.is_file():
            st["received_bytes"] = part_p.stat().st_size
    return {"ok": True, "upload": st}


def init_upload(
    *,
    destination: str | None = None,
    filename: str,
    size: int,
    last_modified_ms: int | float | None = None,
    subfolder: str = "",
    date_str: str | None = None,
) -> dict[str, Any]:
    if not isinstance(size, int) or size < 0:
        raise ValueError("size must be a non-negative integer")
    eff_dest = (destination or "").strip() or default_upload_destination()
    safe_name = _sanitize_filename(filename)
    spec, dest_dir, display_dir = _resolve_dest_dir(eff_dest, date_str=date_str, subfolder=subfolder)
    day = _today_str(date_str)
    sub = _sanitize_segment(subfolder)
    lm_norm = int(last_modified_ms) if last_modified_ms is not None else 0
    fp_raw = f"{spec['id']}|{day}|{sub}|{safe_name}|{size}|{lm_norm}".encode("utf-8")
    fingerprint = hashlib.sha256(fp_raw).hexdigest()[:20]

    # Resume existing in-progress upload for the exact same file & destination if present
    for st in _load_all_states():
        if st.get("status") == "uploading" and st.get("fingerprint") == fingerprint:
            part_p = Path(str(st.get("part_path") or ""))
            if part_p.is_file():
                rec = part_p.stat().st_size
                if rec <= size:
                    remaining = max(0, size - rec)
                    disk = _check_disk_space(remaining)
                    st["received_bytes"] = rec
                    st["updated_at"] = time.time()
                    write_json_atomic(_state_path(st["upload_id"]), st, mode=0o600)
                    return {
                        "ok": True,
                        "upload_id": st["upload_id"],
                        "offset": rec,
                        "received_bytes": rec,
                        "size": size,
                        "chunk_size": CHUNK_SIZE,
                        "resumed": True,
                        "filename": safe_name,
                        "destination": spec["id"],
                        "dest_dir": str(dest_dir),
                        "display_dir": display_dir,
                        "disk": disk,
                    }

    disk = _check_disk_space(size)
    dest_dir.mkdir(parents=True, exist_ok=True)
    upload_id = f"up-{uuid.uuid4().hex[:14]}"
    part_path = dest_dir / f".upload-{upload_id}.part"
    part_path.touch()

    now = time.time()
    rec_obj = {
        "upload_id": upload_id,
        "fingerprint": fingerprint,
        "status": "uploading",
        "destination": spec["id"],
        "dest_dir": str(dest_dir),
        "display_dir": display_dir,
        "filename": safe_name,
        "size": size,
        "last_modified_ms": lm_norm,
        "part_path": str(part_path),
        "received_bytes": 0,
        "created_at": now,
        "updated_at": now,
    }
    write_json_atomic(_state_path(upload_id), rec_obj, mode=0o600)
    return {
        "ok": True,
        "upload_id": upload_id,
        "offset": 0,
        "received_bytes": 0,
        "size": size,
        "chunk_size": CHUNK_SIZE,
        "resumed": False,
        "filename": safe_name,
        "destination": spec["id"],
        "dest_dir": str(dest_dir),
        "display_dir": display_dir,
        "disk": disk,
    }


def write_upload_chunk(upload_id: str, offset: int, chunk: bytes) -> dict[str, Any]:
    if offset < 0:
        raise ValueError("offset must be >= 0")
    if len(chunk) > MAX_CHUNK_BYTES:
        raise ValueError(f"Chunk exceeds {MAX_CHUNK_BYTES} bytes")
    sp = _state_path(upload_id)
    st = read_json(sp)
    if not isinstance(st, dict):
        raise FileNotFoundError(f"Upload not found: {upload_id}")
    if st.get("status") != "uploading":
        raise ValueError(f"Upload {upload_id} is not active (status={st.get('status')})")

    part_path = Path(str(st.get("part_path") or ""))
    if not part_path.is_file():
        raise FileNotFoundError("Upload .part file missing; please restart upload")

    actual_size = part_path.stat().st_size
    expected_total = int(st.get("size") or 0)
    if offset != actual_size:
        return {
            "ok": False,
            "conflict": True,
            "expected_offset": actual_size,
            "error": f"Offset mismatch: server has {actual_size}, client sent {offset}",
        }
    if offset + len(chunk) > expected_total:
        raise ValueError(f"Chunk overflows declared file size ({offset + len(chunk)} > {expected_total})")

    _check_disk_space(len(chunk))
    with open(part_path, "r+b") as fh:
        fh.seek(offset)
        fh.write(chunk)
        fh.flush()

    new_offset = offset + len(chunk)
    st["received_bytes"] = new_offset
    st["updated_at"] = time.time()
    write_json_atomic(sp, st, mode=0o600)
    return {
        "ok": True,
        "upload_id": upload_id,
        "offset": new_offset,
        "received_bytes": new_offset,
        "size": expected_total,
    }


def _unique_final_path(dest_dir: Path, filename: str) -> Path:
    cand = dest_dir / filename
    if not cand.exists():
        return cand
    stem, ext = os.path.splitext(filename)
    for n in range(2, 1000):
        c2 = dest_dir / f"{stem} ({n}){ext}"
        if not c2.exists():
            return c2
    return dest_dir / f"{stem}-{int(time.time())}{ext}"


def complete_upload(upload_id: str, *, client_sha256: str | None = None) -> dict[str, Any]:
    sp = _state_path(upload_id)
    st = read_json(sp)
    if not isinstance(st, dict):
        raise FileNotFoundError(f"Upload not found: {upload_id}")
    if st.get("status") == "done":
        return {
            "ok": True,
            "upload_id": upload_id,
            "filename": st.get("final_filename") or st.get("filename"),
            "path": st.get("final_path"),
            "dest_dir": st.get("dest_dir"),
            "display_dir": st.get("display_dir"),
            "display_path": st.get("display_path"),
            "size": int(st.get("size") or 0),
            "sha256": st.get("sha256") or "",
        }

    part_path = Path(str(st.get("part_path") or ""))
    if not part_path.is_file():
        raise FileNotFoundError("Upload .part file missing")
    expected_total = int(st.get("size") or 0)
    actual_size = part_path.stat().st_size
    if actual_size != expected_total:
        raise ValueError(f"Upload incomplete: received {actual_size} of {expected_total} bytes")

    # Streaming SHA-256 over the exact bytes on disk (zero RAM blowup for multi-GB 4K videos)
    h = hashlib.sha256()
    with open(part_path, "rb") as fh:
        while True:
            buf = fh.read(1024 * 1024)
            if not buf:
                break
            h.update(buf)
    sha256_hex = h.hexdigest()

    if client_sha256 and str(client_sha256).strip().lower() != sha256_hex:
        raise ValueError(
            f"SHA-256 mismatch: client={str(client_sha256).strip().lower()[:16]}… server={sha256_hex[:16]}…"
        )

    dest_dir = Path(str(st["dest_dir"]))
    dest_dir.mkdir(parents=True, exist_ok=True)
    final_path = _unique_final_path(dest_dir, str(st["filename"]))
    os.replace(part_path, final_path)

    lm_ms = int(st.get("last_modified_ms") or 0)
    if lm_ms > 0:
        mtime = lm_ms / 1000.0
        try:
            os.utime(final_path, (mtime, mtime))
        except OSError:
            pass

    # Append to checksum ledger inside destination folder
    ledger = dest_dir / ".uploads.sha256"
    try:
        with open(ledger, "a", encoding="utf-8") as lfh:
            lfh.write(f"{sha256_hex}  {final_path.name}\n")
    except OSError:
        pass

    display_dir = str(st.get("display_dir") or f"{dest_dir}/")
    display_path = f"{display_dir}{final_path.name}"
    now = time.time()
    st["status"] = "done"
    st["final_filename"] = final_path.name
    st["final_path"] = str(final_path)
    st["display_path"] = display_path
    st["sha256"] = sha256_hex
    st["completed_at"] = now
    st["updated_at"] = now
    write_json_atomic(sp, st, mode=0o600)

    return {
        "ok": True,
        "upload_id": upload_id,
        "filename": final_path.name,
        "path": str(final_path),
        "dest_dir": str(dest_dir),
        "display_dir": display_dir,
        "display_path": display_path,
        "size": expected_total,
        "sha256": sha256_hex,
    }


def cancel_upload(upload_id: str) -> dict[str, Any]:
    sp = _state_path(upload_id)
    st = read_json(sp)
    if isinstance(st, dict) and st.get("status") == "uploading":
        part_p = Path(str(st.get("part_path") or ""))
        try:
            part_p.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        sp.unlink(missing_ok=True)
    except OSError:
        pass
    return {"ok": True, "upload_id": upload_id, "cancelled": True}


def _fmt_bytes_human(n: int) -> str:
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.2f} GB"
    if n >= 1024 ** 2:
        return f"{n / (1024 ** 2):.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def notify_upload_batch(dest_dir: str, files: list[dict[str, Any]]) -> dict[str, Any]:
    """Notify chief-of-staff with one clean Fleet line when a batch of uploaded files lands."""
    clean_files = [f for f in (files or []) if isinstance(f, dict) and f.get("filename")]
    if not clean_files:
        return {"ok": True, "notified": False}
    count = len(clean_files)
    total_bytes = sum(max(0, int(f.get("size") or 0)) for f in clean_files)
    names_preview = ", ".join(str(f["filename"]) for f in clean_files[:4])
    if count > 4:
        names_preview += f" (+{count - 4} more)"
    line = (
        f"Upload landed: {count} {'file' if count == 1 else 'files'}, "
        f"{_fmt_bytes_human(total_bytes)} landed in {dest_dir} "
        f"({names_preview} · sha256 verified)"
    )
    notified = False
    notify_err = ""
    try:
        from .owner import role_name

        send_message(role_name("supervisor"), line, sender="fleet-upload", interrupt=False)
        notified = True
    except Exception as e:
        notify_err = str(e)
    return {"ok": True, "notified": notified, "message": line, "error": notify_err or None}
