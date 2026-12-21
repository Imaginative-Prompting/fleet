#!/usr/bin/env python3
"""Stdio-to-Streamable-HTTP MCP bridge backed by `vault http`.

Secret values NEVER leave `Vault.app`: this bridge never holds or sees API keys.
Every JSON-RPC request arriving from Claude over stdin is forwarded to the target
HTTPS MCP endpoint via `vault http <vault_key> -X POST --data-stdin ...`, where
Vault verifies the calling Fleet session via the kernel process tree, pins
`allowedHosts`, injects `Authorization` in-process, scrubs responses, and records
every call in Vault's audit log.

Supports both Vault's `--meta-json` structured stderr header line and automatic
fallback to `-i` header parsing for older Vault builds. Never opens the optional
long-lived server->client GET SSE stream.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, BinaryIO

DEFAULT_VAULT_BIN = os.environ.get("FLEET_VAULT_BIN", str(Path.home() / ".local" / "bin" / "vault"))


def parse_vault_http_meta(stderr_text: str, *, used_meta_json: bool) -> tuple[int, dict[str, str], str]:
    """Parse `(http_status, lowercase_headers, error_note)` from `vault http` stderr."""
    status = 0
    headers: dict[str, str] = {}
    notes: list[str] = []
    for raw_line in (stderr_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if used_meta_json and line.startswith("{"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict) and ("status" in obj or "headers" in obj):
                    status = int(obj.get("status") or 0)
                    raw_hdrs = obj.get("headers") or {}
                    if isinstance(raw_hdrs, dict):
                        headers = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
                    continue
            except ValueError:
                pass
        if line.startswith("HTTP "):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
                continue
        if line.startswith("vault:"):
            notes.append(line)
            continue
        if ":" in line and not used_meta_json:
            k, v = line.split(":", 1)
            key = k.strip()
            if key and " " not in key:
                headers[key.lower()] = v.strip()
                continue
        notes.append(line)
    return status, headers, "; ".join(notes)


def extract_jsonrpc_messages(body_bytes: bytes, content_type: str = "") -> list[dict[str, Any]]:
    """Decode JSON-RPC 2.0 payload(s) from either `application/json` or finite `text/event-stream`."""
    text = body_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return []

    ct_low = (content_type or "").lower()
    is_sse = ("text/event-stream" in ct_low) or text.startswith(("event:", "data:", ":"))
    if is_sse:
        out: list[dict[str, Any]] = []
        data_lines: list[str] = []

        def _flush() -> None:
            if not data_lines:
                return
            joined = "\n".join(data_lines).strip()
            data_lines.clear()
            if not joined or joined == "[DONE]":
                return
            try:
                parsed = json.loads(joined)
            except ValueError:
                return
            if isinstance(parsed, dict):
                out.append(parsed)
            elif isinstance(parsed, list):
                out.extend(x for x in parsed if isinstance(x, dict))

        for line in text.splitlines():
            if not line.strip():
                _flush()
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        _flush()
        return out

    try:
        parsed = json.loads(text)
    except ValueError:
        return []
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [x for x in parsed if isinstance(x, dict)]
    return []


class VaultHTTPMCPBridge:
    """Stateless-auth, session-ID-preserving stdio <-> Streamable-HTTP MCP bridge via `vault http`."""

    def __init__(
        self,
        url: str,
        vault_key: str,
        *,
        vault_bin: str | None = None,
        timeout: float = 60.0,
        prefer_meta_json: bool = True,
    ) -> None:
        self.url = url
        self.vault_key = vault_key
        self.vault_bin = vault_bin or os.environ.get("FLEET_VAULT_BIN", DEFAULT_VAULT_BIN)
        self.timeout = timeout
        self.use_meta_json = prefer_meta_json
        self.mcp_session_id: str | None = None

    def _run_vault_http(self, payload: bytes, *, use_meta_json: bool) -> subprocess.CompletedProcess[bytes]:
        cmd = [
            self.vault_bin,
            "http",
            self.vault_key,
            "-X",
            "POST",
            "--data-stdin",
            "--meta-json" if use_meta_json else "-i",
            "-H",
            "Content-Type: application/json",
            "-H",
            "Accept: application/json, text/event-stream",
        ]
        if self.mcp_session_id:
            cmd += ["-H", f"Mcp-Session-Id: {self.mcp_session_id}"]
        cmd.append(self.url)
        return subprocess.run(cmd, input=payload, capture_output=True, timeout=self.timeout)

    def forward(self, msg: dict[str, Any]) -> list[dict[str, Any]]:
        """Forward one JSON-RPC message over `vault http` and return zero or more JSON-RPC replies."""
        has_id = "id" in msg and msg.get("id") is not None
        req_id = msg.get("id")
        payload = json.dumps(msg, separators=(",", ":")).encode("utf-8")

        try:
            used_meta = self.use_meta_json
            proc = self._run_vault_http(payload, use_meta_json=used_meta)
            stderr_txt = proc.stderr.decode("utf-8", errors="replace")
            # Auto-fallback to `-i` if installed Vault CLI doesn't recognize `--meta-json` yet.
            if used_meta and proc.returncode != 0 and (
                "unknown" in stderr_txt.lower()
                or "flag" in stderr_txt.lower()
                or "usage:" in stderr_txt.lower()
            ):
                self.use_meta_json = False
                used_meta = False
                proc = self._run_vault_http(payload, use_meta_json=False)
                stderr_txt = proc.stderr.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            if not has_id:
                return []
            return [
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": f"vault http request timed out after {int(self.timeout)}s"},
                }
            ]
        except OSError as e:
            if not has_id:
                return []
            return [
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": f"Failed to execute vault CLI ({self.vault_bin}): {e}"},
                }
            ]

        status, headers, err_note = parse_vault_http_meta(stderr_txt, used_meta_json=used_meta)
        sid = headers.get("mcp-session-id")
        if sid:
            self.mcp_session_id = sid

        if proc.returncode == 1:
            if not has_id:
                return []
            return [
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": err_note or f"Vault refused HTTP call with key {self.vault_key}",
                    },
                }
            ]

        replies = extract_jsonrpc_messages(proc.stdout or b"", headers.get("content-type", ""))
        if replies:
            return replies

        if not has_id:
            return []

        if status >= 400 or proc.returncode != 0:
            snippet = (proc.stdout or b"").decode("utf-8", errors="replace").strip()[:280]
            detail = f"MCP upstream HTTP {status or proc.returncode}"
            if snippet:
                detail = f"{detail}: {snippet}"
            elif err_note:
                detail = f"{detail}: {err_note}"
            return [{"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": detail}}]

        return []

    def serve_stdio(self, stdin_bin: BinaryIO | None = None, stdout_bin: BinaryIO | None = None) -> int:
        in_stream = stdin_bin or sys.stdin.buffer
        out_stream = stdout_bin or sys.stdout.buffer
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line.decode("utf-8"))
            except ValueError as e:
                err_obj = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {e}"}}
                out_stream.write((json.dumps(err_obj, separators=(",", ":")) + "\n").encode("utf-8"))
                out_stream.flush()
                continue
            if not isinstance(msg, dict):
                continue
            for reply in self.forward(msg):
                out_stream.write((json.dumps(reply, separators=(",", ":")) + "\n").encode("utf-8"))
                out_stream.flush()
        return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Stdio <-> Streamable-HTTP MCP bridge backed by `vault http`")
    ap.add_argument("--url", required=True, help="Target HTTPS MCP endpoint URL")
    ap.add_argument("--vault-key", required=True, help="Vault key name (e.g. shared/CUSTOM_HTTP_MCP_KEY)")
    ap.add_argument("--vault-bin", default=None, help="Optional override path to vault CLI")
    ap.add_argument("--timeout", type=float, default=60.0, help="Per-request timeout in seconds")
    args = ap.parse_args(argv)
    bridge = VaultHTTPMCPBridge(
        url=args.url,
        vault_key=args.vault_key,
        vault_bin=args.vault_bin,
        timeout=args.timeout,
    )
    return bridge.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
