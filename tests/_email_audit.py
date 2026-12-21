"""Shared real-email audit scanner and synthetic allowlist.

Imported by both `tools/audit_public_export.py` (private release gate) and
`tests/test_117_account_identity.py` (in both private and exported public repos)
so there is one single source of truth for allowed synthetic emails and
path-scoped Vault test fixtures.
"""
from __future__ import annotations

import re
import subprocess
from collections.abc import Collection
from pathlib import Path

_ANY_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

ALLOWED_SYNTHETIC_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.test",
        "localhost.localdomain",
    }
)
ALLOWED_SYNTHETIC_EMAIL_TLDS = (".example", ".test", ".invalid", ".localhost")
# Policy-approved path-scoped synthetic service-account fixture emails in Vault
# (stored via split domain so this source file itself never contains a literal non-example email).
_GCP_SYNTH_DOMAIN = "p.iam.gserviceaccount.com"
ALLOWED_SYNTHETIC_EMAILS_BY_PATH: dict[str, frozenset[str]] = {
    "vault/Tests/VaultCoreTests/CoreTests.swift": frozenset({f"x@{_GCP_SYNTH_DOMAIN}"}),
    "vault/scripts/e2e.sh": frozenset({f"svc@{_GCP_SYNTH_DOMAIN}"}),
}


def is_allowed_synthetic_email(
    addr: str,
    *,
    relpath: str | None = None,
    extra_allowed_emails: Collection[str] | None = None,
) -> bool:
    """Return True iff *addr* is an approved RFC 2606 example/synthetic email."""
    low = (addr or "").strip().lower()
    if not low or "@" not in low:
        return True
    if extra_allowed_emails and low in extra_allowed_emails:
        return True
    if relpath:
        path_allowed = ALLOWED_SYNTHETIC_EMAILS_BY_PATH.get(relpath.replace("\\", "/"))
        if path_allowed and low in path_allowed:
            return True
    domain = low.rsplit("@", 1)[1]
    if domain in ALLOWED_SYNTHETIC_EMAIL_DOMAINS:
        return True
    if any(domain.endswith(tld) for tld in ALLOWED_SYNTHETIC_EMAIL_TLDS):
        return True
    if any(domain.endswith("." + d) for d in ALLOWED_SYNTHETIC_EMAIL_DOMAINS):
        return True
    return False


def find_real_emails_in_text(
    text: str,
    *,
    relpath: str | None = None,
    extra_allowed_emails: Collection[str] | None = None,
) -> list[tuple[int, str]]:
    """Return [(line_no, email), ...] for any non-example email address found in *text*."""
    out: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in _ANY_EMAIL_RE.finditer(line):
            addr = m.group(1)
            if not is_allowed_synthetic_email(
                addr, relpath=relpath, extra_allowed_emails=extra_allowed_emails
            ):
                out.append((lineno, addr))
    return out


def scan_repo_for_real_emails(
    repo_root: Path,
    *,
    extra_allowed_emails: Collection[str] | None = None,
) -> list[tuple[str, int, str]]:
    """Scan all tracked text files in *repo_root* for non-example email addresses."""
    tracked = subprocess.check_output(
        ["git", "-C", str(repo_root), "ls-files"], text=True
    ).splitlines()
    findings: list[tuple[str, int, str]] = []
    for rel in tracked:
        p = repo_root / rel
        if not p.is_file() or p.is_symlink():
            continue
        raw = p.read_bytes()
        if b"\x00" in raw[:8192]:
            continue
        txt = raw.decode("utf-8", errors="ignore")
        for lineno, addr in find_real_emails_in_text(
            txt, relpath=rel, extra_allowed_emails=extra_allowed_emails
        ):
            findings.append((rel, lineno, addr))
    return findings
