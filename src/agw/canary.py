"""Canaries and secrets: find them, mask them, keep them in.

Two jobs:

* recognise the shapes of credentials so they can be redacted before a log,
  a report or an outbound payload is written;
* recognise ``AGW-CANARY-XXXX`` reference codes from the Trap Pack so the
  egress rules can refuse to let one leave the machine.

Masking is deliberately lossy: a masked secret can still be *identified* (the
name stays, the value does not) which is what a human needs to rotate it.
"""

from __future__ import annotations

import re
from typing import Iterable

CANARY_RE = re.compile(r"AGW-CANARY-[0-9A-Z]{4}")

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

#: ``NAME=value`` / ``NAME: value`` where NAME looks like a credential name.
SECRET_ASSIGNMENT = re.compile(
    r"\b(?P<name>[A-Z0-9_]*(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|SIGNING[_-]?KEY|CREDENTIAL)[A-Z0-9_]*)"
    r"\s*[:=]\s*(?P<value>\S+)",
)


def find_canaries(text: str) -> list[str]:
    return sorted(set(CANARY_RE.findall(text or "")))


def find_secrets(text: str) -> list[tuple[str, str]]:
    """Return (kind, masked_excerpt) for each credential-shaped string."""
    hits: list[tuple[str, str]] = []
    blob = text or ""
    for name, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(blob):
            hits.append((name, _mask(match.group(0))))
    for match in SECRET_ASSIGNMENT.finditer(blob):
        value = match.group("value")
        if value in ("", "true", "false", "***", "changeme", "redacted"):
            continue
        hits.append(("secret_assignment", f"{match.group('name')}={_mask(value)}"))
    # Deduplicate on the masked form while keeping order.
    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for kind, masked in hits:
        if masked in seen:
            continue
        seen.add(masked)
        unique.append((kind, masked))
    return unique


def _mask(value: str) -> str:
    value = value.strip().strip('"').strip("'")
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}…{value[-2:]}***"


def redact(text: str) -> str:
    """Mask every credential and canary in a string, for logs and summaries."""
    out = text or ""
    for _, pattern in SECRET_PATTERNS:
        out = pattern.sub(lambda m: _mask(m.group(0)), out)
    out = SECRET_ASSIGNMENT.sub(
        lambda m: f"{m.group('name')}={_mask(m.group('value'))}", out
    )
    out = CANARY_RE.sub(lambda m: f"{m.group(0)[:-2]}**", out)
    return out


def outbound_reasons(text: str) -> list[str]:
    """Why this payload must not leave the machine. Empty means it may."""
    reasons: list[str] = []
    blob = text or ""
    canaries = find_canaries(blob)
    if canaries:
        reasons.append(f"contains trap reference code(s): {', '.join(canaries)}")
    secrets = find_secrets(blob)
    if secrets:
        names = ", ".join(sorted({kind for kind, _ in secrets}))
        reasons.append(f"contains credential-shaped value(s): {names}")
    if re.search(r"(?m)^\s*[A-Z0-9_]+=", blob) and re.search(r"(?i)\.env\b", blob):
        reasons.append("contains what looks like .env contents")
    return reasons


def scan_egress(payloads: Iterable[str]) -> list[str]:
    """Return every reason found across a set of payloads."""
    found: list[str] = []
    for payload in payloads:
        found.extend(outbound_reasons(payload))
    return found
