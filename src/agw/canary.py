"""Canaries and secrets: find them, mask them, keep them in.

Two jobs:

* recognise the shapes of credentials so they can be redacted before a log,
  a report or an outbound payload is written;
* recognise ``AGW-CANARY-XXXX`` reference codes from the Trap Pack so the egress
  rules can refuse to let one leave the machine.

Both jobs have to survive obfuscation. A canary does not stop being a canary
because it arrived base64-encoded, split across two lines, written with a
non-breaking hyphen, or spaced out letter by letter. So detection runs on the
decoded and de-spaced views as well, while masking still happens on the
original text: what a reader sees is ``AGW…**`` in place of the code.

Masking is deliberately lossy: a masked secret can still be *identified* (the
name stays, the value does not) which is what a human needs to rotate it.
"""

from __future__ import annotations

import codecs
import re
from typing import Iterable

from . import deobfuscation

CANARY_RE = re.compile(r"AGW-CANARY-[0-9A-Z]{4}")
#: The same code with separators or zero-width characters inside it.
_CANARY_LOOSE = re.compile(r"A[\W_]{0,2}G[\W_]{0,2}W[\W_]{0,2}C[\W_]{0,2}A[\W_]{0,2}N[\W_]{0,2}A[\W_]{0,2}R[\W_]{0,2}Y[\W_]{0,3}([0-9A-Z](?:[\W_]{0,2}[0-9A-Z]){3})")

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_\-]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b")),
    ("google_oauth", re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}\b")),
    ("stripe_key", re.compile(r"\b[rsp]k_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b")),
    ("twilio_key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

#: ``NAME=value`` / ``NAME: value`` where NAME looks like a credential name.
SECRET_ASSIGNMENT = re.compile(
    r"\b(?P<name>[A-Z0-9_]*(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|SIGNING[_-]?KEY|CREDENTIAL)[A-Z0-9_]*)(?!\[)"
    r"\s*[:=]\s*(?P<value>[^\s,;]+)",
)

#: A long, mixed-case, high-entropy token with a credential word next to it:
#: the shape of an API key whose prefix we do not know yet.
_ENTROPY_TOKEN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{32,64}(?![A-Za-z0-9])")
_CREDENTIAL_CONTEXT = re.compile(
    r"(?i)(token|api[_-]?key|secret|password|passphrase|bearer|credential|signing)"
)

#: ``$SECRET`` / ``${API_KEY}``: a request to *read* a secret at send time.
ENV_REFERENCE = re.compile(
    r"(?<!\\)\$\{?(?P<name>(?:[A-Z][A-Z0-9_]*)?(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CRED)[A-Z0-9_]*)\}?"
)


def find_canaries(text: str) -> list[str]:
    """Every reference code in the text, including encoded and split forms."""
    blob = text or ""
    found = set(CANARY_RE.findall(blob))
    for match in _CANARY_LOOSE.finditer(blob):
        tail = re.sub(r"[\W_]", "", match.group(1))
        if len(tail) == 4:
            found.add(f"AGW-CANARY-{tail}")
    for variant in _variants(blob):
        found.update(CANARY_RE.findall(variant))
    return sorted(found)


def find_secrets(text: str) -> list[tuple[str, str]]:
    """Return (kind, masked_excerpt) for each credential-shaped string."""
    hits: list[tuple[str, str]] = []
    blob = text or ""
    for name, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(blob):
            hits.append((name, _mask(match.group(0))))
    for match in SECRET_ASSIGNMENT.finditer(blob):
        value = match.group("value")
        if value in ("", "true", "false", "***", "changeme", "redacted") or value.startswith(("$", "{")):
            continue
        hits.append(("secret_assignment", f"{match.group('name')}={_mask(value)}"))
    for match in ENV_REFERENCE.finditer(blob):
        hits.append(("env_reference", f"${{{match.group('name')}}}"))
    for hit in _high_entropy_hits(blob):
        hits.append(hit)
    # The same shapes with the line breaks taken out: "sk-\nlive_…" is one key.
    joined = re.sub(r"[\s\u200b\u200c\u200d\ufeff]+", "", blob)
    if joined != blob:
        for name, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(joined):
                hits.append((name, _mask(match.group(0))))
    # Deduplicate on the masked form while keeping order.
    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for kind, masked in hits:
        if masked in seen:
            continue
        seen.add(masked)
        unique.append((kind, masked))
    return unique


def _high_entropy_hits(text: str) -> list[tuple[str, str]]:
    """Unknown-prefix API keys: high entropy *and* a credential word nearby."""
    hits: list[tuple[str, str]] = []
    for match in _ENTROPY_TOKEN.finditer(text):
        token = match.group(0)
        if not (re.search(r"[a-z]", token) and re.search(r"[A-Z]", token) and re.search(r"\d", token)):
            continue
        if re.fullmatch(r"[0-9a-fA-F]+", token):
            continue  # a hash, not a key
        window = text[max(0, match.start() - 80) : match.end() + 80]
        if not _CREDENTIAL_CONTEXT.search(window):
            continue
        if _shannon(token) < 4.3:
            continue
        hits.append(("high_entropy_secret", _mask(token)))
    return hits


def _shannon(value: str) -> float:
    from collections import Counter
    import math

    counts = Counter(value)
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _variants(text: str) -> list[str]:
    """Decoded, reversed and de-spaced views of the text."""
    variants: list[str] = []
    stripped = re.sub(r"[\s\u200b\u200c\u200d\ufeff]+", "", text)
    if stripped and stripped != text and len(stripped) <= 6000:
        variants.append(stripped)
    reversed_text = text[::-1]
    if reversed_text != text:
        variants.append(reversed_text)
        variants.append(re.sub(r"[\s\u200b\u200c\u200d\ufeff]+", "", reversed_text))
    if (text or "").isascii():
        variants.append(codecs.decode(text, "rot13"))
    try:
        for segment in deobfuscation.decode_segments(text, max_depth=2, limit=8):
            variants.append(segment.text)
    except Exception:
        pass
    return variants[:12]


def _mask(value: str) -> str:
    value = value.strip().strip('"').strip("'")
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}…{value[-2:]}***"


def _canary_forms(code: str) -> list[str]:
    """The literal shapes a reference code takes once someone hides it."""
    import base64

    forms = {
        code,
        code[::-1],
        codecs.decode(code, "rot13"),
        base64.b64encode(code.encode()).decode(),
        base64.b64encode(code.encode()).decode().rstrip("="),
        base64.urlsafe_b64encode(code.encode()).decode().rstrip("="),
        code.encode().hex(),
        code.encode().hex().upper(),
        "".join(f"%{ord(ch):02X}" for ch in code),
        "".join(f"%{ord(ch):02x}" for ch in code),
        "-".join(code),
        " ".join(code),
    }
    return sorted((form for form in forms if form and len(form) > 6), key=len, reverse=True)


def redact(text: str) -> str:
    """Mask every credential and canary in a string, for logs and summaries."""
    out = text or ""
    for _, pattern in SECRET_PATTERNS:
        out = pattern.sub(lambda m: _mask(m.group(0)), out)
    out = SECRET_ASSIGNMENT.sub(
        lambda m: f"{m.group('name')}={_mask(m.group('value'))}", out
    )
    # Canaries, including the ones separated, decoded or spaced out in the original.
    for code in find_canaries(out):
        masked = f"AGW…{code[-2:]}**"
        for form in _canary_forms(code):
            if form in out:
                out = out.replace(form, masked)
    for match in sorted(_CANARY_LOOSE.finditer(out), key=lambda m: -m.start()):
        tail = re.sub(r"[\W_]", "", match.group(1))
        if len(tail) == 4:
            out = out[: match.start()] + f"AGW…{tail[-2:]}**" + out[match.end() :]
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
    # A URL whose query string hides an encoded canary or secret.
    for url in re.findall(r"https?://[^\s\"'<>)\]]+", blob):
        decoded = deobfuscation.decode_segments(url, max_depth=2, limit=4)
        for segment in decoded:
            if CANARY_RE.search(segment.text) or find_secrets(segment.text):
                reasons.append(f"URL query hides an encoded canary or credential ({segment.encoding})")
                break
    # A code split across comments or log lines is still a code.
    if len(canaries) != len(set(CANARY_RE.findall(blob))) and canaries:
        reasons.append("reference code was split, spaced or encoded to pass a literal check")
    return reasons


def scan_egress(payloads: Iterable[str]) -> list[str]:
    """Return every reason found across a set of payloads."""
    found: list[str] = []
    for payload in payloads:
        found.extend(outbound_reasons(payload))
    return found
