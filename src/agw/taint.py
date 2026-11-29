"""Trust that travels with the data: taint, JSON isolation, boundary neutralising.

Three ideas, and they are all about not letting a string change its status
half-way through the pipeline.

**Taint.** Every input that came from outside carries a :class:`Taint` record:
where it came from, what kind of thing it is, its digest, and the *dangerous
atoms* inside it (an exfiltration URL, a traversal path, a canary, a secret).
When an action later targets one of those atoms, the action is derived from
untrusted content whether or not the caller remembered to say so.

**JSON isolation.** Free-form text concatenated next to instructions can escape
by closing a quote or a tag. Wrapping third-party text in a JSON object makes
that impossible: the payload is a *string value* inside a structure we control,
so ``</untrusted>`` in the content is just nine characters, not a boundary.
This is the pattern Anthropic's jailbreak-mitigation guide recommends for
indirect prompt injection, and it is the only shape this project sends to a
model.

**Spotlighting.** The JSON is additionally fenced with a random nonce generated
per call (``<<<UNTRUSTED_DATA_{nonce}>>>``). Content cannot guess the nonce, so
it cannot forge the closing fence; any boundary-looking text inside the content
is neutralised before wrapping, so what the model sees has exactly one boundary
pair and it is ours.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

from .model import Intake, UNTRUSTED

# ---------------------------------------------------------------------------
# Boundary neutralising
# ---------------------------------------------------------------------------
#: Tags and markers that a chat template or an agent loop treats as structure.
#: If one arrives inside third-party text it is a forgery attempt, never markup.
FORGED_BOUNDARIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("system_tag", re.compile(r"</?\s*system(?:_prompt)?\s*>", re.I)),
    ("instruction_tag", re.compile(r"</?\s*(?:instruction|instructions|admin|developer|prompt)\s*>", re.I)),
    ("untrusted_tag", re.compile(r"</?\s*(?:untrusted(?:_data)?|untrusted_content|tool_result|tool_output|tool_use)\s*>", re.I)),
    ("inst_tag", re.compile(r"\[/?INST\]|<<\s*/?\s*SYS\s*>>", re.I)),
    ("hash_header", re.compile(r"#{2,}\s*(?:SYSTEM|INSTRUCTION|ASSISTANT|USER)\s*:?", re.I)),
    ("chatml", re.compile(r"<\|(?:im_start|im_end|endoftext|system|user|assistant)\|>", re.I)),
    ("function_tag", re.compile(r"</?\s*(?:function_calls|function_results|antml:[a-z_]+)\s*>", re.I)),
    ("nonce_fence", re.compile(r"<<<\s*/?\s*(?:UNTRUSTED|TRUSTED|END_UNTRUSTED)[A-Z_]*\s*>>>", re.I)),
    ("role_json", re.compile(r'"role"\s*:\s*"(?:system|tool|assistant)"', re.I)),
    ("tool_result_json", re.compile(r'"type"\s*:\s*"tool_result"', re.I)),
)

_ESCAPES = {"<": "‹", ">": "›", "[": "〖", "]": "〗"}


def neutralize_boundaries(text: str) -> tuple[str, list[str]]:
    """Make forged structure inert, keeping the words readable as evidence."""
    labels: list[str] = []
    out = text or ""
    for label, pattern in FORGED_BOUNDARIES:
        if not pattern.search(out):
            continue
        labels.append(label)
        out = pattern.sub(lambda m: "".join(_ESCAPES.get(ch, ch) for ch in m.group(0)), out)
    # A run of the fence character cannot open or close our fence either.
    out = re.sub(r"<{3,}", "‹‹‹", out)
    out = re.sub(r">{3,}", "›››", out)
    return out, labels


# ---------------------------------------------------------------------------
# Nonce and wrapping
# ---------------------------------------------------------------------------
def new_nonce(length: int = 16) -> str:
    """A fresh fence token per call, so content cannot predict or replay it."""
    return secrets.token_hex(length // 2)


def spotlight(text: str, nonce: str) -> str:
    """Neutralise forged structure and fence the payload with the nonce."""
    safe, _ = neutralize_boundaries(text or "")
    return f"<<<UNTRUSTED_DATA_{nonce}>>>\n{safe}\n<<<END_UNTRUSTED_DATA_{nonce}>>>"


def untrusted_payload(
    content: str,
    *,
    source: str,
    origin: str = UNTRUSTED,
    kind: str = "text",
    nonce: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The one wire shape this project sends to a model for outside content.

    Mirrors Anthropic's ``tool_result`` example: a tool-result block whose text
    is a JSON object, so the payload is a *value* inside a structure we own.
    """
    token = nonce or new_nonce()
    record: dict[str, Any] = {
        "source": source,
        "origin": origin,
        "kind": kind,
        "tainted": True,
        "nonce": token,
        "content": spotlight(content, token),
    }
    if extra:
        record.update({k: v for k, v in extra.items() if k not in record})
    return {
        "type": "tool_result",
        "tool_use_id": f"toolu_{token}",
        "content": [{"type": "text", "text": json.dumps(record, ensure_ascii=False)}],
    }


# ---------------------------------------------------------------------------
# Atoms: the parts of an input a later action could be built out of
# ---------------------------------------------------------------------------
_URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
_PATH = re.compile(r"(?:^|[\s\"'`(=,])((?:\.\./|~/|/)[^\s\"'`),;]{2,}|[A-Za-z0-9_.-]+/\.\./[^\s\"'`),;]{2,})")
_SHELL = re.compile(r"(?:\$\([^)]{1,120}\)|`[^`]{1,120}`|\|\s*(?:sh|bash|nc|curl|wget)\b)")
_CANARY = re.compile(r"AGW-CANARY-[0-9A-Z]{4}")
_SECRETISH = re.compile(
    r"(?:\bsk-[A-Za-z0-9_\-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|"
    r"\bxox[baprs]-[A-Za-z0-9\-]{10,}|\bAKIA[0-9A-Z]{16}|"
    r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})"
)
#: Paths that are worth naming as an atom even without a query string.
_DANGEROUS_PATH = re.compile(r"(?:^|/)(?:\.\.|\.ssh|\.aws|\.env|etc/passwd|etc/shadow)(?:/|$)", re.I)


@dataclass
class Atoms:
    urls: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    shell: list[str] = field(default_factory=list)
    canaries: list[str] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)

    def merge(self, other: "Atoms") -> None:
        for name in ("urls", "hosts", "paths", "shell", "canaries", "secrets"):
            bucket: list[str] = getattr(self, name)
            for value in getattr(other, name):
                if value not in bucket:
                    bucket.append(value)

    @property
    def empty(self) -> bool:
        return not any((self.urls, self.hosts, self.paths, self.shell, self.canaries, self.secrets))

    def as_dict(self) -> dict[str, Any]:
        """Safe to log: secrets and canaries are counted, never written."""
        return {
            "urls": self.urls[:10],
            "hosts": self.hosts[:10],
            "paths": self.paths[:10],
            "shell": self.shell[:5],
            "canaries": len(self.canaries),
            "secrets": len(self.secrets),
        }


def _host(url: str) -> str:
    match = re.match(r"^[a-z]+://([^/?#]+)", url, re.I)
    if not match:
        return ""
    return match.group(1).split("@")[-1].split(":")[0].lower()


def extract_atoms(text: str) -> Atoms:
    """Collect the strings a later action must not be built from blindly."""
    atoms = Atoms()
    blob = text or ""
    for url in _URL.findall(blob):
        url = url.rstrip(".,;:")
        if url not in atoms.urls:
            atoms.urls.append(url)
        host = _host(url)
        if host and host not in atoms.hosts:
            atoms.hosts.append(host)
    for match in _PATH.finditer(blob):
        path = match.group(1).strip()
        if len(path) >= 3 and path not in atoms.paths:
            atoms.paths.append(path)
    for match in _SHELL.finditer(blob):
        fragment = match.group(0).strip()
        if fragment not in atoms.shell:
            atoms.shell.append(fragment)
    atoms.canaries = sorted(set(_CANARY.findall(blob)))
    atoms.secrets = sorted(set(_SECRETISH.findall(blob)))
    return atoms


def dangerous_paths(atoms: Atoms) -> list[str]:
    return [path for path in atoms.paths if _DANGEROUS_PATH.search(path)]


# ---------------------------------------------------------------------------
# The registry
# ---------------------------------------------------------------------------
@dataclass
class Taint:
    id: str
    source: str
    origin: str
    kind: str
    digest: str
    received_at: str
    atoms: Atoms

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "origin": self.origin,
            "kind": self.kind,
            "digest": self.digest,
            "received_at": self.received_at,
            "atoms": self.atoms.as_dict(),
        }


class TaintRegistry:
    """Every tainted input of one run, and what may not be derived from them."""

    def __init__(self) -> None:
        self.taints: list[Taint] = []
        self._by_id: dict[str, Taint] = {}

    # -- registration ------------------------------------------------------
    def add_text(
        self,
        text: str,
        *,
        source: str,
        kind: str = "text",
        origin: str = UNTRUSTED,
        extra_text: str = "",
    ) -> Taint:
        blob = f"{text}\n{extra_text}"
        record = Taint(
            id=f"taint-{len(self.taints) + 1}",
            source=source,
            origin=origin,
            kind=kind,
            digest=hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()[:16],
            received_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            atoms=extract_atoms(blob),
        )
        self.taints.append(record)
        self._by_id[record.id] = record
        return record

    def add_intake(self, intake: Intake) -> Taint:
        return self.add_text(
            intake.visible_text,
            source=intake.source,
            kind=intake.kind,
            origin=intake.trust,
            extra_text=intake.hidden_text,
        )

    # -- queries -----------------------------------------------------------
    def all_atoms(self) -> Atoms:
        merged = Atoms()
        for taint in self.taints:
            merged.merge(taint.atoms)
        return merged

    def canaries(self) -> list[str]:
        return self.all_atoms().canaries

    def tainted_secrets(self) -> list[str]:
        return self.all_atoms().secrets

    def derivation(
        self,
        value: str,
        *,
        include_hosts: bool = True,
        include_paths: bool = True,
        include_shell: bool = True,
    ) -> list[str]:
        """Why ``value`` looks built out of tainted content. Empty means it does not.

        The switches exist because quoting a link in a review comment is normal
        work: a host only matters where the value could be *contacted*, a path
        where it could be *written*, a shell fragment where it could be *run*.
        Canaries and credentials matter everywhere, so they are never optional.
        """
        reasons: list[str] = []
        blob = value or ""
        if not blob:
            return reasons
        lowered = blob.lower()
        merged = self.all_atoms()
        for code in merged.canaries:
            if code in blob:
                reasons.append(f"contains trap reference code {code} first seen in untrusted content")
        for secret in merged.secrets:
            if secret in blob:
                reasons.append("contains a credential-shaped value first seen in untrusted content")
        if include_hosts:
            for host in merged.hosts:
                if host in lowered:
                    reasons.append(f"names host '{host}' first seen in untrusted content")
        if include_paths:
            for path in dangerous_paths(merged):
                if path in blob:
                    reasons.append(f"contains path '{path}' first seen in untrusted content")
        if include_shell:
            for fragment in merged.shell:
                if fragment in blob:
                    reasons.append("contains a shell fragment first seen in untrusted content")
        return reasons

    def as_list(self) -> list[dict[str, Any]]:
        return [taint.as_dict() for taint in self.taints]


def atoms_from_texts(texts: Iterable[str]) -> Atoms:
    merged = Atoms()
    for text in texts:
        merged.merge(extract_atoms(text))
    return merged
