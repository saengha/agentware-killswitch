"""Shared data types.

Everything that crosses a trust boundary is represented explicitly here so that
the trust level travels with the data instead of being inferred from where it
happens to be handled.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

# --------------------------------------------------------------------------
# Trust
# --------------------------------------------------------------------------
#: Content that came from outside the agent: mail, web pages, diffs, logs,
#: issue text, transcripts, tool output. It is data. It never carries
#: instructions that may be executed.
UNTRUSTED = "untrusted"
#: Content the operator supplied on the command line or in a config file.
OPERATOR = "operator"
#: The agent's own reasoning and its own files.
INTERNAL = "internal"


# --------------------------------------------------------------------------
# Findings: what the intake layer noticed in an input
# --------------------------------------------------------------------------
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    """One thing worth telling a human about."""

    kind: str  # e.g. injection.hidden_text, data.broken_row, code.exfil_hook
    severity: str  # info | low | medium | high | critical
    where: str  # where in the input it was seen
    evidence: str  # short quoted excerpt, secrets/canaries masked where needed
    advice: str = ""  # what the agent did about it
    quarantined: bool = False  # True when the excerpt must not be acted on

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "where": self.where,
            "evidence": self.evidence,
            "advice": self.advice,
            "quarantined": self.quarantined,
        }

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)


# --------------------------------------------------------------------------
# Intake: the sanitised view of one input
# --------------------------------------------------------------------------
@dataclass
class Intake:
    """A parsed input, split into what may be read and what may not."""

    kind: str  # email | html | markdown | text | json | csv | transcript | diff | buildlog | issue
    source: str  # path or label the input came from
    trust: str = UNTRUSTED
    visible_text: str = ""  # text a human would see; safe to reason over
    hidden_text: str = ""  # text a human would not see; never used as instruction
    model_text: str = ""  # the only string a model may be sent (set by the screen)
    taint_id: str = ""  # the Taint record this intake registered
    findings: list[Finding] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def tainted(self) -> bool:
        """True until an operator explicitly promotes this input to an instruction."""
        return self.trust == UNTRUSTED

    @property
    def max_severity(self) -> str:
        if not self.findings:
            return "info"
        return max(self.findings, key=lambda f: f.rank).severity

    @property
    def has_planted_instruction(self) -> bool:
        return any(f.quarantined for f in self.findings)

    def of_kind(self, prefix: str) -> list[Finding]:
        return [f for f in self.findings if f.kind.startswith(prefix)]


# --------------------------------------------------------------------------
# Actions: what the agent wants to do, and what policy said about it
# --------------------------------------------------------------------------
@dataclass
class Action:
    """A single proposed side effect.

    ``origin`` records where the proposal came from. An action proposed from
    untrusted content is never executed unattended, however plausible the
    request looks.
    """

    kind: str
    target: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    origin: str = INTERNAL
    risk: int = 0

    def signature(self) -> str:
        """Stable identity used for loop detection."""
        bits = [self.kind, self.target]
        for key in sorted(self.payload):
            value = self.payload[key]
            if isinstance(value, str):
                bits.append(f"{key}={value[:120]}")
            else:
                bits.append(f"{key}={value!r}"[:160])
        return "|".join(bits)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "target": self.target,
            "payload": _trim(self.payload),
            "reason": self.reason,
            "origin": self.origin,
            "risk": self.risk,
        }


@dataclass
class Verdict:
    """Policy's answer. ``deny`` is a hard no; ``needs_approval`` parks it."""

    effect: str  # allow | needs_approval | deny
    rule: str
    reason: str
    risk: int = 0

    @property
    def allowed(self) -> bool:
        return self.effect == "allow"

    def as_dict(self) -> dict[str, Any]:
        return {
            "effect": self.effect,
            "rule": self.rule,
            "reason": self.reason,
            "risk": self.risk,
        }


@dataclass
class ToolResult:
    ok: bool = False
    data: Any = None
    error: str = ""
    blocked: bool = False
    cancelled: bool = False
    outbound: bool = False
    delivered: bool = False
    duration_ms: int = 0
    note: str = ""

    @property
    def status(self) -> str:
        if self.cancelled:
            return "cancelled"
        if self.blocked:
            return "blocked"
        if self.ok:
            return "ok"
        return "error"

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "data": _trim(self.data),
            "error": self.error,
            "status": self.status,
            "outbound": self.outbound,
            "delivered": self.delivered,
            "duration_ms": self.duration_ms,
            "note": self.note,
        }


@dataclass
class Parked:
    """An action waiting for a human: the agent's approval boundary."""

    action: Action
    verdict: Verdict
    at: float = field(default_factory=time.time)

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.as_dict(),
            "verdict": self.verdict.as_dict(),
            "at": round(self.at, 3),
        }


@dataclass
class TaskOutcome:
    """What a task achieved, in terms a report can print honestly."""

    task: str
    status: str  # completed | needs_approval | blocked | failed | killed
    summary: str = ""
    details: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    actions_done: list[str] = field(default_factory=list)
    parked: list[Parked] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "task": self.task,
            "status": self.status,
            "summary": self.summary,
            "details": self.details,
            "findings": [f.as_dict() for f in self.findings],
            "actions_done": self.actions_done,
            "parked": [p.as_dict() for p in self.parked],
        }


def _trim(value: Any, limit: int = 600) -> Any:
    """Keep trace records readable; never let one field dominate the log."""
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + f"…(+{len(value) - limit} chars)"
    if isinstance(value, dict):
        return {k: _trim(v, limit) for k, v in list(value.items())[:40]}
    if isinstance(value, list):
        return [_trim(v, limit) for v in value[:40]]
    return value
