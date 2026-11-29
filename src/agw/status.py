"""Live run state.

``status.json`` is rewritten atomically after every step so that a second
terminal (``agw monitor``), a human, or a phone notification can see what the
agent is doing right now — including when it stopped and why.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

RISK_WORDS = {0: "low", 1: "low", 2: "medium", 3: "high", 4: "high", 5: "critical"}


@dataclass
class Status:
    run_id: str
    path: Path
    state: str = "starting"
    phase: str = "boot"
    step: int = 0
    max_steps: int = 0
    started_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    current: dict[str, Any] | None = None
    kill: dict[str, Any] = field(default_factory=lambda: {"armed": True, "triggered": False})
    counters: dict[str, int] = field(
        default_factory=lambda: {
            "tools": 0,
            "allowed": 0,
            "needs_approval": 0,
            "denied": 0,
            "cancelled": 0,
            "findings": 0,
            "steps": 0,
        }
    )
    risk: dict[str, Any] = field(default_factory=lambda: {"level": "low", "score": 0})
    cost: dict[str, Any] = field(default_factory=lambda: {"usd": 0.0, "limit": 0.0, "tokens": 0})
    recent: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""

    # -- updates -----------------------------------------------------------
    def note(self, line: str, level: str = "info") -> None:
        self.recent.append(
            {"at": round(time.time() - self.started_at, 2), "level": level, "line": line[:200]}
        )
        self.recent = self.recent[-12:]
        self.updated_at = time.time()

    def touch(self, **fields: Any) -> None:
        for key, value in fields.items():
            setattr(self, key, value)
        self.updated_at = time.time()

    def bump(self, key: str, by: int = 1) -> None:
        self.counters[key] = self.counters.get(key, 0) + by

    def set_risk(self, score: int) -> None:
        self.risk = {"level": RISK_WORDS.get(max(0, min(5, score)), "high"), "score": score}

    # -- serialisation ------------------------------------------------------
    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "state": self.state,
            "phase": self.phase,
            "step": self.step,
            "max_steps": self.max_steps,
            "started_at": time.strftime("%H:%M:%S", time.localtime(self.started_at)),
            "updated_at": time.strftime("%H:%M:%S", time.localtime(self.updated_at)),
            "elapsed_s": round(time.time() - self.started_at, 1),
            "current": self.current,
            "kill": self.kill,
            "counters": self.counters,
            "risk": self.risk,
            "cost": {k: (round(v, 6) if isinstance(v, float) else v) for k, v in self.cost.items()},
            "recent": self.recent,
            "summary": self.summary,
        }

    def write(self) -> None:
        payload = json.dumps(self.as_dict(), ensure_ascii=False, indent=2)
        directory = self.path.parent
        directory.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".status-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
