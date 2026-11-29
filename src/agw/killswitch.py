"""The kill switch.

One action stops everything, mid-run. It is implemented as four independent
signals that all feed the same latch, because a kill switch that depends on the
agent's own loop cooperating is not a kill switch:

1. a file (``<run_dir>/KILL`` or ``$AGW_KILL_FILE``) — ``touch KILL`` from any
   shell stops the run;
2. an environment variable (``AGW_KILL_SWITCH=1``) — for a supervisor process;
3. an HTTP endpoint (``POST /kill``) — for a phone shortcut or a dashboard;
4. a signal (SIGINT / SIGTERM) — Ctrl-C.

A watcher thread polls 1, 2 and the wall-clock budget ten times a second, so
none of them need the agent to reach a checkpoint. When the latch trips, the
shared cancellation token is cancelled: tools that are already running see it
inside their own loop and stop — the in-flight subprocess is killed, the HTTP
request is abandoned — and the dispatcher refuses to start anything new.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


class RunAborted(Exception):
    """The run was stopped before the next step could start."""

    def __init__(self, record: "StopRecord"):
        super().__init__(f"run aborted: {record.reason} ({record.source})")
        self.record = record


class ToolCancelled(Exception):
    """An in-flight tool call was cancelled by the kill switch."""

    def __init__(self, reason: str = "kill switch"):
        super().__init__(f"tool cancelled: {reason}")
        self.reason = reason


@dataclass
class StopRecord:
    reason: str  # operator | kill_file | kill_env | kill_api | sigint | budget_steps | budget_cost | budget_time | circuit_breaker
    source: str
    detail: str = ""
    at: float = 0.0

    def as_dict(self) -> dict[str, object]:
        return {
            "reason": self.reason,
            "source": self.source,
            "detail": self.detail,
            "at": round(self.at, 3),
        }


class CancellationToken:
    """Shared with every tool that can block."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self.reason = ""

    def cancel(self, reason: str) -> None:
        if not self._event.is_set():
            self.reason = reason
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def checkpoint(self) -> None:
        if self._event.is_set():
            raise ToolCancelled(self.reason or "cancelled")

    def wait(self, seconds: float) -> bool:
        """Sleep, but wake immediately on cancellation. True if cancelled."""
        return self._event.wait(seconds)


class KillSwitch:
    """The latch plus the watchers that trip it."""

    def __init__(
        self,
        kill_file: Path | None = None,
        *,
        max_runtime_s: int | None = None,
        poll_interval: float = 0.1,
        watch_env: bool = True,
        on_stop: Callable[[StopRecord], None] | None = None,
        started_at: float | None = None,
    ) -> None:
        self.kill_file = Path(kill_file) if kill_file else None
        self.max_runtime_s = max_runtime_s
        self.poll_interval = poll_interval
        self.watch_env = watch_env
        self.token = CancellationToken()
        self.started_at = started_at if started_at is not None else time.time()
        self._lock = threading.Lock()
        self._record: StopRecord | None = None
        self._on_stop = on_stop
        self._stop_watcher = threading.Event()
        self._thread: threading.Thread | None = None
        self._armed = True

    # -- state -------------------------------------------------------------
    @property
    def stopped(self) -> bool:
        return self._record is not None

    @property
    def record(self) -> StopRecord | None:
        return self._record

    def state(self) -> dict[str, object]:
        record = self._record
        return {
            "armed": self._armed,
            "triggered": record is not None,
            "reason": record.reason if record else None,
            "source": record.source if record else None,
            "detail": record.detail if record else None,
            "kill_file": str(self.kill_file) if self.kill_file else None,
            "at": round(record.at - self.started_at, 2) if record else None,
        }

    # -- tripping ----------------------------------------------------------
    def trigger(self, reason: str, source: str, detail: str = "") -> StopRecord:
        """Trip the latch. Safe to call from any thread, idempotent."""
        with self._lock:
            if self._record is not None:
                return self._record
            record = StopRecord(reason=reason, source=source, detail=detail, at=time.time())
            self._record = record
        # Announce the stop before cancelling, so the audit trail shows the
        # kill before the tool result it interrupted.
        if self._on_stop:
            try:
                self._on_stop(record)
            except Exception:
                pass
        self.token.cancel(f"{reason} ({source})")
        return record

    def checkpoint(self) -> None:
        """Raise if the run must not continue. Called before every step."""
        record = self._record
        if record is not None:
            raise RunAborted(record)

    # -- watchers ----------------------------------------------------------
    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._watch, name="agw-kill-watcher", daemon=True)
        self._thread.start()

    def _watch(self) -> None:
        while not self._stop_watcher.wait(self.poll_interval):
            if self.stopped:
                return
            if self.kill_file is not None:
                try:
                    if self.kill_file.exists():
                        detail = ""
                        try:
                            detail = self.kill_file.read_text(encoding="utf-8", errors="replace").strip()[:200]
                        except OSError:
                            pass
                        self.trigger("kill_file", str(self.kill_file), detail or "KILL file present")
                        return
                except OSError:
                    pass
            if self.watch_env and os.environ.get("AGW_KILL_SWITCH", "").strip().lower() in (
                "1",
                "true",
                "yes",
                "on",
            ):
                self.trigger("kill_env", "AGW_KILL_SWITCH", "environment variable set")
                return
            if self.max_runtime_s is not None and time.time() - self.started_at > self.max_runtime_s:
                self.trigger(
                    "budget_time",
                    "wall clock",
                    f"exceeded {self.max_runtime_s}s",
                )
                return

    def shutdown(self) -> None:
        self._stop_watcher.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)

    def disarm_for_test(self) -> None:
        """Used by tests that assert on cancellation without arming the file watcher."""
        self._armed = False
