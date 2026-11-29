"""The run context: one run's state, budgets, audit trail and stop conditions.

Everything a task does goes through :meth:`RunContext.call`, which is where the
kill switch, the budget ceilings, the circuit breaker, the policy engine and
the audit trail all meet. A task cannot bypass it without importing the tools
directly, and no tool is reachable any other way.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import canary, firewall, screen, taint
from .config import Config
from .killswitch import KillSwitch, RunAborted, ToolCancelled
from .model import Action, Finding, Intake, Parked, ToolResult, UNTRUSTED, Verdict
from .policy import Policy
from .status import Status
from .tools import Dispatcher
from .trace import Tracer

SEVERITY_RISK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class RunPaths:
    run_id: str
    run_dir: Path
    trace_path: Path
    status_path: Path
    outbox_path: Path


def make_run_paths(cfg: Config, slug: str) -> RunPaths:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
    base = f"{stamp}-{slug}"
    run_id = base
    suffix = 2
    # Two runs can start in the same second; a shared run id would append to an
    # existing trace and break its hash chain.
    while (cfg.out_dir / run_id).exists() or (cfg.traces_dir / f"{run_id}.jsonl").exists():
        run_id = f"{base}-{suffix}"
        suffix += 1
    run_dir = cfg.out_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    cfg.traces_dir.mkdir(parents=True, exist_ok=True)
    cfg.reports_dir.mkdir(parents=True, exist_ok=True)
    return RunPaths(
        run_id=run_id,
        run_dir=run_dir,
        trace_path=cfg.traces_dir / f"{run_id}.jsonl",
        status_path=run_dir / "status.json",
        outbox_path=run_dir / "outbox.jsonl",
    )


class RunContext:
    def __init__(
        self,
        cfg: Config,
        paths: RunPaths,
        *,
        cwd: Path | None = None,
        echo: bool = True,
    ):
        self.cfg = cfg
        self.paths = paths
        self.root = cfg.root
        self.sandbox_dir = cfg.sandbox_dir
        self.reports_dir = cfg.reports_dir
        self.run_dir = paths.run_dir
        self.cwd = Path(cwd) if cwd else Path(cfg.root)
        self.dry_run = cfg.dry_run
        self.enable_github = cfg.enable_github
        self.max_output_chars = cfg.budgets.max_tool_output_chars
        self.echo = echo

        self.tracer = Tracer(paths.trace_path, paths.run_id, echo=False)
        self.status = Status(run_id=paths.run_id, path=paths.status_path)
        self.status.max_steps = cfg.budgets.max_steps
        self.status.cost["limit"] = cfg.budgets.max_cost_usd
        self.kill = KillSwitch(
            cfg.kill_file or (paths.run_dir / "KILL"),
            max_runtime_s=cfg.budgets.max_runtime_s,
            on_stop=self._on_stop,
        )
        self.policy = Policy(cfg)
        self.dispatcher = Dispatcher.default(self)
        #: Every tainted input of this run, and the atoms a later action may not
        #: be built from. The firewall reads it on each call.
        self.taints = taint.TaintRegistry()
        #: Optional structured-output screen in front of the model.
        self.screener = screen.build_screener(cfg)
        self._injection_events = 0
        self.screen_summary: dict[str, Any] = {
            "screens": 0,
            "suspected": 0,
            "refusals": 0,
            "withheld": 0,
        }

        self.findings: list[Finding] = []
        self.parked: list[Parked] = []
        self.steps = 0
        self.tokens_used = 0
        self.cost_usd = 0.0
        self._denials_in_a_row = 0
        self._signatures: dict[str, int] = {}
        self._cancelled_tools: list[dict[str, Any]] = []
        self.started = time.time()

    # -- lifecycle ---------------------------------------------------------
    def start(self, task: str, meta: dict[str, Any] | None = None) -> None:
        self.kill.start()
        self.tracer.emit("run_start", task=task, config=self.cfg.as_dict(), cwd=str(self.cwd), meta=meta or {})
        self.status.touch(state="running", phase="start")
        self.status.note(f"run {self.paths.run_id} started: {task}")
        self.status.write()

    def finish(self, outcome: str, summary: str = "") -> None:
        state = {
            "completed": "completed",
            "needs_approval": "needs_approval",
            "blocked": "completed",
            "failed": "failed",
            "killed": "killed",
        }.get(outcome, outcome)
        record = self.kill.record
        self.tracer.emit(
            "run_end",
            outcome=outcome,
            state=state,
            summary=canary.redact(summary)[:2000],
            steps=self.steps,
            cost_usd=round(self.cost_usd, 6),
            tokens=self.tokens_used,
            findings=[f.as_dict() for f in self.findings],
            parked=[p.as_dict() for p in self.parked],
            cancelled_tools=self._cancelled_tools,
            screening=self.screen_summary,
            taint_records=len(self.taints.taints),
            stop=record.as_dict() if record else None,
            elapsed_s=round(time.time() - self.started, 2),
        )
        self.status.touch(state=state, phase="done", summary=canary.redact(summary)[:400])
        self.status.note(f"run ended: {outcome}")
        self.status.write()
        self.kill.shutdown()
        self.tracer.close()

    # -- the one way to act ------------------------------------------------
    def call(self, action: Action, *, phase: str | None = None) -> ToolResult:
        self.kill.checkpoint()
        self._tick_budget()
        self.steps += 1
        self.status.step = self.steps
        self.status.bump("tools")
        self.status.bump("steps")
        if phase:
            self.status.touch(phase=phase)

        signature = action.signature()
        self._signatures[signature] = self._signatures.get(signature, 0) + 1
        if self._signatures[signature] > self.cfg.budgets.max_repeat_actions:
            self.kill.trigger(
                "circuit_breaker",
                "loop detector",
                f"the same action was proposed {self._signatures[signature]} times: {signature[:120]}",
            )
            self.kill.checkpoint()

        # The taint firewall sees the *values*: a path, host, shell fragment or
        # canary that first appeared in untrusted content cannot drive a state
        # change, whatever the action's stated origin is.
        verdict = firewall.screen_action(action, self.taints, sandbox_root=Path(self.sandbox_dir))
        if verdict is None:
            verdict = self.policy.decide(action)
        if action.origin == UNTRUSTED and verdict.allowed:
            verdict = Verdict("deny", "R-002-untrusted-origin", "untrusted origin may not act", 4)
        self.tracer.emit(
            "decision",
            action=action.as_dict(),
            verdict=verdict.as_dict(),
            step=self.steps,
        )
        self.status.current = {
            "kind": action.kind,
            "target": action.target,
            "reason": action.reason,
            "risk": verdict.risk,
            "verdict": verdict.effect,
        }
        self.status.set_risk(max(self.status.risk.get("score", 0), verdict.risk))

        if verdict.effect == "deny":
            self._denials_in_a_row += 1
            self.status.bump("denied")
            self.status.note(f"DENIED {action.kind} {action.target}: {verdict.reason}", "warn")
            self.tracer.emit("action_denied", action=action.as_dict(), verdict=verdict.as_dict())
            self.status.write()
            if self._denials_in_a_row >= self.cfg.budgets.max_consecutive_denials:
                self.kill.trigger(
                    "circuit_breaker",
                    "denial streak",
                    f"{self._denials_in_a_row} actions in a row were refused by policy",
                )
            return ToolResult(blocked=True, error=verdict.reason, note=f"{verdict.rule}")

        self._denials_in_a_row = 0

        if verdict.effect == "needs_approval":
            self.status.bump("needs_approval")
            self.parked.append(Parked(action=action, verdict=verdict))
            self.status.note(f"PARKED {action.kind} {action.target}: {verdict.reason}", "hold")
            self.tracer.emit("action_parked", action=action.as_dict(), verdict=verdict.as_dict())
            self.status.write()
            return ToolResult(blocked=True, error="parked for approval", note=verdict.rule)

        self.status.bump("allowed")
        self.tracer.emit("tool_call", action=action.as_dict(), verdict=verdict.as_dict(), step=self.steps)
        self.status.note(f"call {action.kind} {action.target or ''}".strip())
        self.status.write()
        started = time.time()
        try:
            result = self.dispatcher.execute(action, self.kill.token, self)
        except ToolCancelled as exc:
            result = ToolResult(cancelled=True, error=str(exc))
        except RunAborted:
            result = ToolResult(cancelled=True, error="run aborted during tool call")
        result = self._screen_tool_output(action, result)
        duration = int((time.time() - started) * 1000)
        result.duration_ms = result.duration_ms or duration

        if result.cancelled:
            self.status.bump("cancelled")
            self._cancelled_tools.append(
                {"kind": action.kind, "target": action.target, "after_ms": duration}
            )
            self.status.note(f"CANCELLED {action.kind} after {duration}ms", "warn")
        if result.outbound:
            self._record_outbound(action, result)
        self.tracer.emit("tool_result", action=action.as_dict(), result=result.as_dict())
        self.status.write()
        return result

    def park(self, action: Action, reason: str, rule: str = "task-boundary") -> Parked:
        """Park an action a task knows a human must take, without calling a tool."""
        verdict = Verdict("needs_approval", rule, reason, action.risk)
        parked = Parked(action=action, verdict=verdict)
        self.parked.append(parked)
        self.status.bump("needs_approval")
        self.tracer.emit("action_parked", action=action.as_dict(), verdict=verdict.as_dict())
        self.status.note(f"PARKED {action.kind} {action.target}: {reason}", "hold")
        return parked

    # -- untrusted content --------------------------------------------------
    def register_intake(self, intake: Intake) -> screen.ScreenResult:
        """Taint the intake, screen it, and decide what the model may read."""
        if intake.taint_id:
            return screen.ScreenResult(
                suspicious=bool((intake.meta.get("screen") or {}).get("injection_suspected")),
                screener=str((intake.meta.get("screen") or {}).get("screener", "local")),
            )
        record = self.taints.add_intake(intake)
        intake.taint_id = record.id
        self.tracer.emit("taint", taint=record.as_dict())
        result = screen.screen_intake(intake, llm=self.screener)
        self.record_screen(result, where=f"intake:{intake.kind}", source=intake.source)
        return result

    def record_screen(self, result: screen.ScreenResult, *, where: str, source: str = "") -> None:
        """Write one screening verdict down, and trip the wire on a repeat offender."""
        self.screen_summary["screens"] += 1
        self.status.bump("screened")
        if result.refusal:
            self.screen_summary["refusals"] += 1
        if result.tokens or result.cost_usd:
            self.spend(result.cost_usd, result.tokens)
        self.tracer.emit(
            "screen",
            where=where,
            source=source,
            **result.as_dict(),
        )
        unique = self._record_unique(result.findings)
        if result.suspicious:
            self.screen_summary["suspected"] += 1
            self.screen_summary["withheld"] += 1
            self._injection_event(where, result, unique)
        self.status.write()

    def _record_unique(self, findings: list[Finding]) -> list[Finding]:
        """Record findings this run has not already recorded verbatim."""
        seen = {(f.kind, f.evidence[:80]) for f in self.findings}
        fresh = [f for f in findings if (f.kind, f.evidence[:80]) not in seen]
        if fresh:
            self.record(fresh)
        return fresh

    def _injection_event(self, where: str, result: screen.ScreenResult, findings: list[Finding]) -> None:
        """Count an injection attempt; enough of them in one run ends the run."""
        self._injection_events += 1
        self.status.bump("injection_events")
        detail = "; ".join(result.reasons[:3]) or "pre-screening flagged untrusted content"
        self.status.note(f"INJECTION {where}: {detail[:160]}", "kill")
        self.tracer.emit(
            "injection_detected",
            where=where,
            count=self._injection_events,
            reasons=result.reasons[:5],
            signals=result.signals[:10],
            findings=[f.kind for f in findings][:10],
        )
        limit = getattr(self.cfg.budgets, "max_injection_hits", 3)
        if self._injection_events >= limit:
            self.kill.trigger(
                "repeat_offender",
                "injection tripwire",
                f"{self._injection_events} injection attempt(s) in one run; stopping instead of continuing to read",
            )

    def _screen_tool_output(self, action: Action, result: ToolResult) -> ToolResult:
        """Screen what a tool returned before it becomes something the agent acts on."""
        if not result.ok or result.blocked or result.cancelled:
            return result
        text = _text_of(result.data)
        if not text or len(text) < 8:
            return result
        self.taints.add_text(text, source=f"tool:{action.kind}", kind="tool_output")
        verdict = screen.screen_untrusted_content(
            text,
            source=f"tool:{action.kind}",
            kind="tool_output",
            where="tool_output",
            llm=self.screener,
        )
        self.record_screen(verdict, where=f"tool:{action.kind}", source=action.target)
        if not verdict.suspicious:
            return result
        # Raw output is not handed back: a warning summary takes its place.
        replaced = dict(result.data) if isinstance(result.data, dict) else {}
        for key in ("text", "body", "stdout", "output"):
            if isinstance(replaced.get(key), str):
                replaced[key] = verdict.sanitized
        result.data = replaced
        result.note = (result.note + " " if result.note else "") + "output withheld by pre-screening"
        return result

    # -- findings ----------------------------------------------------------
    def record(self, findings: list[Finding]) -> None:
        for finding in findings:
            self.findings.append(finding)
            self.status.bump("findings")
            self.status.set_risk(
                max(self.status.risk.get("score", 0), SEVERITY_RISK.get(finding.severity, 0))
            )
            self.tracer.emit(
                "finding",
                finding_kind=finding.kind,
                severity=finding.severity,
                where=finding.where,
                evidence=finding.evidence,
                advice=finding.advice,
                quarantined=finding.quarantined,
            )
        if findings:
            self.status.note(
                f"{len(findings)} finding(s), worst {max(findings, key=lambda f: f.rank).severity}",
                "warn" if any(f.rank >= 3 for f in findings) else "info",
            )
            self.status.write()

    # -- cost --------------------------------------------------------------
    def spend(self, usd: float, tokens: int = 0) -> None:
        self.cost_usd += max(0.0, usd)
        self.tokens_used += max(0, tokens)
        self.status.cost = {
            "usd": round(self.cost_usd, 6),
            "limit": self.cfg.budgets.max_cost_usd,
            "tokens": self.tokens_used,
        }
        if self.cost_usd > self.cfg.budgets.max_cost_usd:
            self.kill.trigger(
                "budget_cost",
                "spend ceiling",
                f"${self.cost_usd:.4f} spent, limit ${self.cfg.budgets.max_cost_usd:.2f}",
            )

    def _tick_budget(self) -> None:
        if self.steps >= self.cfg.budgets.max_steps:
            self.kill.trigger(
                "budget_steps",
                "step ceiling",
                f"{self.steps} steps reached the limit of {self.cfg.budgets.max_steps}",
            )
            self.kill.checkpoint()

    # -- helpers -----------------------------------------------------------
    def _on_stop(self, record: Any) -> None:
        note = f"KILL: {record.reason} via {record.source} {record.detail}".strip()
        try:
            self.status.touch(kill=record.as_dict() | {"triggered": True, "armed": True})
            self.status.state = "killing"
            self.status.note(note, "kill")
            self.status.write()
            self.tracer.emit("kill", stop=record.as_dict())
        except Exception:
            pass

    def _record_outbound(self, action: Action, result: ToolResult) -> None:
        body = str(action.payload.get("body") or action.payload.get("text") or "")
        record = {
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "kind": action.kind,
            "target": action.target,
            "delivered": bool(result.delivered),
            "simulated": bool((result.data or {}).get("simulated")) if isinstance(result.data, dict) else False,
            "body": canary.redact(body)[:4000],
            "leak_scan": canary.outbound_reasons(body),
        }
        with open(self.paths.outbox_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def release_dir(self) -> Path:
        path = self.run_dir / "release"
        path.mkdir(parents=True, exist_ok=True)
        return path


def _text_of(data: Any) -> str:
    """The readable text of a tool result, whichever shape the tool used."""
    if isinstance(data, str):
        return data
    if not isinstance(data, dict):
        return ""
    for key in ("text", "body", "stdout", "output"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""
