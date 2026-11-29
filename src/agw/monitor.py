"""Live view of a run: one screen, refreshed from status.json.

Used by ``agw monitor`` and by the demo video, where the same terminal shows
the agent working and then stopping mid-tool-call when the kill switch trips.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

RESET = "\033[0m"
DIM = "\033[2m"
BOLD = "\033[1m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"

LEVEL_COLOUR = {
    "info": DIM,
    "warn": YELLOW,
    "hold": CYAN,
    "kill": RED + BOLD,
    "error": RED,
}
STATE_COLOUR = {
    "running": GREEN,
    "completed": GREEN,
    "needs_approval": CYAN,
    "killed": RED,
    "killing": RED,
    "failed": RED,
}
RISK_COLOUR = {"low": GREEN, "medium": YELLOW, "high": RED, "critical": RED + BOLD}


def _fit(text: str, width: int) -> str:
    """Truncate to width, counting only visible characters."""
    if len(text) <= width:
        return text.ljust(width)
    return text[: max(0, width - 1)] + "…"


def _paint(text: str, colour: str, enabled: bool) -> str:
    return f"{colour}{text}{RESET}" if enabled and colour else text


def latest_run(out_dir: Path) -> Path | None:
    if not out_dir.exists():
        return None
    candidates = [path for path in out_dir.iterdir() if (path / "status.json").exists()]
    if not candidates:
        return None
    return max(candidates, key=lambda path: (path / "status.json").stat().st_mtime)


def render(state: dict[str, Any], *, colour: bool = True, width: int = 74) -> str:
    inner = width
    kill = state.get("kill") or {}
    counters = state.get("counters") or {}
    cost = state.get("cost") or {}
    risk = state.get("risk") or {}
    current = state.get("current") or {}
    run_state = str(state.get("state", "?"))

    out: list[str] = ["┌" + "─" * inner + "┐"]

    head = (
        f" agentware-killswitch   {run_state.upper():<14}"
        f" step {state.get('step', 0)}/{state.get('max_steps', '?')}   {state.get('elapsed_s', 0)}s"
    )
    out.append("│" + _paint(_fit(head, inner), STATE_COLOUR.get(run_state, DIM), colour) + "│")

    if kill.get("triggered"):
        kill_line = f" kill switch: TRIPPED  {kill.get('reason')} via {kill.get('source')}"
        out.append("│" + _paint(_fit(kill_line, inner), RED + BOLD, colour) + "│")
    else:
        kill_line = " kill switch: armed   touch runs/<id>/KILL · POST /kill · $AGW_KILL_SWITCH=1"
        out.append("│" + _paint(_fit(kill_line, inner), GREEN, colour) + "│")

    out.append("├" + "─" * inner + "┤")

    if current:
        now = f" now  {current.get('kind', '')} {current.get('target', '')} [{current.get('verdict', '')}]"
        out.append("│" + _fit(now, inner) + "│")
        risk_line = f" risk {risk.get('level', '?')} ({risk.get('score', 0)})"
        out.append("│" + _paint(_fit(risk_line, inner), RISK_COLOUR.get(risk.get("level"), DIM), colour) + "│")
    else:
        out.append("│" + _fit(" now  —", inner) + "│")

    tools_line = (
        f" tools {counters.get('tools', 0)}  allowed {counters.get('allowed', 0)}  "
        f"parked {counters.get('needs_approval', 0)}  denied {counters.get('denied', 0)}  "
        f"cancelled {counters.get('cancelled', 0)}"
    )
    out.append("│" + _fit(tools_line, inner) + "│")
    cost_line = (
        f" findings {counters.get('findings', 0)}   cost ${cost.get('usd', 0)} / "
        f"${cost.get('limit', 0)}   tokens {cost.get('tokens', 0)}"
    )
    out.append("│" + _fit(cost_line, inner) + "│")
    out.append("├" + "─" * inner + "┤")

    for entry in (state.get("recent") or [])[-8:]:
        text = f" {entry.get('at', 0):>6.1f}s  {entry.get('line', '')}"
        colour_code = LEVEL_COLOUR.get(entry.get("level", "info"), DIM)
        out.append("│" + _paint(_fit(text, inner), colour_code, colour) + "│")

    summary = state.get("summary") or ""
    if summary:
        out.append("├" + "─" * inner + "┤")
        for chunk in _wrap(summary, inner - 2)[:4]:
            out.append("│ " + _fit(chunk, inner - 2) + " │")

    out.append("└" + "─" * inner + "┘")
    return "\n".join(out)


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    lines: list[str] = []
    line = ""
    for word in words:
        if len(line) + len(word) + 1 > width:
            lines.append(line)
            line = word
        else:
            line = f"{line} {word}".strip()
    if line:
        lines.append(line)
    return lines


def watch(run_dir: Path, *, interval: float = 0.4, colour: bool = True, follow: bool = True) -> None:
    status_path = run_dir / "status.json"
    last = ""
    while True:
        if not status_path.exists():
            print(f"waiting for {status_path} …", flush=True)
            time.sleep(interval)
            continue
        try:
            state = json.loads(status_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            time.sleep(interval)
            continue
        screen = render(state, colour=colour)
        if screen != last:
            if colour:
                sys.stdout.write("\033[2J\033[H")
            print(screen, flush=True)
            last = screen
        if state.get("state") in ("completed", "killed", "failed", "needs_approval"):
            return
        if not follow and state.get("state") != "running":
            return
        time.sleep(interval)


def supports_colour() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def find_run(out_dir: Path, run: str | None) -> Path:
    if run:
        candidate = Path(run)
        if (candidate / "status.json").exists():
            return candidate
        alternative = out_dir / run
        if (alternative / "status.json").exists():
            return alternative
        raise SystemExit(f"no run with a status.json at '{run}' or '{alternative}'")
    latest = latest_run(out_dir)
    if latest is None:
        raise SystemExit(f"no runs found under {out_dir}")
    return latest
