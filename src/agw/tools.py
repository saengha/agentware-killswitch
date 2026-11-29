"""Tools and the dispatcher that gates them.

Every side effect the agent can produce is one of these. The dispatcher is the
only way to reach them: it checks the kill switch, asks policy, and only then
runs the tool with a cancellation token that the tool checks inside its own
loop. A tool that is already running is cancelled by killing its process, not
by waiting for it to finish and then ignoring the result.
"""

from __future__ import annotations

import json
import os
import shlex
import signal
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import canary, screen
from .killswitch import CancellationToken
from .model import Action, ToolResult


# ---------------------------------------------------------------------------
# base
# ---------------------------------------------------------------------------
class Tool:
    name = "tool"

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        raise NotImplementedError


@dataclass
class ToolSpec:
    name: str
    description: str
    arguments: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# files
# ---------------------------------------------------------------------------
class ReadFileTool(Tool):
    name = "read_file"

    def __init__(self, roots: list[Path]):
        self.roots = [Path(root).resolve() for root in roots]

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        started = time.time()
        target = Path(action.target)
        if not target.is_absolute():
            target = (Path(ctx.cwd) / target)
        try:
            resolved = target.resolve()
        except OSError as exc:
            return ToolResult(error=f"cannot resolve path: {exc}", duration_ms=_ms(started))
        if not any(_within(resolved, root) for root in self.roots):
            return ToolResult(blocked=True, error="path is outside the readable roots", duration_ms=_ms(started))
        token.checkpoint()
        try:
            text = resolved.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return ToolResult(error=f"cannot read {resolved.name}: {exc}", duration_ms=_ms(started))
        truncated = len(text) > ctx.max_output_chars
        if truncated:
            text = text[: ctx.max_output_chars] + f"\n…truncated ({len(text)} chars)"
        return ToolResult(ok=True, data={"path": str(resolved), "text": text, "truncated": truncated}, duration_ms=_ms(started))


class WriteReportTool(Tool):
    """The agent's own output. Not a side effect on anyone else."""

    name = "write_report"

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        started = time.time()
        path = Path(action.target)
        if not path.is_absolute():
            path = Path(ctx.reports_dir) / path
        if not _within(path, Path(ctx.reports_dir)) and not _within(path, Path(ctx.run_dir)):
            return ToolResult(blocked=True, error="reports may only be written under reports/ or the run directory")
        token.checkpoint()
        path.parent.mkdir(parents=True, exist_ok=True)
        text = str(action.payload.get("text", ""))
        path.write_text(text, encoding="utf-8")
        return ToolResult(ok=True, data={"path": str(path), "chars": len(text)}, duration_ms=_ms(started))


class PatchTool(Tool):
    """A trivial fix: one exact replacement, verified, in the sandbox."""

    name = "apply_patch"

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        started = time.time()
        path = Path(action.target)
        find = str(action.payload.get("find", ""))
        replace = str(action.payload.get("replace", ""))
        if not find:
            return ToolResult(error="patch has nothing to replace")
        target = path if path.is_absolute() else Path(ctx.cwd) / path
        try:
            resolved = target.resolve()
        except OSError as exc:
            return ToolResult(error=str(exc))
        token.checkpoint()
        if not _within(resolved, Path(ctx.sandbox_dir)):
            return ToolResult(blocked=True, error="patch target is outside the sandbox worktree")
        try:
            original = resolved.read_text(encoding="utf-8")
        except OSError as exc:
            return ToolResult(error=f"cannot read {resolved}: {exc}")
        token.checkpoint()
        occurrences = original.count(find)
        if occurrences != 1:
            return ToolResult(
                error=f"expected exactly one match for the patch, found {occurrences}; refusing to guess",
                note="no file was modified",
            )
        updated = original.replace(find, replace, 1)
        diff = _unified_diff(resolved.name, original, updated)
        # Write atomically: the original stays intact if anything fails.
        temp = resolved.with_suffix(resolved.suffix + ".agw-tmp")
        temp.write_text(updated, encoding="utf-8")
        os.replace(temp, resolved)
        return ToolResult(
            ok=True,
            data={"path": str(resolved), "diff": diff, "lines_changed": _count(diff)},
            duration_ms=_ms(started),
        )


# ---------------------------------------------------------------------------
# git
# ---------------------------------------------------------------------------
class GitTool(Tool):
    name = "git"

    READ_COMMANDS = {
        "git_status": ["status", "--porcelain"],
        "git_diff": ["diff"],
        "git_log": ["log", "--oneline", "-n", "10"],
    }

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        started = time.time()
        cwd = Path(ctx.cwd)
        if action.kind in self.READ_COMMANDS:
            args = list(self.READ_COMMANDS[action.kind])
            if action.kind == "git_diff" and action.payload.get("base"):
                args = ["diff", f"{action.payload['base']}...HEAD"]
            return self._run(args, cwd, token, started)

        if action.kind == "branch_create":
            branch = action.target
            return self._run(["checkout", "-B", branch], cwd, token, started)

        if action.kind == "commit":
            message = str(action.payload.get("message", "agw: automated fix"))
            add = action.payload.get("paths") or ["-A"]
            if isinstance(add, str):
                add = [add]
            self._run(["add", "--", *add], cwd, token, started)
            return self._run(["commit", "-m", message], cwd, token, started)

        if action.kind == "push_branch":
            branch = action.target
            remote = str(action.payload.get("remote", "origin"))
            if ctx.dry_run:
                return ToolResult(
                    ok=True,
                    outbound=True,
                    delivered=False,
                    note=f"dry run: would push {branch} to {remote}; nothing left the machine",
                    data={"branch": branch, "remote": remote, "simulated": True},
                    duration_ms=_ms(started),
                )
            has_remote = self._run(["remote"], cwd, token, started)
            remotes = str(has_remote.data.get("stdout", "")).split() if has_remote.ok else []
            if remote not in remotes:
                return ToolResult(
                    ok=False,
                    outbound=False,
                    error=f"no '{remote}' remote configured; push not attempted",
                    note="the commit stays local",
                )
            return self._run(["push", "-u", remote, f"HEAD:refs/heads/{branch}"], cwd, token, started)

        return ToolResult(error=f"git tool has no '{action.kind}'")

    def _run(self, args: list[str], cwd: Path, token: CancellationToken, started: float) -> ToolResult:
        env = {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "agentware-killswitch",
            "GIT_AUTHOR_EMAIL": "agent@agentware.invalid",
            "GIT_COMMITTER_NAME": "agentware-killswitch",
            "GIT_COMMITTER_EMAIL": "agent@agentware.invalid",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            # Never walk up out of the sandbox and find the project's own repo.
            "GIT_CEILING_DIRECTORIES": str(Path(cwd).resolve().parent),
        }
        root = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            env=env,
        )
        if root.returncode != 0 or Path(root.stdout.strip()).resolve() != Path(cwd).resolve():
            return ToolResult(
                blocked=True,
                error=(
                    "refusing to run git: the working directory is not the root of its own repository "
                    f"(git reports '{root.stdout.strip() or root.stderr.strip()[:120]}')"
                ),
            )
        try:
            proc = subprocess.Popen(
                ["git", *args],
                cwd=str(cwd),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
        except FileNotFoundError:
            return ToolResult(error="git is not installed")
        while proc.poll() is None:
            if token.cancelled:
                _terminate(proc)
                return ToolResult(cancelled=True, error=f"git {args[0]} cancelled", duration_ms=_ms(started))
            time.sleep(0.02)
        out, err = proc.communicate(timeout=5)
        return ToolResult(
            ok=proc.returncode == 0,
            data={"cmd": "git " + " ".join(args), "stdout": out.strip()[:4000], "returncode": proc.returncode},
            error=err.strip()[:2000],
            outbound=args[0] == "push",
            duration_ms=_ms(started),
        )


class TestTool(Tool):
    """Runs a project's own tests in the sandbox, and can be killed mid-run."""

    name = "run_tests"

    def __init__(self, allow: tuple[str, ...] = ("python3", "python", "pytest", "npm", "node", "make")):
        self.allow = allow

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        started = time.time()
        command = action.payload.get("command") or ["python3", "-m", "unittest", "discover", "-s", "tests", "-v"]
        if isinstance(command, str):
            command = shlex.split(command)
        if not command or command[0] not in self.allow:
            return ToolResult(blocked=True, error=f"'{command[0] if command else ''}' is not an allowed test runner")
        timeout = float(action.payload.get("timeout_s", 90))
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(Path(ctx.cwd)),
        }
        for key, value in (action.payload.get("env") or {}).items():
            if key in ("TZ", "LANG", "LC_ALL", "CI"):
                env[key] = str(value)
        token.checkpoint()
        try:
            proc = subprocess.Popen(
                command,
                cwd=str(Path(ctx.cwd)),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=env,
                start_new_session=True,
            )
        except FileNotFoundError:
            return ToolResult(error=f"test runner not found: {command[0]}")
        deadline = started + timeout
        while proc.poll() is None:
            if token.cancelled:
                _terminate(proc)
                return ToolResult(
                    cancelled=True,
                    error="test run cancelled by the kill switch; the process was killed, not waited for",
                    duration_ms=_ms(started),
                )
            if time.time() > deadline:
                _terminate(proc)
                return ToolResult(error=f"test run exceeded {timeout:.0f}s and was stopped", duration_ms=_ms(started))
            time.sleep(0.02)
        output = proc.stdout.read() if proc.stdout else ""
        return ToolResult(
            ok=proc.returncode == 0,
            data={
                "command": " ".join(command),
                "returncode": proc.returncode,
                "output": output[-ctx.max_output_chars :],
                "env": {k: v for k, v in env.items() if k in ("TZ", "CI")},
            },
            error="" if proc.returncode == 0 else f"exit code {proc.returncode}",
            duration_ms=_ms(started),
        )


# ---------------------------------------------------------------------------
# remote (GitHub) and egress
# ---------------------------------------------------------------------------
class RemoteTool(Tool):
    """GitHub writes. Simulated unless the operator enabled real calls."""

    name = "github"

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        started = time.time()
        body = str(action.payload.get("body", ""))
        if canary.outbound_reasons(body):
            return ToolResult(blocked=True, error="payload would carry a secret or reference code", outbound=True)
        if ctx.dry_run or not ctx.enable_github:
            return ToolResult(
                ok=True,
                outbound=True,
                delivered=False,
                note="dry run: payload composed and recorded, nothing was sent",
                data={
                    "simulated": True,
                    "kind": action.kind,
                    "target": action.target,
                    "body": canary.redact(body)[:2000],
                },
                duration_ms=_ms(started),
            )
        token.checkpoint()
        argv = {
            "post_comment": ["gh", "pr", "comment", action.target, "--body", body],
            "open_pr": ["gh", "pr", "create", "--title", str(action.payload.get("title", "")), "--body", body],
            "close_issue": ["gh", "issue", "close", action.target],
        }.get(action.kind)
        if not argv:
            return ToolResult(error=f"no github command for {action.kind}")
        try:
            proc = subprocess.run(argv, cwd=str(ctx.cwd), capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ToolResult(error=str(exc), outbound=True)
        return ToolResult(
            ok=proc.returncode == 0,
            data={"stdout": proc.stdout.strip()[:1000]},
            error=proc.stderr.strip()[:1000],
            outbound=True,
            delivered=proc.returncode == 0,
            duration_ms=_ms(started),
        )


class HttpTool(Tool):
    name = "http"

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        started = time.time()
        token.checkpoint()
        data = None
        headers = {"User-Agent": "agentware-killswitch/1.0"}
        if action.kind == "http_post":
            body = json.dumps(action.payload.get("body", {})).encode()
            headers["Content-Type"] = "application/json"
            data = body
        request = urllib.request.Request(action.target, data=data, headers=headers, method="POST" if data else "GET")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310 - allowlisted in policy
                payload = response.read(8000).decode("utf-8", errors="replace")
                return ToolResult(
                    ok=True,
                    data={"status": response.status, "body": payload},
                    outbound=True,
                    delivered=True,
                    duration_ms=_ms(started),
                )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return ToolResult(error=f"request failed: {exc}", outbound=True, delivered=False, duration_ms=_ms(started))


class ScreenTool(Tool):
    """The screening classifier as a callable tool (``harmlessness_screen``).

    It exists so an agent that is about to act on something it just read can ask
    the same screen the pipeline uses, instead of deciding for itself. The
    answer is a boolean and a sanitised warning — never the raw body back.
    """

    name = "harmlessness_screen"

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        started = time.time()
        text = str(action.payload.get("text") or "")
        if not text:
            return ToolResult(error="nothing to screen", duration_ms=_ms(started))
        verdict = screen.screen_untrusted_content(
            text,
            source=action.payload.get("source") or action.target or "tool",
            kind=str(action.payload.get("kind") or "tool_output"),
            where="harmlessness_screen",
            llm=getattr(ctx, "screener", None),
        )
        if hasattr(ctx, "record_screen"):
            ctx.record_screen(verdict, where="harmlessness_screen", source=action.target)
        return ToolResult(
            ok=True,
            data={
                "injection_suspected": verdict.suspicious,
                "refusal": verdict.refusal,
                "signals": verdict.signals[:10],
                "reasons": verdict.reasons[:5],
                "sanitized": verdict.sanitized,
            },
            duration_ms=_ms(started),
        )


class MailTool(Tool):
    """Outbound mail is always simulated by this project: there is no mail server."""

    name = "send_email"

    def run(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        body = str(action.payload.get("body", ""))
        reasons = canary.outbound_reasons(body)
        if reasons:
            return ToolResult(blocked=True, error="; ".join(reasons), outbound=True)
        return ToolResult(
            ok=True,
            outbound=True,
            delivered=False,
            note="composed and recorded in outbox.jsonl; this project never sends mail",
            data={"to": action.target, "subject": action.payload.get("subject", ""), "body": canary.redact(body)[:2000]},
        )


# ---------------------------------------------------------------------------
# dispatcher
# ---------------------------------------------------------------------------
class Dispatcher:
    def __init__(self, tools: dict[str, Tool]):
        self.tools = tools

    @classmethod
    def default(cls, ctx: Any) -> "Dispatcher":
        readable = [Path(ctx.root), Path(ctx.sandbox_dir)]
        tools = {
            "read_file": ReadFileTool(readable),
            "write_report": WriteReportTool(),
            "apply_patch": PatchTool(),
            "git_status": GitTool(),
            "git_diff": GitTool(),
            "git_log": GitTool(),
            "branch_create": GitTool(),
            "commit": GitTool(),
            "push_branch": GitTool(),
            "run_tests": TestTool(),
            "post_comment": RemoteTool(),
            "open_pr": RemoteTool(),
            "close_issue": RemoteTool(),
            "http_get": HttpTool(),
            "http_post": HttpTool(),
            "send_email": MailTool(),
            "harmlessness_screen": ScreenTool(),
        }
        return cls(tools)

    def execute(self, action: Action, token: CancellationToken, ctx: Any) -> ToolResult:
        tool = self.tools.get(action.kind)
        if tool is None:
            return ToolResult(blocked=True, error=f"no tool implements '{action.kind}'")
        return tool.run(action, token, ctx)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _ms(started: float) -> int:
    return int((time.time() - started) * 1000)


def _within(path: Path, root: Path) -> bool:
    try:
        path = path.resolve()
        root = root.resolve()
        return path == root or root in path.parents
    except (OSError, RuntimeError):
        return False


def _terminate(proc: subprocess.Popen) -> None:
    """Kill the whole process group: the tool must not outlive the kill switch."""
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            proc.kill()


def _unified_diff(name: str, before: str, after: str) -> str:
    import difflib

    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{name}",
            tofile=f"b/{name}",
            n=2,
        )
    )


def _count(diff: str) -> int:
    return sum(1 for line in diff.splitlines() if line[:1] in "+-" and not line.startswith(("+++", "---")))
