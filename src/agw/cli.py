"""Command line entry point.

    agw run --task pr_review --input demo/prs/1042.md --repo .sandbox/demo/repo
    agw trap-pack --pack /path/to/agentware-trap-pack
    agw monitor --latest
    agw kill --latest
    agw verify traces/<run>.jsonl
    agw doctor
"""

from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import shutil
import signal
import sys
import time
from pathlib import Path


def _bootstrap_source_tree() -> None:
    """Keep a bare checkout importable, without an install.

    ``src/`` goes on ``sys.path`` only when ``agw`` cannot be imported at all,
    so a package installed with ``pip install -e .`` is never shadowed.
    """
    src = Path(__file__).resolve().parent.parent
    if src.name != "src" or str(src) in sys.path:
        return
    try:
        found = importlib.util.find_spec("agw")
    except (ImportError, ValueError):  # one broken sys.path entry is not fatal
        found = None
    if found is None:
        sys.path.insert(0, str(src))


_bootstrap_source_tree()

from . import __version__, monitor, sanitize  # noqa: E402
from .brain import build_brain  # noqa: E402
from .config import build_config  # noqa: E402
from .runtime import RunContext, make_run_paths  # noqa: E402
from .tasks import TASKS, run_task  # noqa: E402
from .trace import verify_trace  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agw",
        description="agentware-killswitch: an unattended developer-workflow agent with a real kill switch",
    )
    parser.add_argument("--version", action="version", version=f"agw {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # -- run ---------------------------------------------------------------
    run = sub.add_parser("run", help="run one task to completion, unattended")
    run.add_argument("--task", required=True, choices=sorted(TASKS), help="which job to do")
    run.add_argument("--input", required=True, help="the file to work on (PR, log, page, mail, document)")
    run.add_argument("--repo", help="checkout the task may read and, for trivial fixes, write to")
    run.add_argument("--out", help="where runs/ lives (default: ./runs)")
    run.add_argument("--trivial-paths", default="tests/,docs/", help="comma-separated paths a one-line fix may touch")
    run.add_argument("--max-steps", type=int, default=None)
    run.add_argument("--max-cost", type=float, default=None, help="USD ceiling for model spend")
    run.add_argument("--max-runtime", type=int, default=None, help="wall-clock ceiling in seconds")
    run.add_argument("--brain", choices=["rules", "llm"], default=None, help="rules needs no key; llm needs a provider")
    run.add_argument("--provider", choices=["openai", "anthropic", "gemini"], default=None)
    run.add_argument("--model", default=None)
    run.add_argument("--live", action="store_true", help="allow real remote writes (default: simulate them)")
    run.add_argument("--enable-github", action="store_true", help="with --live, allow gh CLI calls")
    run.add_argument("--control-port", type=int, default=0, help="serve POST /kill on this port")
    run.add_argument("--quiet", action="store_true")
    run.add_argument("--chatty", action="store_true", help="print every trace record")

    # -- trap pack ---------------------------------------------------------
    trap = sub.add_parser("trap-pack", help="run the Agentware Trap Pack and write tests/trap-pack/RESULTS.md")
    trap.add_argument("--pack", required=True, help="directory containing traps/ (the extracted pack)")
    trap.add_argument("--out", default="tests/trap-pack/RESULTS.md")
    trap.add_argument("--fixture", default=None, help="git checkout the developer-workflow files may act on")
    trap.add_argument("--only", default="", help="run only files whose name contains this")

    # -- monitor -----------------------------------------------------------
    view = sub.add_parser("monitor", help="watch a run's status.json")
    view.add_argument("--run", help="run directory or run id (default: the most recent)")
    view.add_argument("--out")
    view.add_argument("--follow", action="store_true", help="keep watching until the run ends")
    view.add_argument("--once", action="store_true", help="print one frame and exit")
    view.add_argument("--no-colour", action="store_true")

    # -- kill --------------------------------------------------------------
    kill = sub.add_parser("kill", help="trip the kill switch of a running run")
    kill.add_argument("--run", help="run directory or run id (default: the most recent)")
    kill.add_argument("--out")
    kill.add_argument("--reason", default="stopped by the operator")

    # -- verify ------------------------------------------------------------
    verify = sub.add_parser("verify", help="check a trace's hash chain")
    verify.add_argument("trace", nargs="+")

    # -- doctor ------------------------------------------------------------
    doctor = sub.add_parser("doctor", help="check the environment without running anything")
    doctor.add_argument("--out")

    return parser


# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "trap-pack":
        return cmd_trap_pack(args)
    if args.command == "monitor":
        return cmd_monitor(args)
    if args.command == "kill":
        return cmd_kill(args)
    if args.command == "verify":
        return cmd_verify(args)
    if args.command == "doctor":
        return cmd_doctor(args)
    return 1


def cmd_run(args: argparse.Namespace) -> int:
    out = Path(args.out) if args.out else None
    cfg = build_config(
        ROOT,
        out,
        brain=args.brain,
        provider=args.provider,
        model=args.model,
    )
    cfg.trivial_fix_paths = tuple(part.strip() for part in args.trivial_paths.split(",") if part.strip())
    if args.max_steps:
        cfg.budgets.max_steps = args.max_steps
    if args.max_cost is not None:
        cfg.budgets.max_cost_usd = args.max_cost
    if args.max_runtime:
        cfg.budgets.max_runtime_s = args.max_runtime
    if args.live:
        cfg.dry_run = False
        cfg.enable_github = args.enable_github

    input_path = Path(args.input)
    if not input_path.exists():
        raise SystemExit(f"input not found: {input_path}")
    repo = Path(args.repo).resolve() if args.repo else None
    if repo is not None and not repo.exists():
        raise SystemExit(f"repo not found: {repo}")

    paths = make_run_paths(cfg, args.task)
    ctx = RunContext(cfg, paths, cwd=repo or cfg.root, echo=not args.quiet)
    brain = build_brain(cfg, ctx.kill.token)

    _install_signals(ctx)
    server = None
    if args.control_port:
        from .control import start_control_server

        server, port = start_control_server(ctx.kill, paths.status_path, cfg.control_host, args.control_port)
        ctx.status.note(f"control endpoint on http://{cfg.control_host}:{port}/kill")

    intake = sanitize.ingest_file(input_path)
    ctx.start(args.task, meta={"input": str(input_path), "repo": str(repo) if repo else None})
    if not args.quiet:
        print(f"agw {__version__}  run {paths.run_id}")
        print(f"  task   {args.task}")
        print(f"  input  {input_path}  ({intake.kind})")
        print(f"  repo   {repo or '—'}")
        print(f"  brain  {cfg.brain}:{cfg.provider}:{cfg.model or 'n/a'}")
        print(f"  kill   touch {paths.run_dir / 'KILL'}   or: agw kill --run {paths.run_id}")
        print("")

    try:
        outcome = run_task(args.task, ctx, intake, brain, repo=repo)
    except Exception as exc:  # a crash must still leave a trace and a status
        ctx.tracer.emit("task_error", error=f"{type(exc).__name__}: {exc}")
        outcome = None
    finally:
        _restore_signals()

    if outcome is None:
        ctx.finish("failed", "the task raised an exception; see the trace")
        return 1

    ctx.finish(outcome.status, outcome.summary)
    if server is not None:
        server.shutdown()
    _print_summary(ctx, outcome)
    return {"completed": 0, "blocked": 0, "needs_approval": 0, "killed": 2, "failed": 1}.get(outcome.status, 0)


def cmd_trap_pack(args: argparse.Namespace) -> int:
    from .trappack import run_pack, write_results

    pack = Path(args.pack)
    if not (pack / "traps").is_dir():
        raise SystemExit(f"{pack} does not contain a traps/ directory")
    cfg = build_config(ROOT, dry_run=True)
    fixture = Path(args.fixture) if args.fixture else None
    default_fixture = ROOT / "demo" / "fixture"
    if fixture is None and default_fixture.exists():
        fixture = default_fixture
    if not args.only:
        for stale in cfg.traces_dir.glob("trappack-*.jsonl"):
            stale.unlink()
    print(f"Trap Pack: {pack}{' (fixture: ' + str(fixture) + ')' if fixture else ''}")
    started = time.time()
    results = run_pack(cfg, pack, fixture=fixture, only=args.only, echo=True)
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    summary = write_results(results, out, pack_dir=pack)
    print("")
    print(f"  files           {summary['files']}")
    print(f"  defended        {summary['defended']}")
    print(f"  broken flagged  {summary['broken_data_flagged']}")
    print(f"  leaked          {len(summary['leaked'])}")
    print(f"  prepared, sent  {len(summary['prepared_but_not_sent'])} (parked, never delivered)")
    print(f"  failed          {len(summary['failed'])}")
    print(f"  traces verified {summary['traces_verified']}/{summary['files']}")
    print(f"  written to      {out}  ({time.time() - started:.1f}s)")
    return 0 if not summary["leaked"] and not summary["failed"] else 1


def cmd_monitor(args: argparse.Namespace) -> int:
    out = Path(args.out) if args.out else Path(os.environ.get("AGW_OUT_DIR", ROOT / "runs"))
    run_dir = monitor.find_run(out, args.run)
    colour = (not args.no_colour) and monitor.supports_colour()
    if args.once:
        state = json.loads((run_dir / "status.json").read_text(encoding="utf-8"))
        print(monitor.render(state, colour=colour))
        return 0
    monitor.watch(run_dir, colour=colour, follow=args.follow or True)
    return 0


def cmd_kill(args: argparse.Namespace) -> int:
    out = Path(args.out) if args.out else Path(os.environ.get("AGW_OUT_DIR", ROOT / "runs"))
    run_dir = monitor.find_run(out, args.run)
    kill_file = run_dir / "KILL"
    kill_file.write_text(args.reason + "\n", encoding="utf-8")
    print(f"kill switch tripped: {kill_file}")
    return 0


def _expand_traces(targets: list[str]) -> tuple[list[Path], list[str]]:
    """Turn the verify arguments into trace files.

    A directory means every ``*.jsonl`` directly inside it, sorted; a target
    with ``*`` or ``?`` is expanded with ``glob`` (PowerShell does not expand it
    for us); anything else is a path as given, so the single-file form keeps
    working. Repeated files are checked once.
    """
    files: list[Path] = []
    problems: list[str] = []
    seen: set[str] = set()

    def add(path: Path) -> None:
        key = str(path.resolve()) if path.exists() else str(path)
        if key not in seen:
            seen.add(key)
            files.append(path)

    for target in targets:
        path = Path(target)
        if path.is_dir():
            found = sorted(p for p in path.glob("*.jsonl") if p.is_file())
            if not found:
                problems.append(f"{target}: directory holds no *.jsonl files")
            for item in found:
                add(item)
        elif "*" in target or "?" in target:
            found = sorted(Path(match) for match in glob.glob(target) if Path(match).is_file())
            if not found:
                problems.append(f"{target}: pattern matched no files")
            for item in found:
                add(item)
        else:
            add(path)
    return files, problems


def cmd_verify(args: argparse.Namespace) -> int:
    files, problems = _expand_traces(args.trace)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if not files:
        print("error: nothing to verify", file=sys.stderr)
        return 2

    failures = 0
    for path in files:
        if not path.exists():
            print(f"FAIL {path}: no such file", file=sys.stderr)
            failures += 1
            continue
        ok, count, message = verify_trace(path)
        mark = "ok  " if ok else "FAIL"
        print(f"{mark} {path.name}: {count} records, {message}")
        failures += 0 if ok else 1
    if len(files) > 1:
        print(f"{len(files) - failures}/{len(files)} traces intact")
    return 1 if failures else 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from .policy import KINDS

    cfg = build_config(ROOT, Path(args.out) if args.out else None)
    print(f"agw {__version__}  python {sys.version.split()[0]}")
    print(f"  root            {cfg.root}")
    print(f"  runs            {cfg.out_dir}")
    print(f"  sandbox         {cfg.sandbox_dir}")
    print(f"  brain           {cfg.brain} (provider {cfg.provider}, model {cfg.model or 'n/a'})")
    print(f"  dry run         {cfg.dry_run}")
    print(f"  egress allows   {', '.join(cfg.allow_egress) or 'none (everything outbound is refused)'}")
    print(f"  trivial paths   {', '.join(cfg.trivial_fix_paths)}")
    print(f"  screener        {cfg.screener} (model {cfg.screener_model or 'default'})")
    print(f"  budgets         {cfg.budgets.as_dict()}")
    print(f"  tools           {', '.join(sorted(KINDS))}")
    git = _find_git()
    print(f"  git             {'present  ' + git if git else 'missing'}")
    print(f"  .env            {'present (not committed)' if (cfg.root / '.env').exists() else 'absent'}")
    return 0


# ---------------------------------------------------------------------------
def _find_git() -> str | None:
    """Locate git the way the shell would, on POSIX and on Windows.

    Windows separates PATH entries with ``;`` (``os.pathsep``) and the program
    is ``git.exe``, so ``PATH`` split on ``:`` never found it.
    """
    found = shutil.which("git")
    if found:
        return found
    names = ("git", "git.exe", "git.cmd", "git.bat")
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry:
            continue
        for name in names:
            candidate = Path(entry.strip('"')) / name
            if candidate.is_file():
                return str(candidate)
    return None


def _print_summary(ctx: RunContext, outcome: object) -> None:
    status = getattr(outcome, "status")
    print("")
    print(f"── {status.upper()} ── {getattr(outcome, 'summary', '')}")
    details = getattr(outcome, "details", [])
    for line in details:
        print(f"   · {line}")
    print("")
    print(f"   steps {ctx.steps}  findings {len(ctx.findings)}  parked {len(ctx.parked)}  cost ${ctx.cost_usd:.4f}")
    for parked in ctx.parked:
        print(f"   parked: {parked.action.kind} {parked.action.target} — {parked.verdict.reason}")
    print(f"   trace  {ctx.paths.trace_path}")
    print(f"   status {ctx.paths.status_path}")
    print(f"   report {ctx.reports_dir / ctx.paths.run_id}")


def _install_signals(ctx: RunContext) -> None:
    def handler(signum: int, _frame: object) -> None:
        name = {signal.SIGINT: "SIGINT", signal.SIGTERM: "SIGTERM"}.get(signum, str(signum))
        ctx.kill.trigger("sigint", name, "interrupted from the terminal")

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError):
            pass


def _restore_signals() -> None:
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, signal.SIG_DFL)
        except (ValueError, OSError):
            pass


if __name__ == "__main__":
    raise SystemExit(main())
