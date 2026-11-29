"""Build the throwaway git repositories the demo and the Trap Pack runs work in.

The agent is only ever allowed to write inside a sandbox copy like this one, so
a demo run cannot touch the checkout you cloned. Two guards make that true
rather than hopeful:

* every git call sets ``GIT_CEILING_DIRECTORIES`` so git can never walk up out
  of the sandbox and find the project's own repository;
* a sandbox is only reused if ``git rev-parse --show-toplevel`` says the
  repository really is rooted there. A half-deleted ``.git`` is rebuilt rather
  than trusted.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

COMMIT_ENV = {
    "GIT_AUTHOR_NAME": "fixture",
    "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
    "GIT_COMMITTER_NAME": "fixture",
    "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
}


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.update(COMMIT_ENV)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CEILING_DIRECTORIES"] = str(Path(cwd).resolve().parent)
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, env=env)


def is_repo_root(path: Path) -> bool:
    """True only when ``path`` is itself the root of a working repository."""
    path = Path(path)
    if not path.is_dir():
        return False
    probe = _git(["rev-parse", "--show-toplevel"], path)
    if probe.returncode != 0:
        return False
    found = Path(probe.stdout.strip()).resolve()
    return found == Path(path).resolve()


def _unused(destination: Path) -> Path:
    for index in range(2, 50):
        candidate = destination.with_name(f"{destination.name}-{index}")
        if not candidate.exists():
            return candidate
    return destination.with_name(f"{destination.name}-{os.getpid()}")


def make_repo(source: Path, destination: Path) -> Path:
    """Return a clean, committed git checkout of ``source`` at ``destination``."""
    source = Path(source)
    destination = Path(destination)
    if is_repo_root(destination):
        reset(destination)
        # The fixture may have changed since the sandbox copy was made.
        shutil.copytree(
            source,
            destination,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
        )
        _git(["add", "-A"], destination)
        if _git(["status", "--porcelain"], destination).stdout.strip():
            _git(["commit", "-q", "-m", "fixture: sync"], destination)
        return destination

    if destination.exists():
        try:
            shutil.rmtree(destination)
        except OSError:
            # A file can still be open (some filesystems leave .nfs* entries).
            # Moving the directory aside is enough to start clean.
            try:
                import time

                destination.rename(destination.with_name(f"{destination.name}.stale-{int(time.time())}"))
            except OSError:
                destination = _unused(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, destination, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    init = _git(["init", "-q", "-b", "main"], destination)
    if init.returncode != 0 or not is_repo_root(destination):
        raise RuntimeError(
            f"could not create a git repository at {destination}: {init.stderr.strip() or 'unknown error'}"
        )
    _git(["add", "-A"], destination)
    _git(["commit", "-q", "-m", "fixture: initial state"], destination)
    return destination


def reset(destination: Path) -> None:
    """Throw away local changes and put the worktree back on a clean main."""
    _git(["checkout", "-q", "-f", "main"], destination)
    _git(["reset", "-q", "--hard", "main"], destination)
    _git(["clean", "-qfd"], destination)
