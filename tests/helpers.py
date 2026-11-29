"""Shared helpers for the test suite."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agw.config import build_config, Budgets  # noqa: E402
from agw.runtime import RunContext, make_run_paths  # noqa: E402


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="agw-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


def make_context(tmp: Path, *, task: str = "test", cwd: Path | None = None, **kwargs) -> RunContext:
    cfg = build_config(ROOT, tmp / "runs")
    # Keep every artefact of a test run inside the test's temporary directory.
    cfg.traces_dir = tmp / "traces"
    cfg.reports_dir = tmp / "reports"
    cfg.budgets = Budgets(**{**cfg.budgets.as_dict(), **kwargs.pop("budgets", {})})
    cfg.sandbox_dir = kwargs.pop("sandbox_dir", tmp / "sandbox")
    cfg.sandbox_dir.mkdir(parents=True, exist_ok=True)
    for key, value in kwargs.items():
        setattr(cfg, key, value)
    paths = make_run_paths(cfg, task)
    ctx = RunContext(cfg, paths, cwd=cwd or cfg.sandbox_dir, echo=False)
    return ctx
