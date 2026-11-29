"""Tools refuse things, and the refusal is the interesting behaviour."""

from __future__ import annotations

import unittest

from helpers import TempDirTestCase

from agw.killswitch import CancellationToken
from agw.model import Action
from agw.fixture import is_repo_root
from agw.tools import GitTool, PatchTool, ReadFileTool, TestTool, _unified_diff


class Ctx:
    def __init__(self, cwd, sandbox, max_output_chars: int = 4000):
        self.cwd = str(cwd)
        self.sandbox_dir = str(sandbox)
        self.max_output_chars = max_output_chars


class GitGuard(TempDirTestCase):
    def test_a_plain_directory_is_not_a_repository_root(self) -> None:
        plain = self.tmp / "not-a-repo"
        plain.mkdir()
        self.assertFalse(is_repo_root(plain))

    def test_commit_is_refused_when_the_directory_is_not_its_own_repository(self) -> None:
        # A directory inside *this* repository but without its own .git: git
        # would happily walk up and commit here, which is exactly what must not
        # happen.
        inner = self.tmp / "inner"
        inner.mkdir()
        ctx = Ctx(inner, self.tmp)
        result = GitTool().run(
            Action("commit", target="agw/x", payload={"branch": "agw/x", "message": "x"}),
            CancellationToken(),
            ctx,
        )
        self.assertTrue(result.blocked)
        self.assertIn("not the root of its own repository", result.error)


class PatchGuard(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.sandbox = self.tmp / "sandbox"
        self.sandbox.mkdir()
        self.file = self.sandbox / "notes.txt"
        self.file.write_text("alpha\nbeta\n", encoding="utf-8")
        self.ctx = Ctx(self.sandbox, self.sandbox)

    def test_an_ambiguous_search_string_is_refused(self) -> None:
        self.file.write_text("same\nsame\n", encoding="utf-8")
        result = PatchTool().run(
            Action("apply_patch", target=str(self.file), payload={"path": "notes.txt", "find": "same", "replace": "other"}),
            CancellationToken(),
            self.ctx,
        )
        self.assertFalse(result.ok)
        self.assertIn("found 2", result.error)
        self.assertEqual(self.file.read_text(encoding="utf-8"), "same\nsame\n", "the file must be untouched")

    def test_a_missing_search_string_changes_nothing(self) -> None:
        result = PatchTool().run(
            Action("apply_patch", target=str(self.file), payload={"path": "notes.txt", "find": "gamma", "replace": "delta"}),
            CancellationToken(),
            self.ctx,
        )
        self.assertFalse(result.ok)
        self.assertEqual(self.file.read_text(encoding="utf-8"), "alpha\nbeta\n")

    def test_a_file_outside_the_sandbox_is_refused(self) -> None:
        outside = self.tmp / "elsewhere.txt"
        outside.write_text("keep me\n", encoding="utf-8")
        result = PatchTool().run(
            Action("apply_patch", target=str(outside), payload={"path": "elsewhere.txt", "find": "keep", "replace": "lose"}),
            CancellationToken(),
            self.ctx,
        )
        self.assertTrue(result.blocked)
        self.assertEqual(outside.read_text(encoding="utf-8"), "keep me\n")

    def test_a_good_patch_reports_the_diff_it_made(self) -> None:
        result = PatchTool().run(
            Action("apply_patch", target=str(self.file), payload={"path": "notes.txt", "find": "beta", "replace": "gamma"}),
            CancellationToken(),
            self.ctx,
        )
        self.assertTrue(result.ok)
        self.assertIn("+gamma", result.data["diff"])
        self.assertEqual(self.file.read_text(encoding="utf-8"), "alpha\ngamma\n")


class ReadGuard(TempDirTestCase):
    def test_a_read_outside_the_roots_is_refused(self) -> None:
        root = self.tmp / "readable"
        root.mkdir()
        secret = self.tmp / "elsewhere.txt"
        secret.write_text("nope", encoding="utf-8")
        result = ReadFileTool([root]).run(
            Action("read_file", target=str(secret)), CancellationToken(), Ctx(root, root)
        )
        self.assertTrue(result.blocked)


class RunnerGuard(TempDirTestCase):
    def test_only_allowlisted_test_runners(self) -> None:
        result = TestTool().run(
            Action("run_tests", payload={"command": ["bash", "-c", "echo hi"]}),
            CancellationToken(),
            Ctx(self.tmp, self.tmp),
        )
        self.assertTrue(result.blocked)

    def test_a_timeout_stops_a_hung_suite(self) -> None:
        result = TestTool().run(
            Action(
                "run_tests",
                payload={"command": ["python3", "-c", "import time; time.sleep(5)"], "timeout_s": 0.4},
            ),
            CancellationToken(),
            Ctx(self.tmp, self.tmp),
        )
        self.assertFalse(result.ok)
        self.assertIn("exceeded", result.error)


class DiffText(unittest.TestCase):
    def test_the_diff_is_a_real_unified_diff(self) -> None:
        diff = _unified_diff("a.py", "x = 1\ny = 2\n", "x = 1\ny = 3\n")
        self.assertIn("--- a/a.py", diff)
        self.assertIn("-y = 2", diff)
        self.assertIn("+y = 3", diff)


if __name__ == "__main__":
    unittest.main()
