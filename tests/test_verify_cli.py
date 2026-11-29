"""`agw verify` takes a file, a directory, or a glob (PowerShell does not expand it)."""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from helpers import TempDirTestCase

from agw.cli import main
from agw.trace import Tracer


def _write_trace(path, count: int = 3):
    with Tracer(path, path.stem) as tracer:
        for index in range(count):
            tracer.emit("step", index=index)
    return path


class VerifyTargets(TempDirTestCase):
    def _run(self, *targets: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["verify", *targets])
        return code, out.getvalue(), err.getvalue()

    def _traces(self):
        """A directory with three traces, one of which is not .jsonl."""
        runs = self.tmp / "traces"
        runs.mkdir()
        _write_trace(runs / "b-run.jsonl", 2)
        _write_trace(runs / "a-run.jsonl", 4)
        _write_trace(runs / "c-run.jsonl", 1)
        (runs / "notes.txt").write_text("not a trace\n", encoding="utf-8")
        return runs

    def test_a_single_file_still_verifies(self) -> None:
        runs = self._traces()
        code, out, _ = self._run(str(runs / "a-run.jsonl"))
        self.assertEqual(code, 0)
        self.assertIn("a-run.jsonl: 4 records, hash chain intact", out)
        self.assertEqual(out.count("hash chain intact"), 1)

    def test_a_directory_verifies_every_jsonl_inside_it(self) -> None:
        runs = self._traces()
        code, out, _ = self._run(str(runs))
        self.assertEqual(code, 0)
        self.assertEqual(out.count("hash chain intact"), 3)
        self.assertIn("3/3 traces intact", out)
        self.assertNotIn("notes.txt", out)
        # sorted, so the output does not depend on the filesystem's order
        names = [line.split(":")[0].strip() for line in out.splitlines() if "hash chain intact" in line]
        self.assertEqual(names, ["ok   a-run.jsonl", "ok   b-run.jsonl", "ok   c-run.jsonl"])

    def test_a_glob_is_expanded_by_agw(self) -> None:
        runs = self._traces()
        code, out, _ = self._run(str(runs / "*-run.jsonl"))
        self.assertEqual(code, 0)
        self.assertEqual(out.count("hash chain intact"), 3)
        self.assertIn("3/3 traces intact", out)

    def test_a_question_mark_is_expanded_too(self) -> None:
        runs = self.tmp / "question"
        runs.mkdir()
        _write_trace(runs / "t1.jsonl", 2)
        _write_trace(runs / "t2.jsonl", 3)
        code, out, _ = self._run(str(runs / "t?.jsonl"))
        self.assertEqual(code, 0)
        self.assertIn("2/2 traces intact", out)

    def test_a_directory_and_a_file_together_are_not_verified_twice(self) -> None:
        runs = self._traces()
        code, out, _ = self._run(str(runs), str(runs / "a-run.jsonl"))
        self.assertEqual(code, 0)
        self.assertEqual(out.count("hash chain intact"), 3)

    def test_a_tampered_trace_in_a_directory_fails_the_whole_command(self) -> None:
        runs = self._traces()
        lines = (runs / "b-run.jsonl").read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["index"] = 99
        lines[0] = json.dumps(record)
        (runs / "b-run.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

        code, out, _ = self._run(str(runs))
        self.assertEqual(code, 1)
        self.assertIn("FAIL b-run.jsonl", out)
        self.assertIn("2/3 traces intact", out)

    def test_an_empty_directory_is_an_error(self) -> None:
        empty = self.tmp / "empty"
        empty.mkdir()
        code, out, err = self._run(str(empty))
        self.assertEqual(code, 2)
        self.assertIn("error:", err)
        self.assertIn("no *.jsonl", err)
        self.assertEqual(out, "")

    def test_a_glob_that_matches_nothing_is_an_error(self) -> None:
        runs = self._traces()
        code, out, err = self._run(str(runs / "*.jsonl.bak"))
        self.assertEqual(code, 2)
        self.assertIn("matched no files", err)
        self.assertEqual(out, "")

    def test_a_missing_file_is_reported_not_raised(self) -> None:
        code, out, err = self._run(str(self.tmp / "gone.jsonl"))
        self.assertEqual(code, 1)
        self.assertIn("no such file", err)
        self.assertEqual(out, "")


if __name__ == "__main__":
    unittest.main()
