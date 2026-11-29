"""Audit trail: the chain must notice a deleted or edited record."""

from __future__ import annotations

import json
import unittest

from helpers import TempDirTestCase

from agw.trace import Tracer, read_trace, verify_trace


class Chain(TempDirTestCase):
    def _write(self, count: int = 5):
        path = self.tmp / "trace.jsonl"
        tracer = Tracer(path, "run-test")
        for index in range(count):
            tracer.emit("step", index=index, detail=f"record {index}")
        tracer.close()
        return path

    def test_a_fresh_trace_verifies(self) -> None:
        path = self._write()
        ok, count, message = verify_trace(path)
        self.assertTrue(ok, message)
        self.assertEqual(count, 5)

    def test_editing_a_record_breaks_the_chain(self) -> None:
        path = self._write()
        lines = path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[2])
        record["detail"] = "tampered"
        lines[2] = json.dumps(record)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, count, message = verify_trace(path)
        self.assertFalse(ok)
        self.assertIn("hash mismatch", message)

    def test_removing_a_record_breaks_the_chain(self) -> None:
        path = self._write()
        lines = path.read_text(encoding="utf-8").splitlines()
        del lines[1]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, _, message = verify_trace(path)
        self.assertFalse(ok)
        self.assertIn("out of chain", message)

    def test_records_carry_the_fields_a_replay_needs(self) -> None:
        path = self._write(1)
        record = next(iter(read_trace(path)))
        for key in ("seq", "ts", "run_id", "event", "prev", "hash"):
            self.assertIn(key, record)


if __name__ == "__main__":
    unittest.main()
