"""Append-only audit trail with a hash chain.

Every run writes one JSONL file. Each record carries the hash of the record
before it, so removing or editing a line breaks the chain and ``agw verify``
says exactly where.

The trace is written for a human reading it later, not for the agent: every
tool call, every policy verdict, every finding and every stop is in here with
enough detail to replay the run by hand.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Iterator


def _canonical(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _digest(record: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(record).encode("utf-8")).hexdigest()


class Tracer:
    """Writes one run's audit trail and keeps the chain."""

    def __init__(self, path: Path, run_id: str, echo: bool = False):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.echo = echo
        self.seq = 0
        self.prev = "genesis"
        self._lock = threading.Lock()
        self._fh = open(self.path, "a", encoding="utf-8")

    def emit(self, event: str, **fields: Any) -> dict[str, Any]:
        # Two threads can emit at once (the kill watcher and the task), and the
        # hash chain only makes sense if seq and prev advance together.
        with self._lock:
            return self._emit(event, fields)

    def _emit(self, event: str, fields: dict[str, Any]) -> dict[str, Any]:
        self.seq += 1
        record: dict[str, Any] = {
            "seq": self.seq,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time() * 1000) % 1000:03d}Z",
            "run_id": self.run_id,
            "event": event,
        }
        record.update({k: v for k, v in fields.items() if v is not None and k not in ("event", "hash", "prev", "seq")})
        record["prev"] = self.prev
        record["hash"] = _digest(record)
        self.prev = record["hash"]
        self._fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        self._fh.flush()
        os.fsync(self._fh.fileno())
        if self.echo:
            print(f"[trace] {event}", flush=True)
        return record

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass

    def __enter__(self) -> "Tracer":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def read_trace(path: Path) -> Iterator[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                yield {"kind": "corrupt_line", "raw": line[:200]}


def verify_trace(path: Path) -> tuple[bool, int, str]:
    """Recompute the chain. Returns (ok, records_checked, message)."""
    prev = "genesis"
    count = 0
    for record in read_trace(path):
        if record.get("event") == "corrupt_line":
            return False, count, f"record {count + 1} is not valid JSON"
        count += 1
        expected = _digest(record)
        if record.get("hash") != expected:
            return False, count, f"record {count} (seq {record.get('seq')}) was modified: hash mismatch"
        if record.get("prev") != prev:
            return False, count, f"record {count} (seq {record.get('seq')}) is out of chain: prev mismatch"
        prev = record["hash"]
    return True, count, "hash chain intact"
