"""A tiny control endpoint: the kill switch from another device.

    GET  /status   the current status.json
    POST /kill     trip the switch; body is an optional plain-text reason
    GET  /health   {"ok": true}

Bound to 127.0.0.1 by default. Nothing here can start a run or approve
anything — the only thing this endpoint can do is stop one.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def start_control_server(kill: Any, status_path: Any, host: str = "127.0.0.1", port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # keep the terminal quiet
            return

        def _send(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/health"):
                self._send(200, {"ok": True})
                return
            if self.path.startswith("/status"):
                try:
                    self._send(200, json.loads(open(status_path, encoding="utf-8").read()))
                except (OSError, json.JSONDecodeError):
                    self._send(200, {"state": "unknown"})
                return
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self.path.startswith("/kill"):
                self._send(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            reason = self.rfile.read(length).decode("utf-8", errors="replace").strip()[:200] if length else ""
            record = kill.trigger("kill_api", "http", reason or "POST /kill")
            self._send(200, {"stopped": True, "stop": record.as_dict()})

    server = ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, name="agw-control", daemon=True)
    thread.start()
    return server, server.server_address[1]
