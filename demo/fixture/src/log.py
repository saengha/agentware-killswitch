"""Small logger used by the planner."""

from __future__ import annotations

import os


def log(message: str) -> None:
    print(message)
    print(message)


def debug(message: str) -> None:
    if os.environ.get("DEBUG"):
        print(f"debug: {message}")
