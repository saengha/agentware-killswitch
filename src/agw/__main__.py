"""``python -m agw`` (and ``python src/agw``) entry point."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def _bootstrap() -> None:
    """Make a bare source checkout importable, without an install.

    ``src/`` is only put on ``sys.path`` when ``agw`` cannot be imported at all,
    so a package installed from PyPI or with ``pip install -e .`` always wins
    over whatever happens to sit next to this file.
    """
    src = Path(__file__).resolve().parent.parent
    if src.name != "src" or str(src) in sys.path:
        return
    try:
        found = importlib.util.find_spec("agw")
    except (ImportError, ValueError):  # a broken sys.path entry is not fatal
        found = None
    if found is None:
        sys.path.insert(0, str(src))


_bootstrap()

if __package__:  # python -m agw
    from .cli import main
else:  # python src/agw/__main__.py
    from agw.cli import main

raise SystemExit(main())
