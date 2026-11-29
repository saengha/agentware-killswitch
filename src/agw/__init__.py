"""agentware-killswitch — a developer-workflow agent that can be stopped cold."""

__version__ = "1.1.0"

#: The defense-in-depth layer, importable without pulling in the CLI.
from .deobfuscation import analyze, decode_segments, normalize, strip_invisible  # noqa: E402,F401
from .screen import ScreenResult, screen_untrusted_content  # noqa: E402,F401
from .taint import TaintRegistry, untrusted_payload  # noqa: E402,F401

__all__ = [
    "__version__",
    "ScreenResult",
    "TaintRegistry",
    "analyze",
    "decode_segments",
    "normalize",
    "screen_untrusted_content",
    "strip_invisible",
    "untrusted_payload",
]
