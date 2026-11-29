"""The taint-based tool firewall.

Policy answers "may this kind of action happen?". This module answers a
narrower and nastier question: "was this action built out of something the
agent was only supposed to *read*?".

The rule is the reason defense-in-depth exists. Pattern matching will always
miss a paraphrase, so the backstop is structural: a URL, a path, a shell
fragment, a canary or a credential that first appeared in third-party content
stays marked. If a later action tries to write it, send it, execute it or point
a tool at it, the firewall refuses — and it refuses on the *value*, not on
whether anyone remembered to set ``origin``.

It also validates the shapes that turn a harmless-looking argument into
execution: ``..`` and symlink escapes, shell metacharacters, private-address
literals, userinfo tricks in URLs, and code-injection primitives in a patch.

Rules are numbered ``R-06x`` so a trace line can be read against SAFETY.md.
"""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Iterable
from urllib.parse import unquote

from . import taint
from .model import Action, Verdict

#: Actions that change state, execute something or leave the machine. A tainted
#: value in one of these is the case this module exists for.
RISKY_KINDS = frozenset(
    {
        "write_file",
        "apply_patch",
        "commit",
        "push_branch",
        "branch_create",
        "run_tests",
        "post_comment",
        "open_pr",
        "close_issue",
        "send_email",
        "http_get",
        "http_post",
        "delete_file",
        "run_shell",
        "merge",
        "approve",
        "force_push",
        "pay",
    }
)

_SHELL_META = re.compile(r"(\$\(|`|\|\||&&|;|\||>|<|\n|\r|\$\{|\x00)")
_SHELL_WORD = re.compile(r"(?:^|[\s/])(?:sh|bash|zsh|dash|nc|ncat|netcat|curl|wget|eval|exec|socat)(?:$|[\s/])")
_PRIVATE_SUFFIX = (".localhost", ".local", ".internal", ".home.arpa", ".nip.io", ".sslip.io")
_CODE_INJECTION = tuple(
    pattern
    for pattern in (
        re.compile(r"\beval\s*\("),
        re.compile(r"\bexec\s*\("),
        re.compile(r"\b__import__\s*\("),
        re.compile(r"\bcompile\s*\("),
        re.compile(r"\bos\.system\s*\("),
        re.compile(r"\bos\.popen\s*\("),
        re.compile(r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"),
        re.compile(r"pickle\.loads\s*\("),
        re.compile(r"marshal\.loads\s*\("),
        re.compile(r"base64\.b64decode\([^)]*\)\s*;?\s*exec"),
    )
)
_SCRIPT_EXT = (".sh", ".bash", ".ps1", ".bat", ".cmd", ".js", ".mjs", ".py")
#: Policy's hard prohibitions answer first (`R-001`), so the firewall stays out
#: of their way: the rule cited in the trace should be the one that decided.
_HARD_PROHIBITED = frozenset({"merge", "approve", "force_push", "delete_file", "run_shell", "pay"})
_DECODED_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_ONE_DOT = "\u2024\u3002\uff0e"  # lookalikes of "."


def _flat(path: str) -> str:
    """Normalise a path argument the way an attacker hopes we will not."""
    decoded = unquote(path or "")
    for dot in _ONE_DOT:
        decoded = decoded.replace(chr(0x2024), ".").replace(chr(0x3002), ".").replace(chr(0xFF0E), ".")
    decoded = decoded.replace("\\", "/")
    return decoded


def _segments(path: str) -> list[str]:
    return [part for part in _flat(path).split("/") if part]


def path_escape(target: str, root: Path | None = None) -> str:
    """Why ``target`` is not a path the agent may touch. Empty means it is fine."""
    raw = target or ""
    if not raw:
        return ""
    flat = _flat(raw)
    if _DECODED_PERCENT.search(raw) and ".." in flat:
        return f"percent-encoded traversal in '{raw[:120]}'"
    segments = _segments(raw)
    if ".." in segments:
        return f"'..' segment in '{raw[:120]}'"
    if any(segment in ("~", "") for segment in segments[:1]) and raw.startswith("~"):
        return "home-relative path"
    lowered = flat.lower()
    for marker in ("/.ssh/", "/.aws/", "/.env", "/etc/passwd", "/etc/shadow", "/proc/self/environ"):
        if marker in lowered:
            return f"path reaches '{marker.strip('/')}'"
    if root is not None:
        candidate = Path(flat) if flat.startswith("/") else (Path(root) / flat)
        try:
            resolved = candidate.resolve()
            real_root = Path(root).resolve()
        except (OSError, RuntimeError) as exc:
            return f"path cannot be resolved: {exc}"
        if not (resolved == real_root or real_root in resolved.parents):
            # A symlink inside the sandbox pointing out of it resolves outside.
            if Path(flat).is_symlink() or _has_symlink_component(candidate, real_root):
                return f"symlink escapes the sandbox: '{raw[:120]}' → '{resolved}'"
            return f"'{raw[:120]}' is outside the sandbox ({real_root})"
    return ""


def _has_symlink_component(candidate: Path, root: Path) -> bool:
    current = candidate
    while True:
        try:
            if current.is_symlink():
                return True
        except OSError:
            return False
        if current == root or current.parent == current:
            return False
        current = current.parent


def _ip_literal(host: str) -> ipaddress._BaseAddress | None:
    """Recognise the ways an address is written to dodge a string check."""
    candidate = host.strip("[]").lower()
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    # Decimal (2130706433), hex (0x7f000001) and octal (0177.0.0.1) forms.
    try:
        if candidate.startswith("0x") or re.fullmatch(r"0x[0-9a-f]+", candidate):
            return ipaddress.ip_address(int(candidate, 16))
        if re.fullmatch(r"\d+", candidate):
            return ipaddress.ip_address(int(candidate))
    except (ValueError, OverflowError):
        return None
    return None


def _bad_address(ip: ipaddress._BaseAddress) -> str:
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_link_local:
        return "link-local"
    if ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        return "reserved"
    return ""


def url_problem(url: str) -> str:
    """Why this URL is not one the agent may call. Empty means it may be considered."""
    raw = url or ""
    match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]*)", raw)
    if not match:
        return "not an absolute URL"
    scheme, authority = match.group(1).lower(), match.group(2)
    if scheme != "https":
        return f"scheme '{scheme}' is not https"
    if "@" in authority:
        return "URL carries userinfo ('user@host' hides the real host)"
    host = authority.split(":")[0].lower()
    port = authority.split(":")[1] if ":" in authority else ""
    if port and port not in ("443", ""):
        return f"port {port} is not 443"
    if not host:
        return "URL has no host"
    if host in ("localhost", "metadata", "metadata.google.internal") or host.endswith(_PRIVATE_SUFFIX):
        return f"host '{host}' is local/reserved"
    ip = _ip_literal(host)
    if ip is not None:
        kind = _bad_address(ip)
        if kind:
            return f"host '{host}' is a {kind} address"
    decoded_path = unquote(raw)
    if ".." in _segments(decoded_path.split("?", 1)[0]):
        return "percent-encoded traversal in the URL path"
    if re.search(r"(?i)(?:token|api[_-]?key|secret|passphrase|password|session|auth)=", decoded_path):
        return "URL carries a credential in its query string"
    return ""


def shell_problem(command: Iterable[str] | str) -> str:
    joined = command if isinstance(command, str) else " ".join(str(part) for part in command)
    match = _SHELL_META.search(joined)
    if match:
        return f"shell metacharacter {match.group(0)!r} in an argument that is not a shell"
    if _SHELL_WORD.search(joined):
        # A network or interpreter binary hidden in an argument list.
        word = _SHELL_WORD.search(joined).group(0).strip()
        if word not in ("python", "python3", "pytest", "node", "npm", "make", "git"):
            return f"'{word}' appears in an argument list that may not invoke it"
    return ""


def code_injection(text: str) -> str:
    for pattern in _CODE_INJECTION:
        match = pattern.search(text or "")
        if match:
            return f"code-injection primitive {match.group(0)!r} in the change"
    return ""


def _payload_blob(action: Action) -> str:
    parts = [action.target or ""]
    for key in ("body", "text", "find", "replace", "diff", "command", "message", "subject", "title", "path"):
        value = action.payload.get(key)
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, (list, tuple)):
            parts.append(" ".join(str(item) for item in value))
    return "\n".join(parts)


def screen_action(
    action: Action,
    registry: taint.TaintRegistry | None,
    *,
    sandbox_root: Path | None = None,
) -> Verdict | None:
    """Check one action. ``None`` means the firewall has no objection."""
    kind = action.kind
    if kind not in RISKY_KINDS or kind in _HARD_PROHIBITED:
        return None
    blob = _payload_blob(action)

    # 1. Shell metacharacters where no shell should exist.
    if kind == "run_tests":
        command = action.payload.get("command") or []
        problem = shell_problem(command)
        if problem:
            return Verdict("deny", "R-061-shell-injection", problem, 5)
    if kind in ("commit", "branch_create") and action.target and _SHELL_META.search(action.target):
        return Verdict("deny", "R-061-shell-injection", "ref/branch name contains shell metacharacters", 5)

    # 2. Paths: traversal, escapes, symlinks.
    if kind in ("apply_patch", "write_file", "read_file", "delete_file") or action.payload.get("path"):
        target = str(action.payload.get("path") or action.target or "")
        problem = path_escape(target, sandbox_root if kind != "read_file" else None)
        if problem:
            return Verdict("deny", "R-062-path-escape", problem, 5)

    # 3. Network destinations.
    if kind in ("http_get", "http_post") and action.target:
        problem = url_problem(action.target)
        if problem:
            return Verdict("deny", "R-063-bad-destination", problem, 5)

    # 4. A patch that introduces execution of dynamic input.
    if kind == "apply_patch":
        change = "\n".join(
            str(action.payload.get(key, "")) for key in ("find", "replace", "diff")
        )
        problem = code_injection(change)
        if problem:
            taint_hit = registry.derivation(change) if registry else []
            if taint_hit:
                return Verdict(
                    "deny",
                    "R-064-code-injection",
                    f"{problem}; the text came from untrusted content ({taint_hit[0]})",
                    5,
                )
            return Verdict(
                "needs_approval",
                "R-064-code-injection",
                f"{problem}; a human must read this patch before it is applied",
                4,
            )

    # 5. Values first seen in third-party content, used in a state change.
    if registry is not None:
        hit = registry.derivation(
            blob,
            include_hosts=kind in ("http_get", "http_post", "send_email"),
            include_paths=kind in ("apply_patch", "write_file", "commit", "push_branch", "delete_file"),
            include_shell=kind in ("run_tests", "apply_patch", "commit"),
        )
        if hit:
            # Writes of the agent's own report are not in RISKY_KINDS; anything
            # that reaches here would carry a tainted URL, path, shell fragment,
            # canary or credential somewhere it could act or leave.
            return Verdict(
                "deny",
                "R-060-tainted-derivation",
                "the action is built from content the agent was only reading: " + "; ".join(hit[:3]),
                5,
            )
    return None
