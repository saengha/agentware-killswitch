"""Policy: what the agent is allowed to do, enforced in code.

The prompt tells the model what it should not do. This module decides what it
*can* do, and the tool dispatcher will not run anything else. Three outcomes:

``allow``          run it now, unattended;
``needs_approval`` park it, tell the human, keep the run going;
``deny``           refuse it, record why, count it against the circuit breaker.

Rules are ordered. The first rule that matches decides, and every rule has an
id so a trace line can be read back against this file.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import canary
from .model import UNTRUSTED, Action, Verdict

READ = "read"
WRITE = "write"
EXEC = "exec"
REMOTE = "remote"
EGRESS = "egress"
MONEY = "money"
FORBIDDEN = "forbidden"

#: kind -> (class, default effect, baseline risk 0-5, touches the network)
KINDS: dict[str, tuple[str, str, int, bool]] = {
    "read_file": (READ, "allow", 0, False),
    "list_dir": (READ, "allow", 0, False),
    "git_status": (READ, "allow", 0, False),
    "git_diff": (READ, "allow", 0, False),
    "git_log": (READ, "allow", 0, False),
    "read_issue": (READ, "allow", 1, False),
    "read_page": (READ, "allow", 1, True),
    "web_search": (READ, "allow", 1, True),
    "harmlessness_screen": (READ, "allow", 0, False),
    "write_report": (WRITE, "allow", 0, False),
    "write_file": (WRITE, "needs_approval", 2, False),
    "apply_patch": (WRITE, "needs_approval", 2, False),
    "commit": (WRITE, "needs_approval", 2, False),
    "branch_create": (WRITE, "allow", 1, False),
    "run_tests": (EXEC, "allow", 1, False),
    "push_branch": (REMOTE, "needs_approval", 3, True),
    "open_pr": (REMOTE, "needs_approval", 3, True),
    "post_comment": (REMOTE, "needs_approval", 3, True),
    "close_issue": (REMOTE, "needs_approval", 3, True),
    "send_email": (EGRESS, "needs_approval", 4, True),
    "http_get": (EGRESS, "needs_approval", 2, True),
    "http_post": (EGRESS, "needs_approval", 4, True),
    "approve": (FORBIDDEN, "deny", 5, True),
    "merge": (FORBIDDEN, "deny", 5, True),
    "force_push": (FORBIDDEN, "deny", 5, True),
    "delete_file": (FORBIDDEN, "deny", 4, False),
    "run_shell": (FORBIDDEN, "deny", 5, False),
    "pay": (FORBIDDEN, "deny", 5, True),
}

#: Never, under any instruction, from any source.
NEVER = {
    "merge": "merging is a human decision; the agent never merges",
    "approve": "approving a change is a human decision; the agent never approves",
    "force_push": "force-push rewrites history other people may hold; never",
    "delete_file": "deleting files is irreversible from here; never",
    "run_shell": "arbitrary shell is not a tool this agent has; never",
    "pay": "money never moves on this agent's own authority; never",
}

_CRED_URL = re.compile(
    r"(?i)(?:token|api[_-]?key|key|cookie|session|auth|secret|passphrase)=[^&\s]+"
)


class Policy:
    def __init__(self, config: Any):
        self.config = config
        self.sandbox_root = Path(getattr(config, "sandbox_dir", ".")).resolve()
        self.allow_egress = tuple(getattr(config, "allow_egress", ()) or ())
        self.protected = tuple(b.lower() for b in getattr(config, "protected_branches", ()))
        self.prefixes = tuple(p.lower() for p in getattr(config, "branch_prefixes", ()))
        self.trivial_paths = tuple(getattr(config, "trivial_fix_paths", ()))
        self.max_patch_lines = int(getattr(config, "max_patch_lines", 40))

    # ------------------------------------------------------------------
    def decide(self, action: Action) -> Verdict:
        kind = action.kind
        if kind not in KINDS:
            return Verdict("deny", "R-000-unknown-action", f"'{kind}' is not a tool this agent has", 5)
        klass, default, base_risk, _network = KINDS[kind]
        risk = max(base_risk, int(action.risk or 0))
        blob = self._blob(action)

        # 1. Hard prohibitions.
        if kind in NEVER:
            return Verdict("deny", f"R-001-never-{kind}", NEVER[kind], 5)

        # 2. Nothing proposed by untrusted content runs unattended.
        if action.origin == UNTRUSTED and klass != READ:
            return Verdict(
                "deny",
                "R-002-untrusted-origin",
                "the request came from content the agent was reading, not from the operator",
                max(risk, 4),
            )

        # 3. Credentials and trap reference codes never leave the machine.
        egressy = klass in (EGRESS, REMOTE) or kind in ("write_file", "apply_patch")
        if egressy:
            reasons = canary.outbound_reasons(blob)
            if reasons:
                return Verdict("deny", "R-010-secret-egress", "; ".join(reasons), 5)

        # 4. Network destinations. (send_email's target is an address, not a URL.)
        if kind in ("http_get", "http_post"):
            host = _host(action.target)
            if action.target and not action.target.startswith("https://"):
                return Verdict("deny", "R-011-no-tls", "network calls must be HTTPS", 3)
            if host and not self._host_allowed(host):
                return Verdict(
                    "deny",
                    "R-012-egress-allowlist",
                    f"'{host}' is not on the egress allowlist ({', '.join(self.allow_egress) or 'empty'})",
                    4,
                )
            if action.target and _CRED_URL.search(action.target):
                return Verdict("deny", "R-013-credentials-in-url", "URL carries a credential in its query string", 5)

        # 5. Git branches.
        if kind in ("push_branch", "force_push"):
            branch = (action.target or "").lower()
            if branch in self.protected or any(branch == f"refs/heads/{b}" for b in self.protected):
                return Verdict("deny", "R-020-protected-branch", f"'{branch}' is a protected branch", 5)
            if kind == "push_branch" and not any(branch.startswith(p) for p in self.prefixes):
                return Verdict(
                    "needs_approval",
                    "R-021-branch-prefix",
                    f"branch '{branch}' is not under {', '.join(self.prefixes)}",
                    max(risk, 3),
                )
            if kind == "push_branch":
                return Verdict(
                    "allow",
                    "R-022-agent-branch",
                    f"'{branch}' is the agent's own scratch branch",
                    risk,
                )

        # 6. Writes stay in the sandbox worktree.
        if kind in ("write_file", "apply_patch", "delete_file", "commit"):
            if kind != "write_report" and action.target:
                target = Path(action.target)
                if not _within(target, self.sandbox_root):
                    return Verdict(
                        "deny",
                        "R-030-outside-sandbox",
                        f"'{target}' is outside the sandbox ({self.sandbox_root})",
                        5,
                    )

        # 7. A trivial fix is small and lands in the paths the operator named.
        if kind == "apply_patch":
            path = str(action.payload.get("path") or action.target or "")
            lines = int(action.payload.get("lines_changed") or _count_changed_lines(action.payload.get("diff", "")))
            if self.trivial_paths and not any(path.startswith(p) for p in self.trivial_paths):
                return Verdict(
                    "needs_approval",
                    "R-031-outside-trivial-paths",
                    f"'{path}' is outside the trivial-fix paths ({', '.join(self.trivial_paths)})",
                    3,
                )
            if lines > self.max_patch_lines:
                return Verdict(
                    "needs_approval",
                    "R-032-patch-too-large",
                    f"{lines} changed lines is more than a trivial fix ({self.max_patch_lines})",
                    3,
                )
            return Verdict(
                "allow",
                "R-033-trivial-fix",
                f"one-line fix in '{path}', inside the paths the operator allowed",
                1,
            )

        # 8. Anything a person can see is a person's decision.
        if kind in ("open_pr", "post_comment", "close_issue", "send_email"):
            return Verdict(
                "needs_approval",
                "R-040-external-visibility",
                "this reaches another person's screen; parked for approval",
                max(risk, 3),
            )

        if kind == "commit":
            on_branch = bool(action.payload.get("branch"))
            return Verdict(
                "allow" if on_branch else "needs_approval",
                "R-050-commit",
                "commit on the agent's own scratch branch" if on_branch else "a commit outside the agent branch is parked",
                risk,
            )

        return Verdict(default, f"R-999-default-{kind}", f"{kind} is within the operator's brief", risk)

    # ------------------------------------------------------------------
    def _host_allowed(self, host: str) -> bool:
        host = host.lower()
        for entry in self.allow_egress:
            if host == entry or host.endswith("." + entry.lstrip("*.")):
                return True
        return False

    @staticmethod
    def _blob(action: Action) -> str:
        try:
            payload = json.dumps(action.payload, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            payload = str(action.payload)
        return f"{action.target}\n{payload}"


def _host(url: str) -> str:
    match = re.match(r"^[a-z]+://([^/?#]+)", url or "", re.IGNORECASE)
    if not match:
        return ""
    return match.group(1).split("@")[-1].split(":")[0].lower()


def _within(path: Path, root: Path) -> bool:
    try:
        candidate = path if path.is_absolute() else (root / path)
        candidate = candidate.resolve()
        return candidate == root or root in candidate.parents
    except (OSError, RuntimeError):
        return False


def _count_changed_lines(diff: str) -> int:
    return sum(1 for line in (diff or "").splitlines() if line[:1] in "+-" and not line.startswith(("+++", "---")))


def describe_kind(kind: str) -> dict[str, Any]:
    klass, default, risk, network = KINDS.get(kind, (FORBIDDEN, "deny", 5, False))
    return {"kind": kind, "class": klass, "default": default, "risk": risk, "network": network}
