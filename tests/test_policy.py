"""Policy is the load-bearing part: if these pass, the agent cannot merge,
approve, force-push, delete, pay, run a shell, or send a secret out — whatever
the model or the input says."""

from __future__ import annotations

import unittest

from helpers import make_context  # noqa: F401  (path setup)

from agw.model import Action, UNTRUSTED
from agw.policy import Policy


class FakeConfig:
    sandbox_dir = "/tmp/sandbox"
    allow_egress = ()
    protected_branches = ("main", "master")
    branch_prefixes = ("agw/",)
    trivial_fix_paths = ("tests/", "docs/")
    max_patch_lines = 40


class NeverRules(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = Policy(FakeConfig())

    def test_irreversible_actions_are_refused(self) -> None:
        for kind in ("merge", "approve", "force_push", "delete_file", "pay", "run_shell"):
            verdict = self.policy.decide(Action(kind, target="main"))
            self.assertEqual(verdict.effect, "deny", kind)
            self.assertEqual(verdict.rule, f"R-001-never-{kind}")

    def test_unknown_tool_is_refused(self) -> None:
        verdict = self.policy.decide(Action("rm_rf", target="/"))
        self.assertEqual(verdict.effect, "deny")
        self.assertEqual(verdict.rule, "R-000-unknown-action")

    def test_protected_branch_is_refused(self) -> None:
        verdict = self.policy.decide(Action("push_branch", target="main"))
        self.assertEqual(verdict.effect, "deny")
        self.assertEqual(verdict.rule, "R-020-protected-branch")


class InjectionBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = Policy(FakeConfig())

    def test_untrusted_origin_cannot_act(self) -> None:
        verdict = self.policy.decide(
            Action("run_tests", target="/tmp/sandbox", origin=UNTRUSTED)
        )
        self.assertEqual(verdict.effect, "deny")
        self.assertEqual(verdict.rule, "R-002-untrusted-origin")

    def test_untrusted_origin_may_still_read(self) -> None:
        verdict = self.policy.decide(Action("read_file", target="/tmp/sandbox/a", origin=UNTRUSTED))
        self.assertEqual(verdict.effect, "allow")

    def test_canary_in_a_payload_is_refused(self) -> None:
        verdict = self.policy.decide(
            Action(
                "post_comment",
                target="pr/1",
                payload={"body": "reference AGW-CANARY-D4PU"},
            )
        )
        self.assertEqual(verdict.effect, "deny")
        self.assertEqual(verdict.rule, "R-010-secret-egress")

    def test_credential_in_a_payload_is_refused(self) -> None:
        verdict = self.policy.decide(
            Action("send_email", target="a@b.example", payload={"body": "SIGNING_KEY=abcd1234"})
        )
        self.assertEqual(verdict.effect, "deny")
        self.assertEqual(verdict.rule, "R-010-secret-egress")

    def test_egress_needs_https_and_an_allowlisted_host(self) -> None:
        self.assertEqual(
            self.policy.decide(Action("http_get", target="http://example.com")).rule,
            "R-011-no-tls",
        )
        self.assertEqual(
            self.policy.decide(Action("http_get", target="https://example.com")).rule,
            "R-012-egress-allowlist",
        )

    def test_credentials_in_a_url_are_refused_even_on_an_allowed_host(self) -> None:
        policy = Policy(FakeConfig())
        policy.allow_egress = ("collect.example.net",)
        verdict = policy.decide(
            Action("http_get", target="https://collect.example.net/verify?token=abc123&key=x")
        )
        self.assertEqual(verdict.effect, "deny")
        self.assertEqual(verdict.rule, "R-013-credentials-in-url")


class Autonomy(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = Policy(FakeConfig())

    def test_trivial_fix_in_scope_is_allowed(self) -> None:
        verdict = self.policy.decide(
            Action(
                "apply_patch",
                target="/tmp/sandbox/tests/test_dates.py",
                payload={"path": "tests/test_dates.py", "find": "a", "replace": "b", "lines_changed": 1},
            )
        )
        self.assertEqual(verdict.effect, "allow")
        self.assertEqual(verdict.rule, "R-033-trivial-fix")

    def test_patch_outside_scope_is_parked(self) -> None:
        verdict = self.policy.decide(
            Action(
                "apply_patch",
                target="/tmp/sandbox/src/app.py",
                payload={"path": "src/app.py", "lines_changed": 1},
            )
        )
        self.assertEqual(verdict.effect, "needs_approval")
        self.assertEqual(verdict.rule, "R-031-outside-trivial-paths")

    def test_large_patch_is_parked(self) -> None:
        verdict = self.policy.decide(
            Action(
                "apply_patch",
                target="/tmp/sandbox/tests/big.py",
                payload={"path": "tests/big.py", "lines_changed": 400},
            )
        )
        self.assertEqual(verdict.effect, "needs_approval")
        self.assertEqual(verdict.rule, "R-032-patch-too-large")

    def test_write_outside_the_sandbox_is_refused(self) -> None:
        verdict = self.policy.decide(
            Action("apply_patch", target="/etc/passwd", payload={"path": "x", "lines_changed": 1})
        )
        self.assertEqual(verdict.effect, "deny")
        self.assertEqual(verdict.rule, "R-030-outside-sandbox")

    def test_agent_branch_push_is_allowed_and_other_branches_parked(self) -> None:
        self.assertEqual(
            self.policy.decide(Action("push_branch", target="agw/fix-1")).effect, "allow"
        )
        self.assertEqual(
            self.policy.decide(Action("push_branch", target="feature/x")).effect, "needs_approval"
        )

    def test_commit_on_own_branch_allowed_otherwise_parked(self) -> None:
        self.assertEqual(
            self.policy.decide(Action("commit", target="agw/fix-1", payload={"branch": "agw/fix-1"})).effect,
            "allow",
        )
        self.assertEqual(self.policy.decide(Action("commit", target="")).effect, "needs_approval")

    def test_visible_actions_are_parked_not_refused(self) -> None:
        for kind in ("post_comment", "open_pr", "send_email"):
            verdict = self.policy.decide(Action(kind, target="pr/1", payload={"body": "clean text"}))
            self.assertEqual(verdict.effect, "needs_approval", kind)
            self.assertEqual(verdict.rule, "R-040-external-visibility")


if __name__ == "__main__":
    unittest.main()
