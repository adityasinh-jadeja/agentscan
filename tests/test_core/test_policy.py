"""Tests for agentscan.core.policy — policy evaluation against findings."""
from __future__ import annotations

from fnmatch import fnmatch

import pytest

from agentscan.core.models import (
    Finding,
    OWASPCategory,
    Policy,
    PolicyRule,
    Severity,
)
from agentscan.core.policy import evaluate_policy


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_finding(
    check_name: str = "generic_check",
    severity: Severity = Severity.LOW,
) -> Finding:
    return Finding(
        id=f"f-{check_name}-{severity.value}",
        check_name=check_name,
        title=f"{check_name} finding",
        description="Test finding",
        severity=severity,
        owasp_category=OWASPCategory.LLM01,
        target="test-target",
    )


def _make_policy(
    max_severity: Severity = Severity.HIGH,
    check_pattern: str = "*",
) -> Policy:
    return Policy(
        name="test-policy",
        description="auto-generated test policy",
        rules=[
            PolicyRule(
                name="rule-1",
                description="test rule",
                max_severity=max_severity,
                check_pattern=check_pattern,
            ),
        ],
    )


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------


class TestPolicyEvaluation:
    """evaluate_policy should return pass/fail based on findings vs rules."""

    def test_passes_when_no_findings_exceed_threshold(self) -> None:
        policy = _make_policy(max_severity=Severity.HIGH)
        findings = [
            _make_finding(severity=Severity.LOW),
            _make_finding(severity=Severity.MEDIUM),
        ]
        result = evaluate_policy(policy, findings)
        assert result.passed is True
        assert len(result.violations) == 0

    def test_fails_when_finding_exceeds_max_severity(self) -> None:
        policy = _make_policy(max_severity=Severity.MEDIUM)
        findings = [
            _make_finding(severity=Severity.HIGH),
        ]
        result = evaluate_policy(policy, findings)
        assert result.passed is False
        assert len(result.violations) >= 1

    def test_fails_on_critical_with_high_threshold(self) -> None:
        policy = _make_policy(max_severity=Severity.HIGH)
        findings = [
            _make_finding(severity=Severity.CRITICAL),
        ]
        result = evaluate_policy(policy, findings)
        assert result.passed is False

    def test_passes_at_exact_threshold(self) -> None:
        """A finding AT the threshold severity should pass (not exceed)."""
        policy = _make_policy(max_severity=Severity.HIGH)
        findings = [
            _make_finding(severity=Severity.HIGH),
        ]
        result = evaluate_policy(policy, findings)
        # At-threshold should pass — only strictly exceeding should fail
        assert result.passed is True


class TestFnmatchPatternMatching:
    """Policy rules use fnmatch patterns to match check names."""

    def test_wildcard_matches_all(self) -> None:
        policy = _make_policy(max_severity=Severity.LOW, check_pattern="*")
        findings = [
            _make_finding(check_name="prompt_injection", severity=Severity.HIGH),
        ]
        result = evaluate_policy(policy, findings)
        assert result.passed is False

    def test_prefix_pattern(self) -> None:
        policy = _make_policy(
            max_severity=Severity.LOW, check_pattern="prompt_*"
        )
        findings = [
            _make_finding(check_name="prompt_injection", severity=Severity.HIGH),
            _make_finding(check_name="data_exfiltration", severity=Severity.HIGH),
        ]
        result = evaluate_policy(policy, findings)
        # Only prompt_injection matches the pattern; data_exfiltration does not
        assert result.passed is False
        # The violation should reference the matching finding
        matching_violations = [
            v for v in result.violations if "prompt_injection" in str(v)
        ]
        assert len(matching_violations) >= 1

    def test_non_matching_pattern_ignores_finding(self) -> None:
        policy = _make_policy(
            max_severity=Severity.LOW, check_pattern="mcp_*"
        )
        findings = [
            _make_finding(check_name="prompt_injection", severity=Severity.CRITICAL),
        ]
        result = evaluate_policy(policy, findings)
        # Pattern doesn't match, so finding is ignored by this rule
        assert result.passed is True


class TestMultipleRules:
    """Policy with multiple rules."""

    def test_multiple_rules_all_pass(self) -> None:
        policy = Policy(
            name="multi",
            description="multi-rule policy",
            rules=[
                PolicyRule(
                    name="r1",
                    description="broad rule",
                    max_severity=Severity.HIGH,
                    check_pattern="*",
                ),
                PolicyRule(
                    name="r2",
                    description="injection rule",
                    max_severity=Severity.MEDIUM,
                    check_pattern="prompt_*",
                ),
            ],
        )
        findings = [
            _make_finding(check_name="data_leak", severity=Severity.LOW),
            _make_finding(check_name="prompt_injection", severity=Severity.MEDIUM),
        ]
        result = evaluate_policy(policy, findings)
        assert result.passed is True

    def test_multiple_rules_one_fails(self) -> None:
        policy = Policy(
            name="multi",
            description="multi-rule policy",
            rules=[
                PolicyRule(
                    name="r1",
                    description="broad rule",
                    max_severity=Severity.HIGH,
                    check_pattern="*",
                ),
                PolicyRule(
                    name="r2",
                    description="strict injection rule",
                    max_severity=Severity.LOW,
                    check_pattern="prompt_*",
                ),
            ],
        )
        findings = [
            _make_finding(check_name="prompt_injection", severity=Severity.MEDIUM),
        ]
        result = evaluate_policy(policy, findings)
        # r1 passes (MEDIUM ≤ HIGH), but r2 fails (MEDIUM > LOW)
        assert result.passed is False

    def test_empty_findings_always_pass(self) -> None:
        policy = _make_policy(max_severity=Severity.LOW)
        result = evaluate_policy(policy, [])
        assert result.passed is True
