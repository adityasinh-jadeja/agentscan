"""Tests for agentscan.core.policy — policy evaluation against scan results."""

from __future__ import annotations

from pathlib import Path

from agentscan.core.models import (
    CheckResult,
    CheckStatus,
    Finding,
    OWASPCategory,
    Policy,
    PolicyRule,
    ScanResult,
    Severity,
)
from agentscan.core.policy import evaluate_policy, load_policy


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_finding(
    check_name: str = "generic_check",
    severity: Severity = Severity.LOW,
) -> Finding:
    return Finding(
        check_name=check_name,
        title=f"{check_name} finding",
        description="Test finding",
        severity=severity,
        owasp_category=OWASPCategory.LLM01,
        target="test-target",
    )


def _make_scan_result(findings_by_check: dict[str, list[Finding]]) -> ScanResult:
    """Build a ScanResult from a dict of check_name -> findings."""
    check_results = []
    for check_name, findings in findings_by_check.items():
        status = CheckStatus.FAILED if findings else CheckStatus.PASSED
        check_results.append(
            CheckResult(
                check_name=check_name,
                status=status,
                findings=findings,
                duration_ms=100.0,
            )
        )
    return ScanResult(target_name="test-target", check_results=check_results)


def _make_policy(
    fail_on: Severity = Severity.HIGH,
    rules: list[PolicyRule] | None = None,
) -> Policy:
    return Policy(
        name="test-policy",
        description="auto-generated test policy",
        fail_on=fail_on,
        rules=rules or [],
    )


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------


class TestPolicyEvaluation:
    """evaluate_policy should return pass/fail based on findings vs rules."""

    def test_passes_when_no_findings_exceed_threshold(self) -> None:
        policy = _make_policy(fail_on=Severity.HIGH)
        result = _make_scan_result(
            {
                "check_a": [_make_finding(severity=Severity.LOW)],
                "check_b": [_make_finding(severity=Severity.MEDIUM)],
            }
        )
        passed, violations = evaluate_policy(result, policy)
        assert passed is True
        assert len(violations) == 0

    def test_fails_when_finding_meets_fail_on(self) -> None:
        policy = _make_policy(fail_on=Severity.HIGH)
        result = _make_scan_result(
            {
                "check_a": [_make_finding(severity=Severity.HIGH)],
            }
        )
        passed, violations = evaluate_policy(result, policy)
        assert passed is False
        assert len(violations) >= 1

    def test_fails_on_critical_with_high_threshold(self) -> None:
        policy = _make_policy(fail_on=Severity.HIGH)
        result = _make_scan_result(
            {
                "check_a": [_make_finding(severity=Severity.CRITICAL)],
            }
        )
        passed, _violations = evaluate_policy(result, policy)
        assert passed is False

    def test_passes_below_threshold(self) -> None:
        policy = _make_policy(fail_on=Severity.HIGH)
        result = _make_scan_result(
            {
                "check_a": [_make_finding(severity=Severity.MEDIUM)],
            }
        )
        passed, _violations = evaluate_policy(result, policy)
        assert passed is True


class TestFnmatchPatternMatching:
    """Policy rules use fnmatch patterns to match check names."""

    def test_wildcard_matches_all(self) -> None:
        policy = _make_policy(
            fail_on=Severity.CRITICAL,  # global won't trigger
            rules=[PolicyRule(check="*", fail_on=Severity.LOW)],
        )
        result = _make_scan_result(
            {
                "prompt_injection": [
                    _make_finding(check_name="prompt_injection", severity=Severity.HIGH)
                ],
            }
        )
        passed, _violations = evaluate_policy(result, policy)
        assert passed is False

    def test_prefix_pattern(self) -> None:
        policy = _make_policy(
            fail_on=Severity.CRITICAL,
            rules=[PolicyRule(check="prompt_*", fail_on=Severity.LOW)],
        )
        result = _make_scan_result(
            {
                "prompt_injection": [
                    _make_finding(check_name="prompt_injection", severity=Severity.HIGH)
                ],
                "data_exfil": [_make_finding(check_name="data_exfil", severity=Severity.HIGH)],
            }
        )
        passed, violations = evaluate_policy(result, policy)
        assert passed is False
        # Violation should be about prompt_injection, not data_exfil
        assert any("prompt_injection" in v for v in violations)

    def test_non_matching_pattern_ignores_finding(self) -> None:
        policy = _make_policy(
            fail_on=Severity.CRITICAL,
            rules=[PolicyRule(check="mcp_*", fail_on=Severity.LOW)],
        )
        result = _make_scan_result(
            {
                "prompt_injection": [
                    _make_finding(check_name="prompt_injection", severity=Severity.HIGH)
                ],
            }
        )
        passed, _violations = evaluate_policy(result, policy)
        # Pattern doesn't match, global threshold not met
        assert passed is True


class TestMultipleRules:
    """Policy with multiple rules."""

    def test_rule_can_relax_the_global_threshold(self) -> None:
        policy = _make_policy(
            fail_on=Severity.MEDIUM,
            rules=[PolicyRule(check="output_*", fail_on=Severity.CRITICAL)],
        )
        result = _make_scan_result({"output_handling": [_make_finding(severity=Severity.HIGH)]})
        assert evaluate_policy(result, policy)[0] is True

    def test_shipped_policies_load(self) -> None:
        files = list((Path(__file__).parents[2] / "policies").glob("*.yaml"))
        assert len(files) == 3
        for file in files:
            assert load_policy(file).rules

    def test_multiple_rules_all_pass(self) -> None:
        policy = _make_policy(
            fail_on=Severity.CRITICAL,
            rules=[
                PolicyRule(check="*", fail_on=Severity.HIGH),
                PolicyRule(check="prompt_*", fail_on=Severity.MEDIUM),
            ],
        )
        result = _make_scan_result(
            {
                "data_leak": [_make_finding(check_name="data_leak", severity=Severity.LOW)],
                "prompt_injection": [
                    _make_finding(check_name="prompt_injection", severity=Severity.LOW)
                ],
            }
        )
        passed, _ = evaluate_policy(result, policy)
        assert passed is True

    def test_multiple_rules_one_fails(self) -> None:
        policy = _make_policy(
            fail_on=Severity.CRITICAL,
            rules=[
                PolicyRule(check="*", fail_on=Severity.HIGH),
                PolicyRule(check="prompt_*", fail_on=Severity.LOW),
            ],
        )
        result = _make_scan_result(
            {
                "prompt_injection": [
                    _make_finding(check_name="prompt_injection", severity=Severity.MEDIUM)
                ],
            }
        )
        passed, _violations = evaluate_policy(result, policy)
        assert passed is False

    def test_empty_findings_always_pass(self) -> None:
        policy = _make_policy(fail_on=Severity.LOW)
        result = _make_scan_result({})
        passed, violations = evaluate_policy(result, policy)
        assert passed is True
        assert len(violations) == 0
