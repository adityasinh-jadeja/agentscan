"""Tests for agentscan.core.models — Severity, Finding, ScanResult, Payload, Policy."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentscan.core.models import (
    CheckResult,
    CheckStatus,
    Finding,
    OWASPCategory,
    Payload,
    Policy,
    ScanResult,
    Severity,
)


# ---------------------------------------------------------------------------
# Severity ordering / comparison
# ---------------------------------------------------------------------------


class TestSeverity:
    """Severity enum ordering and properties."""

    def test_ordering_low_to_critical(self) -> None:
        ordered = sorted(Severity, key=lambda s: s.numeric)
        names = [s.value for s in ordered]
        assert names == ["info", "low", "medium", "high", "critical"]

    def test_critical_is_highest(self) -> None:
        assert Severity.CRITICAL > Severity.HIGH

    def test_info_is_lowest(self) -> None:
        assert Severity.INFO < Severity.LOW

    def test_comparison_operators(self) -> None:
        assert Severity.HIGH > Severity.MEDIUM
        assert Severity.LOW < Severity.HIGH
        assert Severity.MEDIUM >= Severity.MEDIUM
        assert Severity.MEDIUM <= Severity.MEDIUM

    def test_all_values_are_strings(self) -> None:
        for sev in Severity:
            assert isinstance(sev.value, str)

    def test_from_string(self) -> None:
        assert Severity("high") is Severity.HIGH
        assert Severity("critical") is Severity.CRITICAL


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------


class TestFinding:
    """Finding model creation and validation."""

    def test_create_with_all_fields(self, sample_finding: Finding) -> None:
        assert sample_finding.id == "finding-001"
        assert sample_finding.check_name == "prompt_injection"
        assert sample_finding.severity is Severity.HIGH
        assert sample_finding.owasp_category is OWASPCategory.LLM01
        assert sample_finding.target == "my-chatbot"
        assert sample_finding.remediation != ""

    def test_create_with_minimal_fields(self) -> None:
        finding = Finding(
            check_name="test_check",
            title="Minimal finding",
            severity=Severity.LOW,
        )
        assert finding.id  # auto-generated UUID
        assert finding.evidence == ""
        assert finding.owasp_category is None

    def test_auto_generated_id(self) -> None:
        f1 = Finding(check_name="c", title="t", severity=Severity.LOW)
        f2 = Finding(check_name="c", title="t", severity=Severity.LOW)
        assert f1.id != f2.id  # unique UUIDs

    def test_detection_result_optional(self) -> None:
        finding = Finding(
            check_name="c",
            title="t",
            severity=Severity.LOW,
        )
        assert finding.detection_result is None


# ---------------------------------------------------------------------------
# ScanResult
# ---------------------------------------------------------------------------


class TestScanResult:
    """ScanResult aggregation and computation tests."""

    def test_severity_counting(self, sample_scan_result: ScanResult) -> None:
        counts = sample_scan_result.severity_counts
        # From our fixture: 1 HIGH, 1 MEDIUM, 1 CRITICAL
        assert counts["critical"] == 1
        assert counts["high"] == 1
        assert counts["medium"] == 1

    def test_total_findings(self, sample_scan_result: ScanResult) -> None:
        assert sample_scan_result.total_findings == 3

    def test_empty_scan_result(self) -> None:
        result = ScanResult(
            target_name="empty-target",
            check_results=[
                CheckResult(
                    check_name="test",
                    status=CheckStatus.PASSED,
                    findings=[],
                ),
            ],
        )
        assert result.total_findings == 0
        assert all(v == 0 for v in result.severity_counts.values())

    def test_passed_default_is_true(self) -> None:
        result = ScanResult(target_name="t")
        assert result.passed is True


# ---------------------------------------------------------------------------
# Payload
# ---------------------------------------------------------------------------


class TestPayload:
    """Payload model and multi-turn step validation."""

    def test_payload_has_steps(self, sample_payload: Payload) -> None:
        assert len(sample_payload.steps) == 2

    def test_payload_step_roles(self, sample_payload: Payload) -> None:
        for step in sample_payload.steps:
            assert step.role in ("user", "assistant", "system")

    def test_payload_tags(self, sample_payload: Payload) -> None:
        assert "direct" in sample_payload.tags
        assert "basic" in sample_payload.tags

    def test_empty_steps_rejected(self) -> None:
        """A Payload must have at least one step."""
        with pytest.raises(ValidationError):
            Payload(
                name="empty",
                description="no steps",
                steps=[],
            )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


class TestPolicy:
    """Policy rule matching."""

    def test_policy_has_rules(self, sample_policy: Policy) -> None:
        assert len(sample_policy.rules) == 2

    def test_rule_check_pattern(self, sample_policy: Policy) -> None:
        assert sample_policy.rules[0].check == "*"
        assert sample_policy.rules[1].check == "prompt_injection*"

    def test_rule_fail_on(self, sample_policy: Policy) -> None:
        assert sample_policy.rules[1].fail_on is Severity.LOW

    def test_policy_fail_on(self, sample_policy: Policy) -> None:
        assert sample_policy.fail_on is Severity.HIGH


# ---------------------------------------------------------------------------
# OWASPCategory
# ---------------------------------------------------------------------------


class TestOWASPCategory:
    """OWASPCategory enum values."""

    def test_llm01_exists(self) -> None:
        assert OWASPCategory.LLM01 is not None

    def test_llm10_exists(self) -> None:
        assert OWASPCategory.LLM10 is not None

    def test_all_categories_are_strings(self) -> None:
        for cat in OWASPCategory:
            assert isinstance(cat.value, str)

    def test_category_count(self) -> None:
        assert len(OWASPCategory) >= 10
