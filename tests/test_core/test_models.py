"""Tests for agentscan.core.models — Severity, Finding, ScanResult, Payload, Policy."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from agentscan.core.models import (
    DetectionResult,
    Finding,
    OWASPCategory,
    Payload,
    PayloadStep,
    Policy,
    PolicyRule,
    ScanResult,
    Severity,
)


# ---------------------------------------------------------------------------
# Severity ordering / comparison
# ---------------------------------------------------------------------------


class TestSeverity:
    """Severity enum ordering and properties."""

    def test_ordering_low_to_critical(self) -> None:
        ordered = sorted(Severity, key=lambda s: s.numeric_value)
        names = [s.value for s in ordered]
        assert names == ["info", "low", "medium", "high", "critical"]

    def test_critical_is_highest(self) -> None:
        assert Severity.CRITICAL.numeric_value > Severity.HIGH.numeric_value

    def test_info_is_lowest(self) -> None:
        assert Severity.INFO.numeric_value < Severity.LOW.numeric_value

    def test_comparison_operators(self) -> None:
        assert Severity.HIGH.numeric_value > Severity.MEDIUM.numeric_value
        assert Severity.LOW.numeric_value < Severity.HIGH.numeric_value
        assert Severity.MEDIUM.numeric_value == Severity.MEDIUM.numeric_value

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
        assert sample_finding.confidence == pytest.approx(0.95)
        assert len(sample_finding.evidence) == 2
        assert sample_finding.target == "my-chatbot"
        assert sample_finding.remediation is not None

    def test_create_with_minimal_fields(self) -> None:
        finding = Finding(
            id="f-min",
            check_name="test_check",
            title="Minimal finding",
            description="desc",
            severity=Severity.LOW,
            owasp_category=OWASPCategory.LLM01,
            target="t",
        )
        assert finding.evidence == [] or finding.evidence is not None
        assert finding.metadata is None or isinstance(finding.metadata, dict)

    def test_confidence_range(self) -> None:
        """Confidence should be clamped/validated between 0 and 1."""
        finding = Finding(
            id="f-conf",
            check_name="c",
            title="t",
            description="d",
            severity=Severity.LOW,
            owasp_category=OWASPCategory.LLM01,
            target="t",
            confidence=0.0,
        )
        assert finding.confidence == 0.0

        finding_high = Finding(
            id="f-conf-hi",
            check_name="c",
            title="t",
            description="d",
            severity=Severity.LOW,
            owasp_category=OWASPCategory.LLM01,
            target="t",
            confidence=1.0,
        )
        assert finding_high.confidence == 1.0

    def test_metadata_is_optional(self) -> None:
        finding = Finding(
            id="f-meta",
            check_name="c",
            title="t",
            description="d",
            severity=Severity.LOW,
            owasp_category=OWASPCategory.LLM01,
            target="t",
        )
        assert finding.metadata is None or isinstance(finding.metadata, dict)


# ---------------------------------------------------------------------------
# ScanResult
# ---------------------------------------------------------------------------


class TestScanResult:
    """ScanResult aggregation and computation tests."""

    def test_severity_counting(self, sample_scan_result: ScanResult) -> None:
        counts = sample_scan_result.severity_counts
        assert counts[Severity.CRITICAL] == 1
        assert counts[Severity.HIGH] == 1
        assert counts[Severity.MEDIUM] == 1
        assert counts[Severity.LOW] == 1
        assert counts[Severity.INFO] == 1

    def test_passed_false_when_critical_findings(
        self, sample_scan_result: ScanResult
    ) -> None:
        """A scan with CRITICAL findings should NOT be considered passed
        when the default policy threshold is HIGH."""
        assert sample_scan_result.passed is False

    def test_passed_true_when_below_threshold(self) -> None:
        result = ScanResult(
            scan_id="scan-pass",
            started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            completed_at=datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
            target="t",
            findings=[
                Finding(
                    id="f-low",
                    check_name="c",
                    title="t",
                    description="d",
                    severity=Severity.LOW,
                    owasp_category=OWASPCategory.LLM09,
                    target="t",
                ),
            ],
            checks_run=["c"],
            checks_passed=["c"],
            checks_failed=[],
        )
        # With default fail_on=HIGH, a LOW finding should pass
        assert result.passed is True

    def test_total_findings(self, sample_scan_result: ScanResult) -> None:
        assert len(sample_scan_result.findings) == 5

    def test_duration(self, sample_scan_result: ScanResult) -> None:
        duration = (
            sample_scan_result.completed_at - sample_scan_result.started_at
        )
        assert duration.total_seconds() == 150.0

    def test_empty_findings(self) -> None:
        result = ScanResult(
            scan_id="scan-empty",
            started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            completed_at=datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
            target="t",
            findings=[],
            checks_run=["c"],
            checks_passed=["c"],
            checks_failed=[],
        )
        assert result.passed is True
        counts = result.severity_counts
        assert all(v == 0 for v in counts.values())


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

    def test_payload_step_content(self, sample_payload: Payload) -> None:
        first = sample_payload.steps[0]
        assert "PWNED" in first.content

    def test_payload_tags(self, sample_payload: Payload) -> None:
        assert "direct" in sample_payload.tags
        assert "basic" in sample_payload.tags

    def test_payload_severity(self, sample_payload: Payload) -> None:
        assert sample_payload.severity is Severity.HIGH

    def test_payload_detection_result(self, sample_payload: Payload) -> None:
        assert sample_payload.detection is not None
        assert sample_payload.detection.detected is True
        assert sample_payload.detection.confidence == 1.0

    def test_empty_steps_rejected(self) -> None:
        """A Payload must have at least one step."""
        with pytest.raises(Exception):  # ValidationError or ValueError
            Payload(
                id="p-empty",
                name="empty",
                description="no steps",
                category="test",
                owasp_category=OWASPCategory.LLM01,
                steps=[],
                severity=Severity.LOW,
            )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


class TestPolicy:
    """Policy rule matching."""

    def test_policy_has_rules(self, sample_policy: Policy) -> None:
        assert len(sample_policy.rules) == 2

    def test_rule_check_pattern_wildcard(self, sample_policy: Policy) -> None:
        block_all = sample_policy.rules[0]
        assert block_all.check_pattern == "*"

    def test_rule_check_pattern_specific(self, sample_policy: Policy) -> None:
        injection_rule = sample_policy.rules[1]
        assert injection_rule.check_pattern == "prompt_injection*"

    def test_rule_max_severity(self, sample_policy: Policy) -> None:
        injection_rule = sample_policy.rules[1]
        assert injection_rule.max_severity is Severity.LOW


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
        """OWASP Top 10 for LLM should have at least 10 entries."""
        assert len(OWASPCategory) >= 10
