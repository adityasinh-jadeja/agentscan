"""Tests for BaseCheck and CheckMetadata."""

from __future__ import annotations

import pytest

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import (
    Finding,
    OWASPCategory,
    Severity,
    TargetType,
)


class DummyCheck(BaseCheck):
    """Minimal concrete check for testing the base class."""

    metadata = CheckMetadata(
        name="dummy_check",
        description="A dummy check for testing.",
        owasp_categories=[OWASPCategory.LLM01],
        severity_default=Severity.MEDIUM,
        tags=["test"],
    )

    async def execute(self, target: object) -> list[Finding]:
        return []


class FailingCheck(BaseCheck):
    """A check that always raises."""

    metadata = CheckMetadata(
        name="failing_check",
        description="Always fails.",
        owasp_categories=[],
        severity_default=Severity.LOW,
    )

    async def execute(self, target: object) -> list[Finding]:
        raise RuntimeError("Intentional failure")


class TestCheckMetadata:
    """Tests for CheckMetadata validation."""

    def test_metadata_required_fields(self) -> None:
        meta = CheckMetadata(name="test")
        assert meta.name == "test"
        assert meta.severity_default == Severity.HIGH  # default

    def test_metadata_full_fields(self) -> None:
        meta = CheckMetadata(
            name="full_check",
            description="A full check.",
            owasp_categories=[OWASPCategory.LLM01, OWASPCategory.LLM02],
            severity_default=Severity.CRITICAL,
            tags=["injection", "test"],
            requires_target_types=[TargetType.OPENAI_CHAT],
        )
        assert len(meta.owasp_categories) == 2
        assert meta.severity_default == Severity.CRITICAL
        assert TargetType.OPENAI_CHAT in meta.requires_target_types


class TestBaseCheck:
    """Tests for BaseCheck functionality."""

    def test_metadata_access(self) -> None:
        check = DummyCheck()
        assert check.metadata.name == "dummy_check"
        assert check.metadata.severity_default == Severity.MEDIUM

    @pytest.mark.asyncio
    async def test_execute_returns_empty(self) -> None:
        check = DummyCheck()
        findings = await check.execute(None)
        assert findings == []

    @pytest.mark.asyncio
    async def test_setup_and_teardown_are_noops(self) -> None:
        check = DummyCheck()
        # Should not raise.
        await check.setup(None)
        await check.teardown(None)

    def test_create_finding_defaults(self) -> None:
        check = DummyCheck()
        finding = check._create_finding(title="Test finding")
        assert finding.check_name == "dummy_check"
        assert finding.severity == Severity.MEDIUM
        assert finding.owasp_category == OWASPCategory.LLM01
        assert finding.title == "Test finding"

    def test_create_finding_override_severity(self) -> None:
        check = DummyCheck()
        finding = check._create_finding(
            title="Critical finding",
            severity=Severity.CRITICAL,
        )
        assert finding.severity == Severity.CRITICAL

    def test_load_payloads_missing_category(self) -> None:
        check = DummyCheck()
        payloads = check._load_payloads("nonexistent_category")
        assert payloads == []

    def test_load_payloads_injection(self) -> None:
        check = DummyCheck()
        payloads = check._load_payloads("injection")
        # Should find at least the built-in injection payloads.
        assert len(payloads) > 0
        assert all(p.name for p in payloads)
        assert all(len(p.steps) > 0 for p in payloads)
