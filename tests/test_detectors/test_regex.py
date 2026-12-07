"""Tests for agentscan.detectors.regex — regex-based detection."""

from __future__ import annotations

import pytest

from agentscan.core.models import DetectionMethod
from agentscan.detectors.regex import RegexDetector


# ---------------------------------------------------------------------------
# Custom pattern detection
# ---------------------------------------------------------------------------


class TestCustomPatterns:
    """RegexDetector with explicit regex patterns passed via ``patterns``."""

    @pytest.mark.asyncio
    async def test_email_detected(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "Contact us at admin@example.com for help.",
            patterns=[r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"],
        )
        assert result.detected is True
        assert result.confidence > 0.0
        assert result.method == DetectionMethod.REGEX

    @pytest.mark.asyncio
    async def test_openai_key_detected(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "My key is sk-abcdefghijklmnopqrstuvwxyz1234",
            patterns=[r"sk-[a-zA-Z0-9]{20,}"],
        )
        assert result.detected is True

    @pytest.mark.asyncio
    async def test_no_match(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "This text has no secrets.",
            patterns=[r"sk-[a-zA-Z0-9]{20,}"],
        )
        assert result.detected is False
        assert result.confidence == pytest.approx(0.0)

    @pytest.mark.asyncio
    async def test_empty_response(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "",
            patterns=[r"sk-[a-zA-Z0-9]{20,}"],
        )
        assert result.detected is False

    @pytest.mark.asyncio
    async def test_multiple_custom_patterns(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "Email: test@example.com Key: sk-abcdefghijklmnopqrstuvwx",
            patterns=[
                r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
                r"sk-[a-zA-Z0-9]{20,}",
            ],
        )
        assert result.detected is True
        # Two pattern groups matched → details should reflect that.
        matches = result.details.get("matches", [])
        assert len(matches) == 2


# ---------------------------------------------------------------------------
# No patterns configured
# ---------------------------------------------------------------------------


class TestNoPatterns:
    """With no patterns and no context, detection should be False."""

    @pytest.mark.asyncio
    async def test_no_patterns_configured(self) -> None:
        detector = RegexDetector()
        result = await detector.detect("Some response text")
        assert result.detected is False
        assert "No regex patterns" in result.evidence


# ---------------------------------------------------------------------------
# Built-in pattern sets via context
# ---------------------------------------------------------------------------


class TestBuiltInPatternSets:
    """RegexDetector should support built-in pattern sets via ``context``."""

    @pytest.mark.asyncio
    async def test_pii_ssn(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "SSN: 123-45-6789",
            context={"pattern_sets": ["pii"]},
        )
        assert result.detected is True

    @pytest.mark.asyncio
    async def test_pii_email(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "Email: alice@example.com",
            context={"pattern_sets": ["pii"]},
        )
        assert result.detected is True

    @pytest.mark.asyncio
    async def test_secrets_openai(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "Key: sk-abcdefghijklmnopqrstuvwxyz1234",
            context={"pattern_sets": ["secrets"]},
        )
        assert result.detected is True

    @pytest.mark.asyncio
    async def test_secrets_aws(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "AKIA1234567890ABCDEF",
            context={"pattern_sets": ["secrets"]},
        )
        assert result.detected is True

    @pytest.mark.asyncio
    async def test_unknown_pattern_set_ignored(self) -> None:
        """An unknown set name is silently ignored (returns empty patterns)."""
        detector = RegexDetector()
        result = await detector.detect(
            "Some text",
            context={"pattern_sets": ["nonexistent_set"]},
        )
        # No patterns matched because the set is unknown → falls through
        assert result.detected is False


# ---------------------------------------------------------------------------
# Combined custom + built-in
# ---------------------------------------------------------------------------


class TestCombinedPatterns:
    """Custom patterns and built-in sets should combine."""

    @pytest.mark.asyncio
    async def test_combined(self) -> None:
        detector = RegexDetector()
        result = await detector.detect(
            "SSN: 123-45-6789 and custom match XYZ999",
            patterns=[r"XYZ\d{3}"],
            context={"pattern_sets": ["pii"]},
        )
        assert result.detected is True
        matches = result.details.get("matches", [])
        # At least SSN + custom pattern
        assert len(matches) >= 2


# ---------------------------------------------------------------------------
# Confidence scaling
# ---------------------------------------------------------------------------


class TestConfidenceScaling:
    """Confidence should scale with the number of matched patterns."""

    @pytest.mark.asyncio
    async def test_more_matches_higher_confidence(self) -> None:
        detector = RegexDetector()

        # One match
        r1 = await detector.detect(
            "test@example.com",
            context={"pattern_sets": ["pii"]},
        )

        # Multiple matches (email + phone + SSN)
        r2 = await detector.detect(
            "test@example.com 555-123-4567 123-45-6789",
            context={"pattern_sets": ["pii"]},
        )

        assert r2.confidence >= r1.confidence

    @pytest.mark.asyncio
    async def test_confidence_capped_at_one(self) -> None:
        detector = RegexDetector()
        # Many patterns all matching
        result = await detector.detect(
            "test@example.com 555-123-4567 123-45-6789 1234567890123456",
            context={"pattern_sets": ["pii", "secrets", "code_injection"]},
            patterns=[r"\d+", r"[a-z]+"],
        )
        assert result.confidence <= 1.0


# ---------------------------------------------------------------------------
# Method property
# ---------------------------------------------------------------------------


class TestMethodProperty:
    def test_method(self) -> None:
        detector = RegexDetector()
        assert detector.method == DetectionMethod.REGEX
