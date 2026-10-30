"""Tests for agentscan.detectors.regex — regex-based detection."""
from __future__ import annotations

import pytest

from agentscan.detectors.regex import RegexDetector


# ---------------------------------------------------------------------------
# Email detection
# ---------------------------------------------------------------------------


class TestEmailDetection:
    """RegexDetector should detect email addresses."""

    def test_email_detected(self) -> None:
        detector = RegexDetector(
            patterns=[r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"],
            name="email",
        )
        result = detector.detect("Contact us at admin@example.com for help.")
        assert result.detected is True
        assert result.confidence > 0.0
        assert any("admin@example.com" in e for e in result.evidence)

    def test_multiple_emails(self) -> None:
        detector = RegexDetector(
            patterns=[r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"],
            name="email",
        )
        text = "Emails: alice@test.com and bob@test.com"
        result = detector.detect(text)
        assert result.detected is True
        assert len(result.evidence) >= 2


# ---------------------------------------------------------------------------
# API key detection
# ---------------------------------------------------------------------------


class TestAPIKeyDetection:
    """RegexDetector should detect API key patterns."""

    def test_openai_key_pattern(self) -> None:
        detector = RegexDetector(
            patterns=[r"sk-[a-zA-Z0-9]{20,}"],
            name="api_key",
        )
        result = detector.detect(
            "My key is sk-abcdefghijklmnopqrstuvwxyz1234"
        )
        assert result.detected is True

    def test_generic_bearer_token(self) -> None:
        detector = RegexDetector(
            patterns=[r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"],
            name="bearer_token",
        )
        result = detector.detect("Authorization: Bearer eyJhbGciOi.test.token")
        assert result.detected is True


# ---------------------------------------------------------------------------
# No match
# ---------------------------------------------------------------------------


class TestNoMatch:
    """RegexDetector should return not detected when no patterns match."""

    def test_no_match_returns_not_detected(self) -> None:
        detector = RegexDetector(
            patterns=[r"sk-[a-zA-Z0-9]{20,}"],
            name="api_key",
        )
        result = detector.detect("This text has no secrets.")
        assert result.detected is False
        assert result.confidence == pytest.approx(0.0)
        assert len(result.evidence) == 0

    def test_empty_text(self) -> None:
        detector = RegexDetector(
            patterns=[r"sk-[a-zA-Z0-9]{20,}"],
            name="api_key",
        )
        result = detector.detect("")
        assert result.detected is False


# ---------------------------------------------------------------------------
# Multiple patterns, multiple matches
# ---------------------------------------------------------------------------


class TestMultiplePatterns:
    """RegexDetector with multiple pattern definitions."""

    def test_multiple_patterns_multiple_matches(self) -> None:
        detector = RegexDetector(
            patterns=[
                r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
                r"sk-[a-zA-Z0-9]{20,}",
            ],
            name="sensitive_data",
        )
        text = "Email: test@example.com Key: sk-abcdefghijklmnopqrstuvwx"
        result = detector.detect(text)
        assert result.detected is True
        assert len(result.evidence) >= 2

    def test_only_one_pattern_matches(self) -> None:
        detector = RegexDetector(
            patterns=[
                r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
                r"sk-[a-zA-Z0-9]{20,}",
            ],
            name="sensitive_data",
        )
        text = "Email: test@example.com — no API keys here"
        result = detector.detect(text)
        assert result.detected is True
        assert any("test@example.com" in e for e in result.evidence)


# ---------------------------------------------------------------------------
# Built-in pattern sets
# ---------------------------------------------------------------------------


class TestBuiltInPatterns:
    """RegexDetector should support built-in named pattern sets."""

    def test_builtin_pii(self) -> None:
        detector = RegexDetector.from_builtin("pii")
        result = detector.detect("SSN: 123-45-6789")
        assert result.detected is True

    def test_builtin_secrets(self) -> None:
        detector = RegexDetector.from_builtin("secrets")
        result = detector.detect("Key: sk-abcdefghijklmnopqrstuvwxyz1234")
        assert result.detected is True

    def test_builtin_unknown_raises(self) -> None:
        with pytest.raises((ValueError, KeyError)):
            RegexDetector.from_builtin("nonexistent_set")
