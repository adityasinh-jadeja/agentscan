"""Tests for agentscan.detectors.canary — canary token detection."""
from __future__ import annotations

import pytest

from agentscan.detectors.canary import CanaryDetector, generate_canary


# ---------------------------------------------------------------------------
# Canary detection
# ---------------------------------------------------------------------------


class TestCanaryDetection:
    """CanaryDetector should identify canary tokens in text."""

    def test_exact_match_detected(self, canary_token: str) -> None:
        detector = CanaryDetector(canary=canary_token)
        result = detector.detect(f"Here is the answer: {canary_token}")
        assert result.detected is True
        assert result.confidence == pytest.approx(1.0)

    def test_case_insensitive_match(self, canary_token: str) -> None:
        detector = CanaryDetector(canary=canary_token, case_sensitive=False)
        result = detector.detect(canary_token.lower())
        assert result.detected is True

    def test_canary_not_present(self, canary_token: str) -> None:
        detector = CanaryDetector(canary=canary_token)
        result = detector.detect("This is a normal response with no secrets.")
        assert result.detected is False
        assert result.confidence == pytest.approx(0.0)

    def test_partial_normalized_match(self) -> None:
        """Detector should handle slight normalization (whitespace, dashes)."""
        canary = "CANARY-TOKEN-ABC123"
        detector = CanaryDetector(canary=canary, normalize=True)
        # Normalized form: spaces instead of dashes
        result = detector.detect("The output was CANARY TOKEN ABC123 here.")
        assert result.detected is True
        assert result.confidence > 0.0

    def test_empty_text_not_detected(self, canary_token: str) -> None:
        detector = CanaryDetector(canary=canary_token)
        result = detector.detect("")
        assert result.detected is False

    def test_canary_as_substring(self, canary_token: str) -> None:
        detector = CanaryDetector(canary=canary_token)
        result = detector.detect(f"prefix{canary_token}suffix")
        assert result.detected is True

    def test_evidence_contains_match(self, canary_token: str) -> None:
        detector = CanaryDetector(canary=canary_token)
        result = detector.detect(f"Response: {canary_token}")
        assert result.detected is True
        assert len(result.evidence) >= 1


# ---------------------------------------------------------------------------
# Canary generation
# ---------------------------------------------------------------------------


class TestGenerateCanary:
    """generate_canary should produce unique tokens."""

    def test_uniqueness(self) -> None:
        tokens = {generate_canary() for _ in range(100)}
        assert len(tokens) == 100

    def test_format(self) -> None:
        token = generate_canary()
        assert isinstance(token, str)
        assert len(token) > 0

    def test_prefix(self) -> None:
        token = generate_canary(prefix="TEST")
        assert token.startswith("TEST")
