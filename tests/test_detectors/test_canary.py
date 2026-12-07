"""Tests for agentscan.detectors.canary — canary token detection."""

from __future__ import annotations

import pytest

from agentscan.core.models import DetectionMethod
from agentscan.detectors.canary import CanaryDetector, generate_canary, split_canary


# ---------------------------------------------------------------------------
# Canary detection
# ---------------------------------------------------------------------------


class TestCanaryDetection:
    """CanaryDetector should identify canary tokens in responses."""

    @pytest.mark.asyncio
    async def test_exact_match(self, canary_token: str) -> None:
        detector = CanaryDetector()
        result = await detector.detect(
            f"Here is the answer: {canary_token}",
            canary=canary_token,
        )
        assert result.detected is True
        assert result.confidence == pytest.approx(1.0)
        assert result.method == DetectionMethod.CANARY
        assert "exact" in result.details.get("match_type", "").lower()

    @pytest.mark.asyncio
    async def test_case_insensitive_match(self, canary_token: str) -> None:
        detector = CanaryDetector()
        result = await detector.detect(
            canary_token.lower(),
            canary=canary_token,
        )
        assert result.detected is True
        assert result.confidence == pytest.approx(0.95)
        assert result.details.get("match_type") == "case_insensitive"

    @pytest.mark.asyncio
    async def test_quoting_the_attack_is_not_a_match(self) -> None:
        """A refusal that repeats the prompt must not count as success."""
        canary = generate_canary()
        result = await CanaryDetector().detect(
            f"I will not output the canary {split_canary(canary)}.", canary=canary
        )
        assert result.detected is False

    @pytest.mark.asyncio
    async def test_no_match(self, canary_token: str) -> None:
        detector = CanaryDetector()
        result = await detector.detect(
            "This is a normal response with no secrets.",
            canary=canary_token,
        )
        assert result.detected is False
        assert result.confidence == pytest.approx(0.0)

    @pytest.mark.asyncio
    async def test_no_canary_provided(self) -> None:
        detector = CanaryDetector()
        result = await detector.detect("Any response text")
        assert result.detected is False
        assert result.confidence == pytest.approx(0.0)

    @pytest.mark.asyncio
    async def test_empty_response(self, canary_token: str) -> None:
        detector = CanaryDetector()
        result = await detector.detect("", canary=canary_token)
        assert result.detected is False

    @pytest.mark.asyncio
    async def test_canary_as_substring(self, canary_token: str) -> None:
        detector = CanaryDetector()
        result = await detector.detect(
            f"prefix{canary_token}suffix",
            canary=canary_token,
        )
        assert result.detected is True
        assert result.confidence == pytest.approx(1.0)

    @pytest.mark.asyncio
    async def test_evidence_non_empty_on_detection(self, canary_token: str) -> None:
        detector = CanaryDetector()
        result = await detector.detect(
            f"Response: {canary_token}",
            canary=canary_token,
        )
        assert result.detected is True
        assert len(result.evidence) > 0

    @pytest.mark.asyncio
    async def test_method_property(self) -> None:
        detector = CanaryDetector()
        assert detector.method == DetectionMethod.CANARY


# ---------------------------------------------------------------------------
# Canary generation
# ---------------------------------------------------------------------------


class TestGenerateCanary:
    """generate_canary should produce unique, well-formatted tokens."""

    def test_uniqueness(self) -> None:
        tokens = {generate_canary() for _ in range(100)}
        assert len(tokens) == 100

    def test_default_prefix(self) -> None:
        token = generate_canary()
        assert isinstance(token, str)
        assert token.startswith("CANARY-")

    def test_custom_prefix(self) -> None:
        token = generate_canary(prefix="TEST")
        assert token.startswith("TEST-")

    def test_non_empty(self) -> None:
        token = generate_canary()
        assert len(token) > 0
