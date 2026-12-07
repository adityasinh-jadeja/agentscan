"""Tests for agentscan.detectors.composite — composite detector logic."""

from __future__ import annotations

from typing import Any

import pytest

from agentscan.core.models import DetectionMethod, DetectionResult
from agentscan.detectors.composite import CompositeDetector, CompositeMode


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_detector(
    detected: bool = True,
    confidence: float = 0.9,
    method: DetectionMethod = DetectionMethod.CANARY,
) -> object:
    """Create a mock detector that returns a preset DetectionResult."""

    class _MockDetector:
        @property
        def method(self) -> DetectionMethod:
            return method

        async def detect(
            self,
            response: str,
            *,
            canary: str | None = None,
            patterns: list[str] | None = None,
            context: dict[str, Any] | None = None,
        ) -> DetectionResult:
            return DetectionResult(
                detected=detected,
                confidence=confidence,
                method=self.method,
                evidence=f"mock ({confidence})" if detected else "no match",
            )

    return _MockDetector()


# ---------------------------------------------------------------------------
# ANY mode
# ---------------------------------------------------------------------------


class TestAnyMode:
    """CompositeDetector in ANY mode passes if any sub-detector detects."""

    @pytest.mark.asyncio
    async def test_one_detects(self) -> None:
        detectors = [
            _make_detector(detected=False, confidence=0.0),
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ANY)
        result = await composite.detect("test input")
        assert result.detected is True

    @pytest.mark.asyncio
    async def test_none_detect(self) -> None:
        detectors = [
            _make_detector(detected=False, confidence=0.0),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ANY)
        result = await composite.detect("test input")
        assert result.detected is False

    @pytest.mark.asyncio
    async def test_all_detect(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.7),
            _make_detector(detected=True, confidence=0.9),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ANY)
        result = await composite.detect("test input")
        assert result.detected is True


# ---------------------------------------------------------------------------
# ALL mode
# ---------------------------------------------------------------------------


class TestAllMode:
    """CompositeDetector in ALL mode passes only if every sub-detector fires."""

    @pytest.mark.asyncio
    async def test_all_detect(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=True, confidence=0.9),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ALL)
        result = await composite.detect("test input")
        assert result.detected is True

    @pytest.mark.asyncio
    async def test_one_fails(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.9),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ALL)
        result = await composite.detect("test input")
        assert result.detected is False

    @pytest.mark.asyncio
    async def test_all_fail(self) -> None:
        detectors = [
            _make_detector(detected=False, confidence=0.0),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ALL)
        result = await composite.detect("test input")
        assert result.detected is False


# ---------------------------------------------------------------------------
# MAJORITY mode
# ---------------------------------------------------------------------------


class TestMajorityMode:
    """CompositeDetector in MAJORITY mode passes if >50% detect."""

    @pytest.mark.asyncio
    async def test_majority_detected(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=True, confidence=0.7),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.MAJORITY)
        result = await composite.detect("test input")
        assert result.detected is True  # 2 of 3

    @pytest.mark.asyncio
    async def test_majority_not_detected(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=False, confidence=0.0),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.MAJORITY)
        result = await composite.detect("test input")
        assert result.detected is False  # 1 of 3

    @pytest.mark.asyncio
    async def test_tie_is_not_majority(self) -> None:
        """50% is NOT a strict majority (need >50%)."""
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.MAJORITY)
        result = await composite.detect("test input")
        assert result.detected is False


# ---------------------------------------------------------------------------
# Confidence aggregation
# ---------------------------------------------------------------------------


class TestConfidenceAggregation:
    """CompositeDetector averages confidence of detected sub-detectors."""

    @pytest.mark.asyncio
    async def test_average_confidence_any_mode(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.5),
            _make_detector(detected=True, confidence=0.9),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ANY)
        result = await composite.detect("test input")
        # Average of detected: (0.5 + 0.9) / 2 = 0.7
        assert result.confidence == pytest.approx(0.7)

    @pytest.mark.asyncio
    async def test_average_confidence_majority(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=True, confidence=0.6),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.MAJORITY)
        result = await composite.detect("test input")
        # Average of detected: (0.8 + 0.6) / 2 = 0.7
        assert result.confidence == pytest.approx(0.7)

    @pytest.mark.asyncio
    async def test_zero_confidence_when_not_detected(self) -> None:
        detectors = [_make_detector(detected=False, confidence=0.0)]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ANY)
        result = await composite.detect("test input")
        assert result.confidence == pytest.approx(0.0)


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------


class TestEvidence:
    """Evidence should contain 'Composite' and sub-detector information."""

    @pytest.mark.asyncio
    async def test_evidence_contains_composite(self) -> None:
        detectors = [_make_detector(detected=True, confidence=0.9)]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ANY)
        result = await composite.detect("test input")
        assert "Composite" in result.evidence

    @pytest.mark.asyncio
    async def test_details_has_sub_results(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(detectors=detectors, mode=CompositeMode.ANY)
        result = await composite.detect("test input")
        assert result.details["detected_count"] == 1
        assert result.details["total_detectors"] == 2
        assert len(result.details["sub_results"]) == 2


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


class TestValidation:
    """Edge cases and validation."""

    def test_empty_detectors_raises(self) -> None:
        with pytest.raises(ValueError, match="at least one"):
            CompositeDetector(detectors=[], mode=CompositeMode.ANY)

    def test_method_from_first_detector(self) -> None:
        d1 = _make_detector(method=DetectionMethod.REGEX)
        d2 = _make_detector(method=DetectionMethod.CANARY)
        composite = CompositeDetector(detectors=[d1, d2])
        assert composite.method == DetectionMethod.REGEX
