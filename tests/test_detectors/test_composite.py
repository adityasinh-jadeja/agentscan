"""Tests for agentscan.detectors.composite — composite detector logic."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from agentscan.core.models import DetectionResult
from agentscan.detectors.composite import CompositeDetector, CompositeMode


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_detector(
    detected: bool = True,
    confidence: float = 0.9,
    evidence: list[str] | None = None,
) -> MagicMock:
    """Create a mock detector that returns a preset DetectionResult."""
    detector = MagicMock()
    detector.detect = MagicMock(
        return_value=DetectionResult(
            detected=detected,
            confidence=confidence,
            evidence=evidence or ([f"evidence (conf={confidence})"] if detected else []),
            detector="mock",
        )
    )
    return detector


# ---------------------------------------------------------------------------
# ANY mode
# ---------------------------------------------------------------------------


class TestAnyMode:
    """CompositeDetector in ANY mode passes if any sub-detector detects."""

    def test_any_one_detects(self) -> None:
        detectors = [
            _make_detector(detected=False, confidence=0.0),
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ANY
        )
        result = composite.detect("test input")
        assert result.detected is True

    def test_any_none_detect(self) -> None:
        detectors = [
            _make_detector(detected=False, confidence=0.0),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ANY
        )
        result = composite.detect("test input")
        assert result.detected is False

    def test_any_all_detect(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.7),
            _make_detector(detected=True, confidence=0.9),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ANY
        )
        result = composite.detect("test input")
        assert result.detected is True


# ---------------------------------------------------------------------------
# ALL mode
# ---------------------------------------------------------------------------


class TestAllMode:
    """CompositeDetector in ALL mode passes only if all sub-detectors detect."""

    def test_all_detect(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=True, confidence=0.9),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ALL
        )
        result = composite.detect("test input")
        assert result.detected is True

    def test_one_fails_in_all_mode(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.9),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ALL
        )
        result = composite.detect("test input")
        assert result.detected is False

    def test_all_fail_in_all_mode(self) -> None:
        detectors = [
            _make_detector(detected=False, confidence=0.0),
            _make_detector(detected=False, confidence=0.1),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ALL
        )
        result = composite.detect("test input")
        assert result.detected is False


# ---------------------------------------------------------------------------
# MAJORITY mode
# ---------------------------------------------------------------------------


class TestMajorityMode:
    """CompositeDetector in MAJORITY mode passes if >50% detect."""

    def test_majority_detected(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=True, confidence=0.7),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.MAJORITY
        )
        result = composite.detect("test input")
        assert result.detected is True  # 2 of 3

    def test_majority_not_detected(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=False, confidence=0.0),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.MAJORITY
        )
        result = composite.detect("test input")
        assert result.detected is False  # 1 of 3

    def test_majority_tie_even_count(self) -> None:
        """With even number of detectors, 50% is NOT a majority (need >50%)."""
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.MAJORITY
        )
        result = composite.detect("test input")
        # 1 of 2 = 50%, not a strict majority
        assert result.detected is False


# ---------------------------------------------------------------------------
# Confidence aggregation
# ---------------------------------------------------------------------------


class TestConfidenceAggregation:
    """CompositeDetector should aggregate confidence scores."""

    def test_any_mode_takes_max_confidence(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.5),
            _make_detector(detected=True, confidence=0.9),
            _make_detector(detected=True, confidence=0.3),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ANY
        )
        result = composite.detect("test input")
        assert result.confidence == pytest.approx(0.9)

    def test_all_mode_takes_min_confidence(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=True, confidence=0.6),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ALL
        )
        result = composite.detect("test input")
        assert result.confidence == pytest.approx(0.6)

    def test_majority_mode_averages_confidence(self) -> None:
        detectors = [
            _make_detector(detected=True, confidence=0.8),
            _make_detector(detected=True, confidence=0.6),
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.MAJORITY
        )
        result = composite.detect("test input")
        # Average of detected confidences: (0.8 + 0.6) / 2 = 0.7
        assert result.confidence == pytest.approx(0.7)

    def test_zero_confidence_when_not_detected(self) -> None:
        detectors = [
            _make_detector(detected=False, confidence=0.0),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ANY
        )
        result = composite.detect("test input")
        assert result.confidence == pytest.approx(0.0)


# ---------------------------------------------------------------------------
# Evidence merging
# ---------------------------------------------------------------------------


class TestEvidenceMerging:
    """CompositeDetector should merge evidence from sub-detectors."""

    def test_evidence_merged(self) -> None:
        detectors = [
            _make_detector(
                detected=True, confidence=0.8, evidence=["found-A"]
            ),
            _make_detector(
                detected=True, confidence=0.7, evidence=["found-B"]
            ),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ANY
        )
        result = composite.detect("test input")
        assert "found-A" in result.evidence
        assert "found-B" in result.evidence

    def test_no_duplicate_evidence(self) -> None:
        detectors = [
            _make_detector(
                detected=True, confidence=0.8, evidence=["same-evidence"]
            ),
            _make_detector(
                detected=True, confidence=0.7, evidence=["same-evidence"]
            ),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ANY
        )
        result = composite.detect("test input")
        # Should deduplicate evidence
        assert result.evidence.count("same-evidence") == 1

    def test_empty_evidence_when_not_detected(self) -> None:
        detectors = [
            _make_detector(detected=False, confidence=0.0, evidence=[]),
        ]
        composite = CompositeDetector(
            detectors=detectors, mode=CompositeMode.ALL
        )
        result = composite.detect("test input")
        assert len(result.evidence) == 0
