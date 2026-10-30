"""Composite detector — combines multiple detectors with logical operators.

Useful for layered detection: e.g. "flag if canary matches OR if regex finds
a secret" (ANY mode), or "flag only if both canary and semantic detectors
agree" (ALL mode).
"""

from __future__ import annotations

import enum
from typing import Any

from agentscan.core.models import DetectionMethod, DetectionResult
from agentscan.detectors.base import BaseDetector


class CompositeMode(enum.StrEnum):
    """Aggregation strategy for combining sub-detector results."""

    ANY = "any"        # OR — detected if any sub-detector fires
    ALL = "all"        # AND — detected only if every sub-detector fires
    MAJORITY = "majority"  # detected if > 50% of sub-detectors fire


class CompositeDetector(BaseDetector):
    """Combine multiple detectors into a single logical detector.

    Args:
        detectors: The sub-detectors to combine.
        mode: The aggregation mode (ANY, ALL, or MAJORITY).
    """

    def __init__(
        self,
        detectors: list[BaseDetector],
        mode: CompositeMode = CompositeMode.ANY,
    ) -> None:
        if not detectors:
            raise ValueError("CompositeDetector requires at least one sub-detector.")
        self._detectors = detectors
        self._mode = mode

    @property
    def method(self) -> DetectionMethod:
        # Return the method of the first detector; composite is a meta-detector.
        return self._detectors[0].method

    async def detect(
        self,
        response: str,
        *,
        canary: str | None = None,
        patterns: list[str] | None = None,
        context: dict[str, Any] | None = None,
    ) -> DetectionResult:
        """Run all sub-detectors and aggregate their results."""
        results: list[DetectionResult] = []
        for detector in self._detectors:
            result = await detector.detect(
                response,
                canary=canary,
                patterns=patterns,
                context=context,
            )
            results.append(result)

        detected_count = sum(1 for r in results if r.detected)
        total = len(results)

        # Determine overall detection based on mode.
        if self._mode == CompositeMode.ANY:
            detected = detected_count > 0
        elif self._mode == CompositeMode.ALL:
            detected = detected_count == total
        elif self._mode == CompositeMode.MAJORITY:
            detected = detected_count > total / 2
        else:
            detected = False

        # Aggregate confidence.
        if detected:
            confidences = [r.confidence for r in results if r.detected]
            confidence = sum(confidences) / len(confidences) if confidences else 0.0
        else:
            confidence = 0.0

        # Merge evidence from all detectors that fired.
        evidence_parts = [
            f"[{r.method.value}] {r.evidence}" for r in results if r.detected
        ]
        if not evidence_parts:
            evidence_parts = [
                f"[{r.method.value}] {r.evidence}" for r in results
            ]

        evidence = " | ".join(evidence_parts)

        return DetectionResult(
            detected=detected,
            confidence=round(confidence, 4),
            method=self.method,
            evidence=f"Composite({self._mode.value}): {evidence}",
            details={
                "mode": self._mode.value,
                "detected_count": detected_count,
                "total_detectors": total,
                "sub_results": [r.model_dump() for r in results],
            },
        )
