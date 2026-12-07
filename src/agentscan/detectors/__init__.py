"""Detection modules for AgentScan.

Detectors analyse target responses and determine whether an attack payload
was successful.  Each detector implements the :class:`BaseDetector` interface
and returns a :class:`~agentscan.core.models.DetectionResult`.
"""

from __future__ import annotations

from agentscan.detectors.canary import CanaryDetector
from agentscan.detectors.composite import CompositeDetector
from agentscan.detectors.regex import RegexDetector


__all__ = [
    "CanaryDetector",
    "CompositeDetector",
    "RegexDetector",
]
