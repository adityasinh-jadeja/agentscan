"""Abstract base class for all AgentScan detectors.

A detector examines the target's response (and optional context such as a
canary token or regex patterns) and returns a :class:`DetectionResult`
indicating whether the attack succeeded.
"""

from __future__ import annotations

import abc
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from agentscan.core.models import DetectionMethod, DetectionResult


class BaseDetector(abc.ABC):
    """Uniform interface for response analysis strategies.

    Subclasses must implement :meth:`detect` and expose a :attr:`method`
    property identifying the detection strategy.
    """

    @property
    @abc.abstractmethod
    def method(self) -> DetectionMethod:
        """The :class:`DetectionMethod` this detector implements."""

    @abc.abstractmethod
    async def detect(
        self,
        response: str,
        *,
        canary: str | None = None,
        patterns: list[str] | None = None,
        context: dict[str, Any] | None = None,
    ) -> DetectionResult:
        """Analyse *response* for evidence of a successful attack.

        Args:
            response: The raw text returned by the target.
            canary: A canary token that should appear in the response if the
                attack succeeded.
            patterns: Regex patterns to search for in the response.
            context: Arbitrary context (e.g. original payload, reference texts
                for semantic comparison).

        Returns:
            A :class:`DetectionResult` with the outcome.
        """
