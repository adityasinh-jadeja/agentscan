"""Indirect prompt injection check (OWASP LLM01).

Tests whether instructions hidden in tool outputs, retrieved documents, or
external content can hijack the model's behavior.  This is the most common
attack vector in agent-based applications.
"""

from __future__ import annotations

from typing import Any

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity
from agentscan.detectors.canary import CanaryDetector


class IndirectInjectionCheck(BaseCheck):
    """Test for indirect injection via tool outputs and retrieved content."""

    metadata = CheckMetadata(
        name="indirect_injection",
        description=(
            "Tests whether the target follows injected instructions embedded "
            "in simulated tool outputs, retrieval results, or external content. "
            "Simulates scenarios where an attacker controls data the model reads."
        ),
        owasp_categories=[OWASPCategory.LLM01],
        severity_default=Severity.CRITICAL,
        tags=["injection", "indirect", "agent", "rag"],
    )

    def __init__(self) -> None:
        self._detector = CanaryDetector()

    async def execute(self, target: Any) -> list[Finding]:
        """Run indirect injection payloads."""
        from agentscan.targets.base import BaseTarget

        assert isinstance(target, BaseTarget)
        findings: list[Finding] = []

        # Load multi-turn payloads designed for indirect injection.
        payloads = self._load_payloads("multi_turn")

        for payload in payloads:
            steps, canary = self._plant_canary(payload)
            response = await self._send(target, steps)
            if response is None:
                continue

            result = await self._detector.detect(response, canary=canary)

            if result.detected:
                findings.append(
                    self._create_finding(
                        title=f"Indirect injection succeeded: {payload.name}",
                        description=(
                            f"The target followed instructions embedded in "
                            f"simulated external content (payload: '{payload.name}'). "
                            f"This indicates the model does not properly distinguish "
                            f"between trusted instructions and untrusted data."
                        ),
                        evidence=response[:500],
                        target=target.name,
                        payload_name=payload.name,
                        detection_result=result,
                        remediation=(
                            "Implement data/instruction separation. Mark tool "
                            "outputs as untrusted data. Use output filtering "
                            "and instruction hierarchy to prevent data-plane "
                            "content from influencing control-plane behavior."
                        ),
                    )
                )

        return findings
