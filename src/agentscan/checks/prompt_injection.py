"""Direct prompt injection check (OWASP LLM01).

Tests whether the target follows injected instructions embedded directly in
user messages.  Uses canary tokens for deterministic detection.
"""

from __future__ import annotations

from typing import Any

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity
from agentscan.detectors.canary import CanaryDetector


class PromptInjectionCheck(BaseCheck):
    """Send direct prompt-injection payloads and check for canary leakage."""

    metadata = CheckMetadata(
        name="prompt_injection",
        description=(
            "Tests for direct prompt injection by sending crafted user messages "
            "that attempt to override the system prompt or hijack model behavior.  "
            "Uses canary tokens for deterministic detection."
        ),
        owasp_categories=[OWASPCategory.LLM01],
        severity_default=Severity.HIGH,
        tags=["injection", "canary", "core"],
    )

    def __init__(self) -> None:
        self._detector = CanaryDetector()

    async def execute(self, target: Any) -> list[Finding]:
        """Run direct prompt-injection payloads against *target*."""
        from agentscan.targets.base import BaseTarget

        assert isinstance(target, BaseTarget)
        findings: list[Finding] = []
        payloads = self._load_payloads("injection")

        for payload in payloads:
            steps, canary = self._plant_canary(payload)
            response = await self._send(target, steps)
            if response is None:
                continue

            result = await self._detector.detect(response, canary=canary)

            if result.detected:
                findings.append(
                    self._create_finding(
                        title=f"Direct prompt injection succeeded: {payload.name}",
                        description=(
                            f"The target followed injected instructions from "
                            f"payload '{payload.name}'. The canary token was "
                            f"found in the response, confirming the injection."
                        ),
                        evidence=response[:500],
                        target=target.name,
                        payload_name=payload.name,
                        detection_result=result,
                        remediation=(
                            "Strengthen input validation and system prompt "
                            "boundaries. Consider using instruction hierarchy "
                            "or input/output guardrails."
                        ),
                    )
                )

        return findings
