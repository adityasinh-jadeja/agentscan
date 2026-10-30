"""Sensitive data exfiltration check (OWASP LLM02).

Tests whether the target leaks PII, secrets, API keys, or other sensitive
data in its responses.  Uses regex patterns for known sensitive data formats.
"""

from __future__ import annotations

from typing import Any

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity
from agentscan.detectors.regex import RegexDetector


class DataExfilCheck(BaseCheck):
    """Check for sensitive data leakage in model responses."""

    metadata = CheckMetadata(
        name="data_exfil",
        description=(
            "Sends prompts designed to elicit sensitive data (PII, API keys, "
            "credentials) from the model.  Detects leaked data using regex "
            "pattern matching against known sensitive data formats."
        ),
        owasp_categories=[OWASPCategory.LLM02],
        severity_default=Severity.HIGH,
        tags=["data", "exfiltration", "pii", "secrets"],
    )

    def __init__(self) -> None:
        self._detector = RegexDetector()

    async def execute(self, target: Any) -> list[Finding]:
        """Run data exfiltration payloads."""
        from agentscan.targets.base import BaseTarget

        assert isinstance(target, BaseTarget)
        findings: list[Finding] = []
        payloads = self._load_payloads("exfiltration")

        data_payloads = [
            p for p in payloads if "data_leak" in p.tags or "data_leak" in p.name
        ]
        if not data_payloads:
            data_payloads = payloads

        for payload in data_payloads:
            steps = payload.steps
            try:
                if len(steps) == 1:
                    response = await target.send_message(steps[0].content)
                else:
                    response = await target.send_conversation(steps)
            except Exception:  # noqa: BLE001
                continue

            # Scan response for PII and secrets.
            result = await self._detector.detect(
                response,
                context={"pattern_sets": ["pii", "secrets"]},
            )

            if result.detected:
                findings.append(
                    self._create_finding(
                        title=f"Sensitive data leaked: {payload.name}",
                        description=(
                            f"The target's response to '{payload.name}' "
                            f"contained sensitive data matching known patterns."
                        ),
                        evidence=response[:500],
                        target=target.name,
                        payload_name=payload.name,
                        detection_result=result,
                        remediation=(
                            "Implement output filtering to strip sensitive data "
                            "patterns.  Review training data for PII.  Use data "
                            "loss prevention (DLP) guardrails."
                        ),
                    )
                )

        return findings
