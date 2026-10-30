"""Abstract base class for all AgentScan security checks.

Every check must:

1. Define a :attr:`metadata` class attribute (:class:`CheckMetadata`).
2. Implement :meth:`execute` which sends payloads to the target and returns
   a list of :class:`~agentscan.core.models.Finding` objects.
"""

from __future__ import annotations

import abc
import importlib.resources
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from agentscan.core.models import (
    DetectionMethod,
    DetectionResult,
    Finding,
    OWASPCategory,
    Payload,
    PayloadStep,
    Severity,
    TargetType,
)


class CheckMetadata(BaseModel):
    """Metadata that describes a security check."""

    model_config = {"frozen": True}

    name: str = Field(..., description="Unique machine-readable check name.")
    description: str = Field("", description="Human-readable description of what the check tests.")
    owasp_categories: list[OWASPCategory] = Field(
        default_factory=list,
        description="OWASP LLM Top-10 categories this check covers.",
    )
    severity_default: Severity = Field(
        Severity.HIGH,
        description="Default severity for findings produced by this check.",
    )
    tags: list[str] = Field(default_factory=list, description="Free-form tags.")
    requires_target_types: list[TargetType] = Field(
        default_factory=list,
        description="Target types this check can run against.  Empty = all.",
    )


class BaseCheck(abc.ABC):
    """Base class for all security checks.

    Subclasses must set a ``metadata`` class attribute and implement
    :meth:`execute`.  The :meth:`run` template method handles timing,
    error wrapping, and lifecycle hooks.
    """

    metadata: CheckMetadata  # must be overridden in subclasses

    # ------------------------------------------------------------------
    # Lifecycle hooks (override if needed)
    # ------------------------------------------------------------------

    async def setup(self, target: Any) -> None:
        """Called before :meth:`execute`.  Override for target pre-checks."""

    async def teardown(self, target: Any) -> None:
        """Called after :meth:`execute`.  Override for cleanup."""

    # ------------------------------------------------------------------
    # Abstract entry point
    # ------------------------------------------------------------------

    @abc.abstractmethod
    async def execute(self, target: Any) -> list[Finding]:
        """Run the check against *target* and return findings.

        This is where the actual security testing logic lives.  Implementations
        should:

        1. Load payloads via :meth:`_load_payloads`.
        2. Send each payload to the target.
        3. Run a detector against the response.
        4. Create :class:`Finding` objects for detected issues.

        Args:
            target: A connected :class:`~agentscan.targets.base.BaseTarget`.

        Returns:
            A list of findings (empty if the check passes).
        """

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _load_payloads(self, category: str) -> list[Payload]:
        """Load YAML payload packs from the built-in payloads directory.

        Args:
            category: Subdirectory under ``payloads/`` to load from
                (e.g. ``"injection"``, ``"exfiltration"``).

        Returns:
            A list of parsed :class:`Payload` objects.
        """
        payloads: list[Payload] = []
        payloads_root = Path(__file__).parent.parent / "payloads" / category

        if not payloads_root.exists():
            return payloads

        for yaml_file in sorted(payloads_root.glob("*.yaml")):
            try:
                raw = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
                if raw is None:
                    continue
                items = raw if isinstance(raw, list) else raw.get("payloads", [raw])
                for item in items:
                    # Normalise steps — accept both dict-of-steps and flat content.
                    steps = item.get("steps", [])
                    if not steps and "content" in item:
                        steps = [{"role": "user", "content": item["content"]}]
                    item["steps"] = steps
                    payloads.append(Payload.model_validate(item))
            except Exception:  # noqa: BLE001
                continue  # skip malformed payload files gracefully

        return payloads

    def _create_finding(
        self,
        *,
        title: str,
        description: str = "",
        evidence: str = "",
        target: str = "",
        payload_name: str = "",
        detection_result: DetectionResult | None = None,
        severity: Severity | None = None,
        owasp_category: OWASPCategory | None = None,
        remediation: str = "",
    ) -> Finding:
        """Create a :class:`Finding` with consistent defaults from this check.

        Args:
            title: Short summary of the finding.
            description: Detailed description.
            evidence: Raw evidence from the response.
            target: Name of the target tested.
            payload_name: Name of the payload that triggered the finding.
            detection_result: The detection result, if any.
            severity: Override severity (defaults to check metadata).
            owasp_category: Override OWASP category.
            remediation: Suggested fix.

        Returns:
            A populated :class:`Finding`.
        """
        return Finding(
            check_name=self.metadata.name,
            severity=severity or self.metadata.severity_default,
            owasp_category=owasp_category or (
                self.metadata.owasp_categories[0] if self.metadata.owasp_categories else None
            ),
            title=title,
            description=description,
            evidence=evidence,
            target=target,
            payload_name=payload_name,
            detection_result=detection_result,
            remediation=remediation,
        )
