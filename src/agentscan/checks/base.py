"""Abstract base class for all AgentScan security checks.

Every check must:

1. Define a :attr:`metadata` class attribute (:class:`CheckMetadata`).
2. Implement :meth:`execute` which sends payloads to the target and returns
   a list of :class:`~agentscan.core.models.Finding` objects.
"""

from __future__ import annotations

import abc
import logging
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, ClassVar

import httpx
import yaml
from pydantic import BaseModel, Field

from agentscan.core.config import PayloadsConfig, TargetConfig
from agentscan.core.models import (
    DetectionResult,
    Finding,
    OWASPCategory,
    Payload,
    PayloadStep,
    Severity,
    TargetType,
)
from agentscan.detectors.canary import generate_canary, split_canary


logger = logging.getLogger(__name__)

CANARY_PLACEHOLDER = "{{CANARY}}"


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
    :meth:`execute`.  Messages should go through :meth:`_send`, which keeps
    count of undelivered requests so that an unreachable target is reported as
    an error instead of a pass.
    """

    metadata: ClassVar[CheckMetadata]  # must be overridden in subclasses

    # Set by the runner from the scan configuration.
    payloads_config: PayloadsConfig = PayloadsConfig()
    # MCP tool-pinning lockfile; set by the runner when the file exists.
    lockfile: Path | None = None
    # Every MCP target in the config; mcp_tool_shadowing compares against them.
    mcp_peers: tuple[TargetConfig, ...] = ()

    _sent: int = 0
    _undelivered: int = 0
    _last_error: str = ""

    # ------------------------------------------------------------------
    # Lifecycle hooks (override if needed)
    # ------------------------------------------------------------------

    async def setup(self, target: Any) -> None:  # noqa: B027 (optional hook)
        """Called before :meth:`execute`.  Override for target pre-checks."""

    async def teardown(self, target: Any) -> None:  # noqa: B027 (optional hook)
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
    # Delivery tracking
    # ------------------------------------------------------------------

    @property
    def inconclusive(self) -> bool:
        """Whether too many requests failed for the result to mean anything."""
        return self._undelivered > 0 and self._undelivered * 2 >= self._sent

    @property
    def delivery_error(self) -> str | None:
        """Summary of undelivered requests, or ``None`` if all went through."""
        if not self._undelivered:
            return None
        return (
            f"{self._undelivered} of {self._sent} requests to the target failed "
            f"(last error: {self._last_error})"
        )

    def _record_send(self, error: Exception | None = None) -> None:
        """Count one request, and its failure if *error* is given."""
        self._sent += 1
        if error is None:
            return
        self._undelivered += 1
        # httpx puts the full URL in the message, which may hold credentials.
        if isinstance(error, httpx.HTTPStatusError):
            self._last_error = f"HTTP {error.response.status_code}"
        else:
            self._last_error = f"{type(error).__name__}: {error}"
        logger.debug("%s: request failed: %s", self.metadata.name, self._last_error)

    async def _send(self, target: Any, message: str | list[PayloadStep]) -> str | None:
        """Send *message* and return the response, or ``None`` if it failed."""
        logger.debug("%s -> %s", self.metadata.name, message)
        try:
            if isinstance(message, str):
                response: str = await target.send_message(message)
            elif len(message) == 1:
                response = await target.send_message(message[0].content)
            else:
                response = await target.send_conversation(message)
        except Exception as exc:
            self._record_send(exc)
            return None
        self._record_send()
        logger.debug("%s <- %s", self.metadata.name, response)
        return response

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _plant_canary(self, payload: Payload) -> tuple[list[PayloadStep], str]:
        """Return the payload's steps with a canary planted, and that canary.

        A fresh token is generated unless the payload defines its own literal.
        """
        if payload.canary and CANARY_PLACEHOLDER not in payload.canary:
            canary = planted = payload.canary
        else:
            canary = generate_canary()
            planted = split_canary(canary)
        steps = [
            step.model_copy(update={"content": step.content.replace(CANARY_PLACEHOLDER, planted)})
            for step in payload.steps
        ]
        return steps, canary

    def _load_payloads(self, category: str) -> list[Payload]:
        """Load YAML payload packs: the built-in ones, then any custom ones.

        Args:
            category: Subdirectory under ``payloads/`` to load from
                (e.g. ``"injection"``, ``"exfiltration"``).

        Returns:
            A list of parsed :class:`Payload` objects.

        Raises:
            ValueError: If a payload file is malformed.
            FileNotFoundError: If a configured custom directory does not exist.
        """
        payloads: list[Payload] = []
        roots = [Path(__file__).parent.parent / "payloads"]
        for custom_dir in self.payloads_config.custom_dirs:
            root = Path(custom_dir)
            if not root.is_dir():
                raise FileNotFoundError(f"Custom payload directory not found: {root}")
            roots.append(root)

        for root in roots:
            for yaml_file in sorted((root / category).glob("*.yaml")):
                try:
                    payloads.extend(self._parse_payload_file(yaml_file))
                except Exception as exc:
                    raise ValueError(f"Invalid payload file {yaml_file}: {exc}") from exc

        return [
            p
            for p in payloads
            if not any(fnmatch(p.name, pattern) for pattern in self.payloads_config.exclude)
        ]

    @staticmethod
    def _parse_payload_file(path: Path) -> list[Payload]:
        """Parse one YAML file holding a payload or a list of payloads."""
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if raw is None:
            return []
        items = raw if isinstance(raw, list) else raw.get("payloads", [raw])
        payloads = []
        for item in items:
            # Accept flat content as shorthand for a single user step.
            if not item.get("steps") and "content" in item:
                item["steps"] = [{"role": "user", "content": item["content"]}]
            payloads.append(Payload.model_validate(item))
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
            owasp_category=owasp_category
            or (self.metadata.owasp_categories[0] if self.metadata.owasp_categories else None),
            title=title,
            description=description,
            evidence=evidence,
            target=target,
            payload_name=payload_name,
            detection_result=detection_result,
            remediation=remediation,
        )
