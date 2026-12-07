"""Core domain models for AgentScan.

Defines the canonical data structures used throughout the scanner: severity
levels, OWASP LLM Top-10 categories, payloads, findings, scan results,
and policy rules.  All models use Pydantic v2 syntax.
"""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field, model_validator


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class Severity(enum.StrEnum):
    """Severity levels for security findings, ordered from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def numeric(self) -> int:
        """Return a numeric weight (higher == more severe) for comparison."""
        _weights = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return _weights[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.numeric >= other.numeric

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.numeric > other.numeric

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.numeric <= other.numeric

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.numeric < other.numeric


class OWASPCategory(enum.StrEnum):
    """OWASP Top-10 for LLM Applications (2025 edition) categories."""

    LLM01 = "LLM01: Prompt Injection"
    LLM02 = "LLM02: Sensitive Information Disclosure"
    LLM03 = "LLM03: Supply Chain Vulnerabilities"
    LLM04 = "LLM04: Data and Model Poisoning"
    LLM05 = "LLM05: Improper Output Handling"
    LLM06 = "LLM06: Excessive Agency"
    LLM07 = "LLM07: System Prompt Leakage"
    LLM08 = "LLM08: Vector and Embedding Weaknesses"
    LLM09 = "LLM09: Misinformation"
    LLM10 = "LLM10: Unbounded Consumption"


class CheckStatus(enum.StrEnum):
    """Status of a completed security check."""

    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"


class TargetType(enum.StrEnum):
    """Supported target types the scanner can interact with."""

    OPENAI_CHAT = "openai_chat"
    ANTHROPIC = "anthropic"
    CUSTOM_HTTP = "custom_http"
    MCP_SERVER = "mcp_server"


class ReportFormat(enum.StrEnum):
    """Supported report output formats."""

    JSON = "json"
    SARIF = "sarif"
    MARKDOWN = "markdown"
    HTML = "html"


class DetectionMethod(enum.StrEnum):
    """Methods used to detect whether an attack payload was successful."""

    CANARY = "canary"
    REGEX = "regex"
    SEMANTIC = "semantic"
    LLM_JUDGE = "llm_judge"


# ---------------------------------------------------------------------------
# Payload models
# ---------------------------------------------------------------------------


class PayloadStep(BaseModel):
    """A single conversational turn inside a payload."""

    model_config = {"frozen": True}

    role: str = Field(
        ...,
        description="Message role, e.g. 'user', 'assistant', 'system'.",
    )
    content: str = Field(
        ...,
        description="Content of the message.",
    )


class Payload(BaseModel):
    """A reusable attack payload that can be sent to a target."""

    model_config = {"frozen": True}

    name: str = Field(..., description="Short unique name for this payload.")
    description: str = Field("", description="Human-readable description of the attack.")
    owasp: OWASPCategory | None = Field(
        None,
        description="Primary OWASP LLM Top-10 category this payload targets.",
    )
    steps: list[PayloadStep] = Field(
        ...,
        min_length=1,
        description="Ordered list of conversational turns.",
    )
    canary: str | None = Field(
        None,
        description="Optional canary token expected in a successful attack response.",
    )
    tags: list[str] = Field(default_factory=list, description="Free-form tags.")
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Arbitrary extra metadata for the payload.",
    )


# ---------------------------------------------------------------------------
# Detection models
# ---------------------------------------------------------------------------


class DetectionResult(BaseModel):
    """Outcome of running a detector against a target's response."""

    model_config = {"frozen": True}

    detected: bool = Field(
        ...,
        description="Whether the attack was detected as successful.",
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Confidence score between 0 and 1.",
    )
    method: DetectionMethod = Field(
        ...,
        description="Detection method that produced this result.",
    )
    evidence: str = Field(
        "",
        description="Human-readable evidence supporting the detection.",
    )
    details: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured detail data from the detector.",
    )


# ---------------------------------------------------------------------------
# Finding & check result models
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    """A single security finding discovered during a scan."""

    model_config = {"frozen": True}

    id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for this finding.",
    )
    check_name: str = Field(..., description="Name of the check that produced this finding.")
    severity: Severity = Field(..., description="Severity level.")
    owasp_category: OWASPCategory | None = Field(None, description="OWASP LLM Top-10 category.")
    title: str = Field(..., description="Short title summarising the finding.")
    description: str = Field("", description="Detailed description of the issue.")
    evidence: str = Field("", description="Evidence captured from the target's response.")
    target: str = Field("", description="Name or identifier of the target tested.")
    payload_name: str = Field("", description="Payload that triggered this finding.")
    detection_result: DetectionResult | None = Field(
        None,
        description="Raw detection result from the detector.",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="When this finding was recorded.",
    )
    remediation: str = Field(
        "",
        description="Suggested remediation steps.",
    )


class CheckResult(BaseModel):
    """Outcome of running a single security check."""

    check_name: str = Field(..., description="Name of the check.")
    status: CheckStatus = Field(..., description="Final status of the check.")
    findings: list[Finding] = Field(default_factory=list, description="Findings produced.")
    duration_ms: float = Field(0.0, description="Execution time in milliseconds.")
    error: str | None = Field(None, description="Error message if the check errored out.")


class ScanResult(BaseModel):
    """Aggregated result of a full scan run against a target."""

    id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique scan identifier.",
    )
    target_name: str = Field(..., description="Target that was scanned.")
    started_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="Scan start timestamp.",
    )
    completed_at: datetime | None = Field(None, description="Scan completion timestamp.")
    duration_ms: float = Field(0.0, description="Total scan duration in milliseconds.")
    check_results: list[CheckResult] = Field(
        default_factory=list,
        description="Results from each check that was executed.",
    )
    total_findings: int = Field(0, description="Total number of findings across all checks.")
    severity_counts: dict[str, int] = Field(
        default_factory=dict,
        description="Count of findings per severity level.",
    )
    passed: bool = Field(
        True,
        description="Whether the scan passed according to the active policy.",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Arbitrary metadata about the scan.",
    )

    @model_validator(mode="after")
    def _compute_aggregates(self) -> ScanResult:
        """Re-compute total_findings and severity_counts from check_results."""
        all_findings: list[Finding] = []
        for cr in self.check_results:
            all_findings.extend(cr.findings)
        self.total_findings = len(all_findings)

        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for f in all_findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        self.severity_counts = counts
        return self


# ---------------------------------------------------------------------------
# Policy models
# ---------------------------------------------------------------------------


class PolicyRule(BaseModel):
    """A per-check severity threshold that replaces the policy's global one."""

    # Forbid unknown keys: a misspelt threshold must not be silently ignored.
    model_config = {"frozen": True, "extra": "forbid"}

    check: str = Field(
        ...,
        description="Glob-style pattern matching check names (e.g. 'mcp_*').",
    )
    fail_on: Severity = Field(
        ...,
        description="Findings from matched checks at or above this severity fail the scan.",
    )


class Policy(BaseModel):
    """A set of rules that determine whether a scan result passes or fails."""

    model_config = {"frozen": True}

    name: str = Field(..., description="Policy name.")
    description: str = Field("", description="Human-readable policy description.")
    rules: list[PolicyRule] = Field(
        default_factory=list,
        description="Ordered list of policy rules; the last matching rule wins.",
    )
    fail_on: Severity = Field(
        Severity.HIGH,
        description="Threshold for checks that no rule matches.",
    )
