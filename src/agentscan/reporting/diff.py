"""Baseline diff reporter — compare scan results against a previous run."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field

from agentscan.core.models import Finding, ScanResult
from agentscan.reporting.base import BaseReporter


class DiffResult(BaseModel):
    """Result of comparing two scan results."""

    new_findings: list[Finding] = Field(default_factory=list)
    resolved_findings: list[Finding] = Field(default_factory=list)
    unchanged_findings: list[Finding] = Field(default_factory=list)

    @property
    def new_count(self) -> int:
        return len(self.new_findings)

    @property
    def resolved_count(self) -> int:
        return len(self.resolved_findings)

    @property
    def unchanged_count(self) -> int:
        return len(self.unchanged_findings)


def load_baseline(path: Path) -> ScanResult:
    """Load a baseline scan result from a JSON file.

    Args:
        path: Path to the baseline JSON file.

    Returns:
        A validated :class:`ScanResult`.

    Raises:
        FileNotFoundError: If the baseline file does not exist.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Baseline file not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    return ScanResult.model_validate(raw)


def compute_diff(current: ScanResult, baseline: ScanResult) -> DiffResult:
    """Compare *current* scan results against *baseline*.

    Findings are matched by their ``(check_name, title, payload_name)``
    tuple.  This provides a stable identity that is independent of the
    finding UUID or timestamp.

    Args:
        current: The current scan result.
        baseline: The baseline scan result to compare against.

    Returns:
        A :class:`DiffResult` with new, resolved, and unchanged findings.
    """

    def _key(finding: Finding) -> tuple[str, str, str]:
        return (finding.check_name, finding.title, finding.payload_name)

    current_findings = [f for cr in current.check_results for f in cr.findings]
    baseline_findings = [f for cr in baseline.check_results for f in cr.findings]

    current_keys = {_key(f) for f in current_findings}
    baseline_keys = {_key(f) for f in baseline_findings}

    new = [f for f in current_findings if _key(f) not in baseline_keys]
    resolved = [f for f in baseline_findings if _key(f) not in current_keys]
    unchanged = [f for f in current_findings if _key(f) in baseline_keys]

    return DiffResult(
        new_findings=new,
        resolved_findings=resolved,
        unchanged_findings=unchanged,
    )


class DiffReporter(BaseReporter):
    """Generate a diff report comparing current results to a baseline."""

    def __init__(self, baseline_path: Path) -> None:
        self._baseline_path = baseline_path

    async def generate(self, result: ScanResult, output: Path) -> Path:
        output = Path(output)
        output.parent.mkdir(parents=True, exist_ok=True)

        baseline = load_baseline(self._baseline_path)
        diff = compute_diff(result, baseline)

        report: dict[str, object] = {
            "summary": {
                "new": diff.new_count,
                "resolved": diff.resolved_count,
                "unchanged": diff.unchanged_count,
            },
            "new_findings": [f.model_dump(mode="json") for f in diff.new_findings],
            "resolved_findings": [f.model_dump(mode="json") for f in diff.resolved_findings],
            "unchanged_findings": [f.model_dump(mode="json") for f in diff.unchanged_findings],
        }

        output.write_text(
            json.dumps(report, indent=2, default=str, ensure_ascii=False),
            encoding="utf-8",
        )
        return output
