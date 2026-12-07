"""Tests for agentscan.reporting.html."""

from __future__ import annotations

from typing import TYPE_CHECKING

from agentscan.core.models import CheckResult, CheckStatus, Finding, ScanResult, Severity
from agentscan.reporting.html import HTMLReporter


if TYPE_CHECKING:
    from pathlib import Path


async def test_evidence_is_escaped(tmp_path: Path) -> None:
    """Evidence is untrusted model output and must not run in the report."""
    finding = Finding(
        check_name="c", title="t", severity=Severity.HIGH, evidence="<script>alert(1)</script>"
    )
    result = ScanResult(
        target_name="t",
        check_results=[CheckResult(check_name="c", status=CheckStatus.FAILED, findings=[finding])],
    )

    path = await HTMLReporter().generate(result, tmp_path / "report.html")

    html = path.read_text(encoding="utf-8")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
