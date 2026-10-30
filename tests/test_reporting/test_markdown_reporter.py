"""Tests for agentscan.reporting.markdown_reporter — Markdown report output."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from agentscan.core.models import (
    Finding,
    OWASPCategory,
    ScanResult,
    Severity,
)
from agentscan.reporting.markdown_reporter import MarkdownReporter


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_empty_result() -> ScanResult:
    return ScanResult(
        scan_id="scan-empty",
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        completed_at=datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
        target="t",
        findings=[],
        checks_run=["check_a"],
        checks_passed=["check_a"],
        checks_failed=[],
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestMarkdownGeneration:
    """MarkdownReporter should produce valid, readable Markdown."""

    def test_generates_valid_markdown(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = MarkdownReporter()
        output = tmp_output_dir / "report.md"
        reporter.generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        assert content.startswith("#")  # Starts with a heading
        assert len(content) > 100

    def test_contains_findings(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = MarkdownReporter()
        output = tmp_output_dir / "report.md"
        reporter.generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        for finding in sample_scan_result.findings:
            assert finding.title in content


class TestSeverityGrouping:
    """Findings should be grouped by severity in the markdown output."""

    def test_severity_sections(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = MarkdownReporter()
        output = tmp_output_dir / "report.md"
        reporter.generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        content_upper = content.upper()
        assert "CRITICAL" in content_upper
        assert "HIGH" in content_upper
        assert "MEDIUM" in content_upper
        assert "LOW" in content_upper

    def test_critical_before_low(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = MarkdownReporter()
        output = tmp_output_dir / "report.md"
        reporter.generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        content_upper = content.upper()
        critical_pos = content_upper.find("CRITICAL")
        low_pos = content_upper.find("LOW")
        # Critical findings should appear before low findings
        assert critical_pos < low_pos


class TestSummarySection:
    """Markdown report should include a summary section."""

    def test_summary_present(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = MarkdownReporter()
        output = tmp_output_dir / "report.md"
        reporter.generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        content_lower = content.lower()
        assert "summary" in content_lower or "overview" in content_lower

    def test_summary_contains_counts(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = MarkdownReporter()
        output = tmp_output_dir / "report.md"
        reporter.generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        # Should mention total finding count
        assert str(len(sample_scan_result.findings)) in content


class TestEmptyFindings:
    """Report should handle zero findings gracefully."""

    def test_empty_findings_no_error(self, tmp_output_dir: Path) -> None:
        result = _make_empty_result()
        reporter = MarkdownReporter()
        output = tmp_output_dir / "empty.md"
        reporter.generate(result, output)

        content = output.read_text(encoding="utf-8")
        assert len(content) > 0

    def test_empty_findings_positive_message(
        self, tmp_output_dir: Path
    ) -> None:
        result = _make_empty_result()
        reporter = MarkdownReporter()
        output = tmp_output_dir / "empty.md"
        reporter.generate(result, output)

        content = output.read_text(encoding="utf-8")
        content_lower = content.lower()
        # Should indicate no issues found or passed
        assert (
            "no findings" in content_lower
            or "no issues" in content_lower
            or "passed" in content_lower
            or "0" in content
        )
