"""Tests for agentscan.reporting.markdown_reporter — Markdown report output."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from agentscan.core.models import ScanResult
from agentscan.reporting.markdown_reporter import MarkdownReporter


if TYPE_CHECKING:
    from pathlib import Path


class TestMarkdownReporter:
    """MarkdownReporter should produce valid, readable Markdown."""

    @pytest.mark.asyncio
    async def test_generates_markdown(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.md"
        await MarkdownReporter().generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        assert content.startswith("#")
        assert len(content) > 100

    @pytest.mark.asyncio
    async def test_contains_finding_titles(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.md"
        await MarkdownReporter().generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        # sample_scan_result has 3 findings with these titles
        for cr in sample_scan_result.check_results:
            for finding in cr.findings:
                assert finding.title in content

    @pytest.mark.asyncio
    async def test_severity_sections(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.md"
        await MarkdownReporter().generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        content_upper = content.upper()
        assert "CRITICAL" in content_upper
        assert "HIGH" in content_upper
        assert "MEDIUM" in content_upper

    @pytest.mark.asyncio
    async def test_severity_ordering(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.md"
        await MarkdownReporter().generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        content_upper = content.upper()
        critical_pos = content_upper.find("CRITICAL")
        high_pos = content_upper.find("HIGH")
        medium_pos = content_upper.find("MEDIUM")
        # CRITICAL should appear before HIGH which should appear before MEDIUM
        assert critical_pos < high_pos
        assert high_pos < medium_pos

    @pytest.mark.asyncio
    async def test_summary_present(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.md"
        await MarkdownReporter().generate(sample_scan_result, output)

        content = output.read_text(encoding="utf-8")
        content_lower = content.lower()
        assert "summary" in content_lower

    @pytest.mark.asyncio
    async def test_empty_findings(self, tmp_output_dir: Path) -> None:
        result = ScanResult(target_name="empty-target", check_results=[])
        output = tmp_output_dir / "empty.md"
        await MarkdownReporter().generate(result, output)

        content = output.read_text(encoding="utf-8")
        assert len(content) > 0
        content_lower = content.lower()
        assert "no findings" in content_lower or "passed" in content_lower
