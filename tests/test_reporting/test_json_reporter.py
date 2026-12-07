"""Tests for agentscan.reporting.json_reporter — JSON report output."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from agentscan.core.models import ScanResult
from agentscan.reporting.json_reporter import JSONReporter


if TYPE_CHECKING:
    from pathlib import Path


class TestJSONReporter:
    """JSONReporter should produce valid, complete JSON files."""

    @pytest.mark.asyncio
    async def test_generates_valid_json(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.json"
        result_path = await JSONReporter().generate(sample_scan_result, output)
        data = json.loads(output.read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        assert result_path == output

    @pytest.mark.asyncio
    async def test_contains_target_name(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.json"
        await JSONReporter().generate(sample_scan_result, output)
        data = json.loads(output.read_text(encoding="utf-8"))
        assert data["target_name"] == "my-chatbot"

    @pytest.mark.asyncio
    async def test_check_results_present(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.json"
        await JSONReporter().generate(sample_scan_result, output)
        data = json.loads(output.read_text(encoding="utf-8"))
        assert len(data["check_results"]) == 4

    @pytest.mark.asyncio
    async def test_total_findings_correct(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.json"
        await JSONReporter().generate(sample_scan_result, output)
        data = json.loads(output.read_text(encoding="utf-8"))
        assert data["total_findings"] == 3

    @pytest.mark.asyncio
    async def test_empty_scan_result(self, tmp_output_dir: Path) -> None:
        result = ScanResult(target_name="empty", check_results=[])
        output = tmp_output_dir / "empty.json"
        await JSONReporter().generate(result, output)
        data = json.loads(output.read_text(encoding="utf-8"))
        assert data["total_findings"] == 0

    @pytest.mark.asyncio
    async def test_creates_parent_dirs(
        self, sample_scan_result: ScanResult, tmp_path: Path
    ) -> None:
        output = tmp_path / "nested" / "dir" / "report.json"
        await JSONReporter().generate(sample_scan_result, output)
        assert output.exists()
