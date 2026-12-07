"""Tests for agentscan.reporting.sarif — SARIF 2.1.0 report output."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from agentscan.reporting.sarif import SARIFReporter


if TYPE_CHECKING:
    from pathlib import Path

    from agentscan.core.models import ScanResult


class TestSARIFReporter:
    """SARIFReporter should produce valid SARIF 2.1.0 JSON."""

    @pytest.mark.asyncio
    async def test_valid_sarif_structure(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.sarif"
        await SARIFReporter().generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        assert data["version"] == "2.1.0"
        assert "$schema" in data
        assert "runs" in data
        assert len(data["runs"]) >= 1

    @pytest.mark.asyncio
    async def test_tool_name(self, sample_scan_result: ScanResult, tmp_output_dir: Path) -> None:
        output = tmp_output_dir / "report.sarif"
        await SARIFReporter().generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        tool = data["runs"][0]["tool"]["driver"]
        assert tool["name"] == "AgentScan"

    @pytest.mark.asyncio
    async def test_findings_count(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.sarif"
        await SARIFReporter().generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        results = data["runs"][0]["results"]
        assert len(results) == 3

    @pytest.mark.asyncio
    async def test_severity_mapping(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.sarif"
        await SARIFReporter().generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        results = data["runs"][0]["results"]

        valid_levels = {"error", "warning", "note", "none"}
        for result in results:
            assert result["level"] in valid_levels

    @pytest.mark.asyncio
    async def test_rules_have_owasp_tags(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.sarif"
        await SARIFReporter().generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        rules = data["runs"][0]["tool"]["driver"].get("rules", [])
        assert len(rules) >= 1

        # At least some rules should reference LLM in tags
        owasp_refs = []
        for rule in rules:
            tags = rule.get("properties", {}).get("tags", [])
            owasp_refs.extend(t for t in tags if "LLM" in t.upper())
        assert len(owasp_refs) >= 1

    @pytest.mark.asyncio
    async def test_message_present(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        output = tmp_output_dir / "report.sarif"
        await SARIFReporter().generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        for result in data["runs"][0]["results"]:
            assert "message" in result
            assert "text" in result["message"]
            assert len(result["message"]["text"]) > 0
