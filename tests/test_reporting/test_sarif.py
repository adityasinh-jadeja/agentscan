"""Tests for agentscan.reporting.sarif — SARIF 2.1.0 report output."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentscan.core.models import ScanResult, Severity
from agentscan.reporting.sarif import SARIFReporter


class TestSARIFStructure:
    """SARIFReporter should produce valid SARIF 2.1.0 JSON."""

    def test_valid_sarif_schema(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = SARIFReporter()
        output = tmp_output_dir / "report.sarif"
        reporter.generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        assert data["version"] == "2.1.0"
        assert "$schema" in data
        assert "runs" in data
        assert len(data["runs"]) >= 1

    def test_tool_info(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = SARIFReporter()
        output = tmp_output_dir / "report.sarif"
        reporter.generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        tool = data["runs"][0]["tool"]["driver"]
        assert tool["name"] == "agentscan"
        assert "version" in tool


class TestSARIFFindings:
    """Findings should be mapped to SARIF results."""

    def test_findings_mapped_to_results(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = SARIFReporter()
        output = tmp_output_dir / "report.sarif"
        reporter.generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        results = data["runs"][0]["results"]
        assert len(results) == len(sample_scan_result.findings)

    def test_result_has_message(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = SARIFReporter()
        output = tmp_output_dir / "report.sarif"
        reporter.generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        for result in data["runs"][0]["results"]:
            assert "message" in result
            assert "text" in result["message"]


class TestSARIFSeverityMapping:
    """SARIF severity levels should map from AgentScan severities."""

    def test_severity_mapping(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = SARIFReporter()
        output = tmp_output_dir / "report.sarif"
        reporter.generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        results = data["runs"][0]["results"]

        # SARIF uses: error, warning, note, none
        valid_levels = {"error", "warning", "note", "none"}
        for result in results:
            level = result.get("level", "warning")
            assert level in valid_levels


class TestSARIFOWASPReferences:
    """SARIF rules should include OWASP references."""

    def test_owasp_in_rules(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = SARIFReporter()
        output = tmp_output_dir / "report.sarif"
        reporter.generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        rules = data["runs"][0]["tool"]["driver"].get("rules", [])
        assert len(rules) >= 1

        # At least some rules should reference OWASP
        owasp_refs = []
        for rule in rules:
            tags = rule.get("properties", {}).get("tags", [])
            owasp_refs.extend(t for t in tags if "OWASP" in t.upper() or "LLM" in t.upper())
        assert len(owasp_refs) >= 1
