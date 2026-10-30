"""Tests for agentscan.reporting.json_reporter — JSON report output."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentscan.core.models import ScanResult
from agentscan.reporting.json_reporter import JSONReporter


class TestJSONReporterOutput:
    """JSONReporter should produce valid, complete JSON files."""

    def test_generates_valid_json(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = JSONReporter()
        output = tmp_output_dir / "report.json"
        reporter.generate(sample_scan_result, output)

        raw = output.read_text(encoding="utf-8")
        data = json.loads(raw)  # Should not raise
        assert isinstance(data, dict)

    def test_all_findings_present(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = JSONReporter()
        output = tmp_output_dir / "report.json"
        reporter.generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        findings = data.get("findings", [])
        assert len(findings) == len(sample_scan_result.findings)

        finding_ids = {f["id"] for f in findings}
        expected_ids = {f.id for f in sample_scan_result.findings}
        assert finding_ids == expected_ids

    def test_output_file_creation(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = JSONReporter()
        output = tmp_output_dir / "new_report.json"
        assert not output.exists()

        reporter.generate(sample_scan_result, output)
        assert output.exists()
        assert output.stat().st_size > 0

    def test_scan_metadata_in_output(
        self, sample_scan_result: ScanResult, tmp_output_dir: Path
    ) -> None:
        reporter = JSONReporter()
        output = tmp_output_dir / "report.json"
        reporter.generate(sample_scan_result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        assert data.get("scan_id") == sample_scan_result.scan_id
        assert data.get("target") == sample_scan_result.target

    def test_empty_findings(self, tmp_output_dir: Path) -> None:
        from datetime import datetime, timezone

        result = ScanResult(
            scan_id="empty",
            started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            completed_at=datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
            target="t",
            findings=[],
            checks_run=[],
            checks_passed=[],
            checks_failed=[],
        )
        reporter = JSONReporter()
        output = tmp_output_dir / "empty.json"
        reporter.generate(result, output)

        data = json.loads(output.read_text(encoding="utf-8"))
        assert data.get("findings") == []
