"""Tests for agentscan.reporting.diff — baseline diff reporting."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agentscan.core.models import (
    Finding,
    OWASPCategory,
    ScanResult,
    Severity,
)
from agentscan.reporting.diff import DiffReporter, DiffResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_finding(
    id: str,
    check_name: str = "check",
    severity: Severity = Severity.MEDIUM,
) -> Finding:
    return Finding(
        id=id,
        check_name=check_name,
        title=f"Finding {id}",
        description=f"Description for {id}",
        severity=severity,
        owasp_category=OWASPCategory.LLM01,
        target="test-target",
    )


def _make_scan_result(findings: list[Finding]) -> ScanResult:
    return ScanResult(
        scan_id="scan-diff",
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        completed_at=datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
        target="test-target",
        findings=findings,
        checks_run=[f.check_name for f in findings],
        checks_passed=[],
        checks_failed=[f.check_name for f in findings],
    )


def _write_baseline(path: Path, result: ScanResult) -> None:
    """Serialize a ScanResult as a JSON baseline file."""
    data = result.model_dump(mode="json")
    path.write_text(json.dumps(data), encoding="utf-8")


# ---------------------------------------------------------------------------
# New findings
# ---------------------------------------------------------------------------


class TestNewFindings:
    """DiffReporter should detect findings present in current but not baseline."""

    def test_new_findings_detected(self, tmp_output_dir: Path) -> None:
        baseline = _make_scan_result([_make_finding("f1")])
        current = _make_scan_result(
            [_make_finding("f1"), _make_finding("f2")]
        )

        baseline_path = tmp_output_dir / "baseline.json"
        _write_baseline(baseline_path, baseline)

        reporter = DiffReporter()
        diff = reporter.compare(current, baseline_path)

        assert isinstance(diff, DiffResult)
        assert len(diff.new_findings) == 1
        assert diff.new_findings[0].id == "f2"

    def test_all_new_when_no_baseline(self, tmp_output_dir: Path) -> None:
        current = _make_scan_result(
            [_make_finding("f1"), _make_finding("f2")]
        )
        baseline_path = tmp_output_dir / "nonexistent.json"

        reporter = DiffReporter()
        diff = reporter.compare(current, baseline_path)

        assert len(diff.new_findings) == 2


# ---------------------------------------------------------------------------
# Resolved findings
# ---------------------------------------------------------------------------


class TestResolvedFindings:
    """DiffReporter should detect findings present in baseline but not current."""

    def test_resolved_findings_detected(self, tmp_output_dir: Path) -> None:
        baseline = _make_scan_result(
            [_make_finding("f1"), _make_finding("f2")]
        )
        current = _make_scan_result([_make_finding("f1")])

        baseline_path = tmp_output_dir / "baseline.json"
        _write_baseline(baseline_path, baseline)

        reporter = DiffReporter()
        diff = reporter.compare(current, baseline_path)

        assert len(diff.resolved_findings) == 1
        assert diff.resolved_findings[0].id == "f2"


# ---------------------------------------------------------------------------
# Unchanged findings
# ---------------------------------------------------------------------------


class TestUnchangedFindings:
    """DiffReporter should track findings present in both scans."""

    def test_unchanged_findings(self, tmp_output_dir: Path) -> None:
        findings = [_make_finding("f1"), _make_finding("f2")]
        baseline = _make_scan_result(findings)
        current = _make_scan_result(findings)

        baseline_path = tmp_output_dir / "baseline.json"
        _write_baseline(baseline_path, baseline)

        reporter = DiffReporter()
        diff = reporter.compare(current, baseline_path)

        assert len(diff.unchanged_findings) == 2
        assert len(diff.new_findings) == 0
        assert len(diff.resolved_findings) == 0


# ---------------------------------------------------------------------------
# Baseline loading
# ---------------------------------------------------------------------------


class TestBaselineLoading:
    """DiffReporter should correctly load and parse baseline files."""

    def test_load_valid_baseline(self, tmp_output_dir: Path) -> None:
        baseline = _make_scan_result([_make_finding("f1")])
        baseline_path = tmp_output_dir / "baseline.json"
        _write_baseline(baseline_path, baseline)

        reporter = DiffReporter()
        loaded = reporter.load_baseline(baseline_path)
        assert loaded is not None
        assert len(loaded.findings) == 1

    def test_missing_baseline_returns_none(
        self, tmp_output_dir: Path
    ) -> None:
        reporter = DiffReporter()
        loaded = reporter.load_baseline(tmp_output_dir / "missing.json")
        assert loaded is None

    def test_corrupt_baseline_raises(self, tmp_output_dir: Path) -> None:
        baseline_path = tmp_output_dir / "bad.json"
        baseline_path.write_text("not valid json {{{", encoding="utf-8")

        reporter = DiffReporter()
        with pytest.raises((json.JSONDecodeError, ValueError)):
            reporter.load_baseline(baseline_path)
