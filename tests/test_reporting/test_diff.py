"""Tests for agentscan.reporting.diff — baseline diff reporting."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from agentscan.core.models import CheckResult, CheckStatus, Finding, ScanResult, Severity
from agentscan.reporting.diff import DiffReporter, compute_diff, load_baseline


if TYPE_CHECKING:
    from pathlib import Path


def _scan(*titles: str) -> ScanResult:
    findings = [Finding(check_name="check", title=t, severity=Severity.MEDIUM) for t in titles]
    return ScanResult(
        target_name="t",
        check_results=[
            CheckResult(check_name="check", status=CheckStatus.FAILED, findings=findings)
        ],
    )


def test_compute_diff_matches_findings_by_identity_not_id() -> None:
    diff = compute_diff(current=_scan("kept", "new"), baseline=_scan("kept", "gone"))

    assert [f.title for f in diff.new_findings] == ["new"]
    assert [f.title for f in diff.resolved_findings] == ["gone"]
    assert [f.title for f in diff.unchanged_findings] == ["kept"]


async def test_reporter_writes_diff_against_baseline_file(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text(_scan("kept", "gone").model_dump_json(), encoding="utf-8")

    path = await DiffReporter(baseline).generate(_scan("kept", "new"), tmp_path / "diff.json")

    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["summary"] == {"new": 1, "resolved": 1, "unchanged": 1}


def test_load_baseline_rejects_missing_and_corrupt_files(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_baseline(tmp_path / "missing.json")

    corrupt = tmp_path / "bad.json"
    corrupt.write_text("not json {{{", encoding="utf-8")
    with pytest.raises(ValueError):
        load_baseline(corrupt)
