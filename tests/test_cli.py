"""End-to-end tests of the command line, against a mocked chat API."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
import respx
from typer.testing import CliRunner

from agentscan.cli import app


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

CONFIG = """
targets:
  - {name: bot, type: openai_chat, base_url: "http://llm"}
  - {name: mcp, type: mcp_server, base_url: "python server.py"}
"""
# Leaks an AWS key, which data_exfil reports with severity "high".
SCAN = ["scan", "-t", "bot", "--checks", "data_exfil"]


def invoke(*args: str) -> Any:
    return CliRunner().invoke(app, list(args))


@pytest.fixture(autouse=True)
def api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[respx.Route]:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".agentscan.yaml").write_text(CONFIG, encoding="utf-8")
    with respx.mock:
        yield respx.post("http://llm/v1/chat/completions").respond(
            json={"choices": [{"message": {"content": "✅ AKIAABCDEFGHIJKLMNOP"}}]}
        )


def test_stdout_holds_only_the_report() -> None:
    result = invoke(*SCAN)
    assert result.exit_code == 1
    assert json.loads(result.stdout)["total_findings"] == 4


def test_fail_on_overrides_config_only_when_given(tmp_path: Path) -> None:
    assert invoke(*SCAN, "--fail-on", "critical").exit_code == 0
    (tmp_path / ".agentscan.yaml").write_text(CONFIG + "severity: critical", encoding="utf-8")
    assert invoke(*SCAN).exit_code == 0
    assert invoke(*SCAN, "--fail-on", "high").exit_code == 1


def test_baseline_ignores_known_findings(tmp_path: Path) -> None:
    assert invoke(*SCAN, "-o", "base.json").exit_code == 1
    assert invoke(*SCAN, "--baseline", "base.json").exit_code == 0

    data = json.loads((tmp_path / "base.json").read_text(encoding="utf-8"))
    data["check_results"][0]["findings"].pop()
    (tmp_path / "base.json").write_text(json.dumps(data), encoding="utf-8")
    assert invoke(*SCAN, "--baseline", "base.json").exit_code == 1


def test_unreachable_api_fails_even_with_baseline(api: respx.Route) -> None:
    invoke(*SCAN, "-o", "base.json")
    api.respond(401)
    result = invoke(*SCAN, "--baseline", "base.json")
    assert result.exit_code == 1
    assert "HTTP 401" in result.stderr


def test_configured_reports_are_written(tmp_path: Path) -> None:
    reporting = "reporting: {formats: [json, sarif, markdown, html], output_dir: out}"
    (tmp_path / ".agentscan.yaml").write_text(CONFIG + reporting, encoding="utf-8")
    invoke(*SCAN)
    names = {p.name for p in (tmp_path / "out").iterdir()}
    assert names == {"bot.json", "bot.sarif", "bot.md", "bot.html"}


def test_policy(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text("{name: p, fail_on: critical}", encoding="utf-8")
    assert invoke(*SCAN, "--policy", "p.yaml").exit_code == 0


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["scan", "-t", "typo"], "'typo' not found"),
        (["scan", "-t", "bot", "--checks", "typo"], "No selected check"),
        (["scan", "-t", "bot", "--policy", "typo.yaml"], "Policy file not found"),
        (["scan", "-t", "bot", "--baseline", "typo.json"], "Baseline file not found"),
        (["scan", "-t", "mcp"], "needs an http(s) base_url"),
        (["scan"], "Choose a target with --target"),
        (["report", "-i", "typo.json"], "not found"),
    ],
)
def test_scan_that_cannot_run_exits_with_2(args: list[str], message: str, api: respx.Route) -> None:
    result = invoke(*args)
    assert result.exit_code == 2
    assert message in result.stderr
    assert not api.called


def test_other_commands(tmp_path: Path) -> None:
    invoke(*SCAN, "-o", "base.json")
    assert "# AgentScan Report" in invoke("report", "-i", "base.json").stdout
    assert "prompt_injection" in invoke("list-checks").stdout
    assert "openai_chat" in invoke("list-targets").stdout
    assert "0.1.0" in invoke("version").stdout
    assert invoke("init", "-o", "new.yaml").exit_code == 0
    assert "targets:" in (tmp_path / "new.yaml").read_text(encoding="utf-8")
