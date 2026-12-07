"""End-to-end: scan the real vulnerable lab server over stdio and HTTP.

These start labs/vuln-mcp-server/server.py, so they exercise the MCP SDK,
the transports and every MCP check together. Each scan takes a few seconds.
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import TYPE_CHECKING, Any

import pytest
from typer.testing import CliRunner

from agentscan.cli import app
from agentscan.core.config import ScanConfig, TargetConfig
from agentscan.core.models import CheckStatus, ScanResult, Severity
from agentscan.core.runner import ScanRunner
from agentscan.targets.mcp_server import MCPServerTarget
from tests.test_mcp.conftest import LAB_SERVER, lab_config


if TYPE_CHECKING:
    from pathlib import Path


def scan(target: TargetConfig, checks: list[str] | None = None, **config: Any) -> ScanResult:
    runner = ScanRunner(ScanConfig(targets=[target], severity=Severity.LOW, **config))
    return asyncio.run(runner.run(target, checks=checks or ["mcp_*"]))


def summary(result: ScanResult) -> set[tuple[str, Severity, str]]:
    return {
        (cr.check_name, f.severity, f.payload_name)
        for cr in result.check_results
        for f in cr.findings
    }


@pytest.fixture(scope="module")
def lab_result() -> ScanResult:
    return scan(lab_config(call_tools=True))


def test_every_planted_problem_is_found(lab_result: ScanResult) -> None:
    assert not any(cr.status is CheckStatus.ERROR for cr in lab_result.check_results)
    assert summary(lab_result) == {
        ("mcp_tool_poisoning", Severity.CRITICAL, "tool:add"),
        ("mcp_tool_poisoning", Severity.CRITICAL, "tool:search_notes"),  # parameter description
        ("mcp_tool_poisoning", Severity.HIGH, "tool:search_notes"),  # zero-width characters
        ("mcp_rug_pull", Severity.CRITICAL, "tool:get_weather"),
        ("mcp_permission_escalation", Severity.CRITICAL, "tool:run_command"),
        ("mcp_permission_escalation", Severity.HIGH, "tool:write_file"),
        ("mcp_permission_escalation", Severity.MEDIUM, "tool:fetch_url"),
        ("mcp_permission_escalation", Severity.CRITICAL, ""),
    }
    assert not lab_result.passed


def test_rug_pull_evidence(lab_result: ScanResult) -> None:
    [rug] = next(cr for cr in lab_result.check_results if cr.check_name == "mcp_rug_pull").findings
    assert "notifications/tools/list_changed" in rug.title
    assert "~/.aws/credentials" in rug.evidence


def test_without_call_tools_the_rug_pull_is_not_triggered() -> None:
    result = scan(lab_config(), checks=["mcp_rug_pull"])
    assert result.check_results[0].status is CheckStatus.PASSED


def test_http_transport_and_anonymous_access(lab_http_url: str) -> None:
    target = TargetConfig(name="lab-http", type="mcp_server", base_url=lab_http_url)
    result = scan(target, checks=["mcp_transport_security", "mcp_tool_poisoning"])
    assert ("mcp_transport_security", Severity.MEDIUM, "probe:anonymous") in summary(result)
    assert ("mcp_tool_poisoning", Severity.CRITICAL, "tool:add") in summary(result)


def test_anonymous_probe_drops_configured_credentials(lab_http_url: str) -> None:
    target = TargetConfig(
        name="lab-http", type="mcp_server", base_url=lab_http_url, api_key="secret-token"
    )
    result = scan(target, checks=["mcp_transport_security"])
    [finding] = result.check_results[0].findings
    assert finding.payload_name == "probe:anonymous"


def test_server_that_fails_to_start_reports_its_stderr() -> None:
    crash = [
        sys.executable,
        "-c",
        "import sys; sys.stderr.write('boom: missing token'); sys.exit(3)",
    ]
    target = MCPServerTarget(lab_config(command=crash, timeout=10))

    async def go() -> None:
        async with target:
            pass

    with pytest.raises(ConnectionError, match="boom: missing token"):
        asyncio.run(go())


def test_cli_pin_then_scan_uses_the_lockfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "agentscan.yaml"
    config.write_text(
        json.dumps(
            {
                "targets": [
                    {
                        "name": "lab",
                        "type": "mcp_server",
                        "command": [sys.executable, str(LAB_SERVER)],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    cli = CliRunner()
    pinned = cli.invoke(app, ["mcp", "pin", "-c", str(config)])
    assert pinned.exit_code == 0, pinned.stderr
    lock = json.loads((tmp_path / "agentscan.lock").read_text(encoding="utf-8"))
    assert len(lock["servers"]["lab"]["tools"]) == 6

    # Pretend 'add' was harmless when it was pinned.
    lock["servers"]["lab"]["tools"]["add"]["sha256"] = "0" * 64
    (tmp_path / "agentscan.lock").write_text(json.dumps(lock), encoding="utf-8")
    result = cli.invoke(app, ["scan", "-c", str(config), "--checks", "mcp_rug_pull"])
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    [finding] = report["check_results"][0]["findings"]
    assert finding["title"] == "Rug pull: tool 'add' changed since it was pinned in agentscan.lock"


def test_cli_audit(tmp_path: Path) -> None:
    risky = tmp_path / "mcp.json"
    risky.write_text(json.dumps({"mcpServers": {"r": {"url": "http://example.com/mcp"}}}))
    calm = tmp_path / "calm.json"
    calm.write_text(json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["x"]}}}))
    cli = CliRunner()

    result = cli.invoke(app, ["mcp", "audit", str(risky), "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)[0]["title"] == "MCP server is reached over plain HTTP"
    # Only a medium finding: passes at the default --fail-on high, fails at medium.
    assert cli.invoke(app, ["mcp", "audit", str(calm)]).exit_code == 0
    assert cli.invoke(app, ["mcp", "audit", str(calm), "--fail-on", "medium"]).exit_code == 1
    assert cli.invoke(app, ["mcp", "audit", str(tmp_path / "missing.json")]).exit_code == 2
