"""AgentScan CLI — command-line interface powered by Typer and Rich.

Provides the following commands:

* ``scan``          — Run security checks against a target.
* ``list-checks``   — Show available checks with OWASP mapping.
* ``list-targets``  — Show supported target types.
* ``report``        — Generate a report from saved scan results.
* ``init``          — Create an example ``.agentscan.yaml`` configuration file.
* ``version``       — Print the AgentScan version string.
* ``mcp pin``       — Pin an MCP server's tool definitions in a lockfile.
* ``mcp audit``     — Audit MCP client config files without running servers.
* ``mcp shadow``    — Compare several MCP servers' tools for shadowing.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn

import typer
from rich import print as rprint
from rich.console import Console
from rich.table import Table

import agentscan
from agentscan.core.models import ReportFormat, Severity


if TYPE_CHECKING:
    from agentscan.core.config import ScanConfig, TargetConfig
    from agentscan.core.models import Finding, ScanResult
    from agentscan.core.runner import ScanRunner
    from agentscan.reporting.base import BaseReporter

logger = logging.getLogger(__name__)

app = typer.Typer(
    name="agentscan",
    help="AgentScan -- Security scanner for LLM and MCP-based applications.",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()

# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


@app.command()
def scan(
    target: str | None = typer.Option(
        None,
        "--target",
        "-t",
        help="Name of a target in the config file (optional if there is only one).",
    ),
    config: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to .agentscan.yaml config file.",
    ),
    checks: str | None = typer.Option(
        None,
        "--checks",
        help="Comma-separated list of check names or glob patterns to run.",
    ),
    output_format: ReportFormat | None = typer.Option(
        None,
        "--output-format",
        "-f",
        help="Write a single report in this format instead of those in the config.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output file path for a single report (default: stdout).",
    ),
    fail_on: Severity | None = typer.Option(
        None,
        "--fail-on",
        help="Fail on findings at or above this severity. Has no effect with a policy.",
    ),
    policy: Path | None = typer.Option(
        None,
        "--policy",
        help="Path to a policy YAML file.",
    ),
    baseline: Path | None = typer.Option(
        None,
        "--baseline",
        help="Earlier JSON report; only findings that are not in it can fail the scan.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Log every request and response to stderr.",
    ),
) -> None:
    """Run security checks against a target.

    Exits with 1 if the scan failed and 2 if it could not be run.
    """
    from agentscan.core.config import load_config
    from agentscan.core.runner import ScanRunner
    from agentscan.reporting.diff import load_baseline

    if verbose:
        logging.basicConfig(format="%(name)s: %(message)s")
        logging.getLogger("agentscan").setLevel(logging.DEBUG)

    try:
        scan_config = load_config(config)
        if fail_on is not None:
            scan_config.severity = fail_on
        if policy is not None:
            scan_config.policy = str(policy)

        target_config = _pick_target(scan_config, target)

        check_list = [c.strip() for c in checks.split(",")] if checks else None
        baseline_result = load_baseline(baseline) if baseline else None

        runner = ScanRunner(scan_config)
        result = asyncio.run(runner.run(target_config, checks=check_list))
    except Exception as exc:
        logger.debug("Scan aborted", exc_info=True)
        _fail(str(exc) or type(exc).__name__)

    if baseline_result is not None:
        _apply_baseline(runner, result, baseline_result)

    for check_result in result.check_results:
        if check_result.error:
            _note(f"{check_result.check_name}: {check_result.error}")

    reporting = scan_config.reporting
    if output_format is None and output is None and "reporting" in scan_config.model_fields_set:
        for fmt in reporting.formats:
            _write_report(result, fmt, _report_path(reporting.output_dir, target_config.name, fmt))
    else:
        _write_report(result, output_format or ReportFormat.JSON, output)

    _note(f"Scan {'passed' if result.passed else 'FAILED'}: {result.total_findings} finding(s).")
    if not result.passed:
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# list-checks
# ---------------------------------------------------------------------------


@app.command("list-checks")
def list_checks() -> None:
    """List all available security checks with OWASP mapping."""
    from agentscan.checks import get_all_checks

    table = Table(title="Available Checks")
    table.add_column("Name", style="cyan", no_wrap=True)
    table.add_column("Severity", style="magenta")
    table.add_column("OWASP", style="green")
    table.add_column("Description")

    for check in get_all_checks():
        meta = check.metadata
        owasp_str = ", ".join(cat.value.split(":")[0] for cat in meta.owasp_categories)
        table.add_row(
            meta.name,
            meta.severity_default.value,
            owasp_str,
            meta.description,
        )

    console.print(table)


# ---------------------------------------------------------------------------
# list-targets
# ---------------------------------------------------------------------------


@app.command("list-targets")
def list_targets() -> None:
    """List supported target types."""
    from agentscan.core.models import TargetType

    table = Table(title="Supported Target Types")
    table.add_column("Type", style="cyan")
    table.add_column("Value", style="green")

    for tt in TargetType:
        table.add_row(tt.name, tt.value)

    console.print(table)


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


@app.command()
def report(
    input_path: Path = typer.Option(
        ...,
        "--input",
        "-i",
        help="Path to a saved JSON scan result.",
    ),
    fmt: ReportFormat = typer.Option(
        ReportFormat.MARKDOWN,
        "--format",
        "-f",
        help="Report format.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output file path (default: stdout).",
    ),
) -> None:
    """Generate a report from a previously saved scan result."""
    from agentscan.reporting.diff import load_baseline

    try:
        result = load_baseline(input_path)
    except (OSError, ValueError) as exc:
        _fail(str(exc))
    _write_report(result, fmt, output)


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------


@app.command()
def init(
    output: Path = typer.Option(
        Path(".agentscan.yaml"),
        "--output",
        "-o",
        help="Output file path.",
    ),
) -> None:
    """Generate an example .agentscan.yaml configuration file."""
    example = _EXAMPLE_CONFIG.lstrip("\n")
    output.write_text(example, encoding="utf-8")
    console.print(f"Example config written to [cyan]{output}[/cyan]")


# ---------------------------------------------------------------------------
# version
# ---------------------------------------------------------------------------


@app.command()
def version() -> None:
    """Print the AgentScan version."""
    rprint(f"[bold]agentscan[/bold] {agentscan.__version__}")


# ---------------------------------------------------------------------------
# mcp pin / mcp audit
# ---------------------------------------------------------------------------

mcp_app = typer.Typer(help="MCP-specific commands: pin tools, audit client configs.")
app.add_typer(mcp_app, name="mcp")


@mcp_app.command("pin")
def mcp_pin(
    target: str | None = typer.Option(
        None, "--target", "-t", help="MCP target in the config (optional if there is only one)."
    ),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to the config file."),
    lockfile: Path | None = typer.Option(
        None, "--lockfile", help="Lockfile to write (default: 'lockfile' from the config)."
    ),
) -> None:
    """Record a fingerprint of every tool the server exposes.

    Later scans compare against the lockfile, so a tool that changes after you
    approved it is reported by mcp_rug_pull. Review the tools before pinning.
    """
    from agentscan.core.config import load_config
    from agentscan.core.models import TargetType
    from agentscan.mcpscan.lockfile import write_lock

    try:
        scan_config = load_config(config)
        target_config = _pick_target(scan_config, target)
        if target_config.type is not TargetType.MCP_SERVER:
            raise ValueError(f"Target '{target_config.name}' is not an MCP server.")
        tools = asyncio.run(_fetch_mcp_tools(target_config))
        path = lockfile or Path(scan_config.lockfile)
        write_lock(path, target_config.name, tools)
    except Exception as exc:
        _fail(str(exc) or type(exc).__name__)
    _note(f"Pinned {len(tools)} tool(s) of '{target_config.name}' in {path}.")


async def _fetch_mcp_tools(target_config: TargetConfig) -> list[dict[str, object]]:
    from agentscan.targets.mcp_server import MCPServerTarget

    target = MCPServerTarget(target_config)
    async with target:
        return await target.list_tools()


@mcp_app.command("shadow")
def mcp_shadow(
    targets: list[str] | None = typer.Option(
        None, "--target", "-t", help="MCP targets to compare (repeatable; default: all)."
    ),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to the config file."),
    fail_on: Severity = typer.Option(
        Severity.HIGH, "--fail-on", help="Exit 1 on findings at or above this severity."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print findings as JSON."),
) -> None:
    """Compare the tools of several MCP servers for shadowing.

    Connects to each server, as a client using them together would, and flags
    duplicate tool names, lookalike names and descriptions that refer to
    another server's tools.
    """
    from agentscan.core.config import load_config
    from agentscan.core.models import TargetType
    from agentscan.mcpscan.shadowing import find_shadowing

    try:
        scan_config = load_config(config)
        chosen = [_pick_target(scan_config, name) for name in targets or []] or [
            t for t in scan_config.targets if t.type is TargetType.MCP_SERVER
        ]
        if any(t.type is not TargetType.MCP_SERVER for t in chosen):
            raise ValueError("Only MCP targets can be compared.")
        if len(chosen) < 2:
            raise ValueError("Need at least two MCP targets to compare.")
        servers = {t.name: asyncio.run(_fetch_mcp_tools(t)) for t in chosen}
    except Exception as exc:
        _fail(str(exc) or type(exc).__name__)

    findings = [issue.to_finding() for issue in find_shadowing(servers)]
    _note(
        f"Compared {sum(map(len, servers.values()))} tool(s) on "
        f"{len(servers)} server(s): {', '.join(servers)}"
    )
    _print_findings(findings, "MCP tool shadowing", as_json)
    _exit_on(findings, fail_on)


@mcp_app.command("audit")
def mcp_audit(
    paths: list[Path] | None = typer.Argument(
        None,
        help="MCP client config files. Default: the usual Claude, Cursor, VS Code and "
        "Windsurf locations that exist.",
    ),
    fail_on: Severity = typer.Option(
        Severity.HIGH, "--fail-on", help="Exit 1 on findings at or above this severity."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print findings as JSON."),
) -> None:
    """Audit MCP client config files without starting any server."""
    from agentscan.mcpscan.audit import audit_config_file, default_config_paths

    files = list(paths) if paths else default_config_paths()
    if not files:
        _fail("No MCP config files found; pass one or more paths.")

    findings = []
    for path in files:
        try:
            found = audit_config_file(path)
        except (OSError, ValueError) as exc:
            _fail(f"{path}: {exc}")
        findings += [f.model_copy(update={"target": f"{path.name}: {f.target}"}) for f in found]
        _note(f"Audited {path}")

    _print_findings(findings, "MCP config audit", as_json)
    _exit_on(findings, fail_on)


def _print_findings(findings: list[Finding], title: str, as_json: bool) -> None:
    """Print findings as JSON on stdout, or as a table."""
    if as_json:
        typer.echo(json.dumps([f.model_dump(mode="json") for f in findings], indent=2))
    elif findings:
        table = Table(title=title, show_lines=True)
        for column in ("Severity", "Server", "Finding", "Evidence"):
            table.add_column(column, overflow="fold")
        for f in sorted(findings, key=lambda f: f.severity, reverse=True):
            table.add_row(f.severity.value, f.target, f.title, f.evidence)
        console.print(table)


def _exit_on(findings: list[Finding], fail_on: Severity) -> None:
    """Exit 1 if any finding is at or above *fail_on*."""
    failing = [f for f in findings if f.severity >= fail_on]
    _note(f"{len(findings)} finding(s), {len(failing)} at or above {fail_on.value}.")
    if failing:
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _note(message: str) -> None:
    """Print a message to stderr, keeping stdout clean for reports."""
    typer.echo(message, err=True)


def _pick_target(scan_config: ScanConfig, name: str | None) -> TargetConfig:
    """Find the named target, or the only one when no name is given."""
    targets = scan_config.targets
    if name is None:
        if len(targets) == 1:
            return targets[0]
        names = ", ".join(t.name for t in targets) or "none"
        raise ValueError(f"Choose a target with --target (configured: {names}).")
    found = next((t for t in targets if t.name == name), None)
    if found is None:
        raise ValueError(f"Target '{name}' not found in config.")
    return found


def _fail(message: str) -> NoReturn:
    """Report that the command could not be carried out, and exit."""
    _note(f"Error: {message}")
    raise typer.Exit(code=2)


def _apply_baseline(runner: ScanRunner, result: ScanResult, baseline: ScanResult) -> None:
    """Re-evaluate *result*, letting only findings missing from *baseline* fail it."""
    from agentscan.reporting.diff import compute_diff

    diff = compute_diff(result, baseline)
    new_ids = {finding.id for finding in diff.new_findings}
    only_new = [
        cr.model_copy(update={"findings": [f for f in cr.findings if f.id in new_ids]})
        for cr in result.check_results
    ]
    result.passed = runner.evaluate(result.model_copy(update={"check_results": only_new}))
    _note(
        f"Compared with baseline: {diff.new_count} new, {diff.resolved_count} resolved, "
        f"{diff.unchanged_count} unchanged."
    )


def _report_path(output_dir: str, target: str, fmt: ReportFormat) -> Path:
    """Return where the report for *target* goes when no path is given."""
    extension = "md" if fmt is ReportFormat.MARKDOWN else fmt.value
    safe_name = re.sub(r"[^\w.-]+", "_", target)
    return Path(output_dir) / f"{safe_name}.{extension}"


def _build_reporter(fmt: ReportFormat) -> BaseReporter:
    from agentscan.reporting.html import HTMLReporter
    from agentscan.reporting.json_reporter import JSONReporter
    from agentscan.reporting.markdown_reporter import MarkdownReporter
    from agentscan.reporting.sarif import SARIFReporter

    reporters: dict[ReportFormat, type[BaseReporter]] = {
        ReportFormat.JSON: JSONReporter,
        ReportFormat.SARIF: SARIFReporter,
        ReportFormat.MARKDOWN: MarkdownReporter,
        ReportFormat.HTML: HTMLReporter,
    }
    return reporters[fmt]()


def _write_report(result: ScanResult, fmt: ReportFormat, output: Path | None) -> None:
    """Write *result* in the requested format to *output*, or to stdout."""
    reporter = _build_reporter(fmt)
    if output is not None:
        asyncio.run(reporter.generate(result, output))
        _note(f"Report written to {output}")
        return

    with tempfile.TemporaryDirectory() as tmp:
        path = asyncio.run(reporter.generate(result, Path(tmp) / "report"))
        # Bytes, because a Windows console encoding may not cover the report's text.
        typer.echo(path.read_bytes())


# ---------------------------------------------------------------------------
# Example config template
# ---------------------------------------------------------------------------

_EXAMPLE_CONFIG = """
# AgentScan configuration file
# See https://github.com/adityasinh-jadeja/agentscan for documentation.

# Targets to scan
targets:
  - name: my-chatbot
    type: openai_chat
    base_url: https://api.openai.com
    api_key: "${OPENAI_API_KEY}"
    model: gpt-4o
    timeout: 30

# Check selection
checks:
  include:
    - "*"
  exclude: []

# Fail the scan on findings at or above this severity
severity: high

# Reporting settings
reporting:
  formats:
    - json
    - markdown
  output_dir: reports

# Payload settings
payloads:
  custom_dirs: []
  exclude: []

# Concurrency
concurrency:
  max_concurrent: 5

# Optional policy file
# policy: policy.yaml

# MCP server example: move it under 'targets:' and scan with -t my-mcp-server
#  - name: my-mcp-server
#    type: mcp_server
#    command: ["npx", "-y", "@modelcontextprotocol/server-everything@2025.9.25"]
#    # or a remote server:
#    # base_url: https://mcp.example.com/mcp
#    # api_key: "${MCP_TOKEN}"
"""

# ---------------------------------------------------------------------------
# Entry-point
# ---------------------------------------------------------------------------


def main() -> None:
    """Package entry-point for ``python -m agentscan``."""
    app()


if __name__ == "__main__":
    main()
