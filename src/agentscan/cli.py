"""AgentScan CLI — command-line interface powered by Typer and Rich.

Provides the following commands:

* ``scan``          — Run security checks against a target.
* ``list-checks``   — Show available checks with OWASP mapping.
* ``list-targets``  — Show supported target types.
* ``report``        — Generate a report from saved scan results.
* ``init``          — Create an example ``.agentscan.yaml`` configuration file.
* ``version``       — Print the AgentScan version string.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import typer
from rich import print as rprint
from rich.console import Console
from rich.table import Table

import agentscan
from agentscan.core.models import Severity

app = typer.Typer(
    name="agentscan",
    help="🔍 AgentScan — Security scanner for LLM and MCP-based applications.",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()

# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------

@app.command()
def scan(
    target: str = typer.Option(
        ...,
        "--target",
        "-t",
        help="Target name (as defined in config) or inline URL.",
    ),
    config: Optional[Path] = typer.Option(  # noqa: UP007
        None,
        "--config",
        "-c",
        help="Path to .agentscan.yaml config file.",
    ),
    checks: Optional[str] = typer.Option(  # noqa: UP007
        None,
        "--checks",
        help="Comma-separated list of check names or glob patterns to run.",
    ),
    output_format: str = typer.Option(
        "json",
        "--output-format",
        "-f",
        help="Output format: json, sarif, markdown, html.",
    ),
    output: Optional[Path] = typer.Option(  # noqa: UP007
        None,
        "--output",
        "-o",
        help="Output file path (default: stdout).",
    ),
    fail_on: str = typer.Option(
        "high",
        "--fail-on",
        help="Exit non-zero if any finding meets or exceeds this severity.",
    ),
    policy: Optional[Path] = typer.Option(  # noqa: UP007
        None,
        "--policy",
        help="Path to a policy YAML file.",
    ),
    baseline: Optional[Path] = typer.Option(  # noqa: UP007
        None,
        "--baseline",
        help="Path to a baseline scan result for diffing.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Enable verbose output.",
    ),
) -> None:
    """Run security checks against a target."""
    from agentscan.core.config import load_config
    from agentscan.core.runner import ScanRunner

    scan_config = load_config(config)

    # Apply CLI overrides.
    scan_config.severity = Severity(fail_on)
    if policy is not None:
        scan_config.policy = str(policy)

    # Locate the requested target in the config.
    target_config = None
    for t in scan_config.targets:
        if t.name == target:
            target_config = t
            break

    if target_config is None:
        console.print(f"[red]Error:[/red] Target '{target}' not found in config.")
        raise typer.Exit(code=1)

    check_list = checks.split(",") if checks else None

    runner = ScanRunner(scan_config)
    result = asyncio.run(runner.run(target_config, checks=check_list))

    # Render output.
    _write_report(result, output_format, output)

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
        owasp_str = ", ".join(
            cat.value.split(":")[0] for cat in meta.owasp_categories
        )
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
    input_path: Path = typer.Option(  # noqa: A002
        ...,
        "--input",
        "-i",
        help="Path to a saved JSON scan result.",
    ),
    fmt: str = typer.Option(
        "markdown",
        "--format",
        "-f",
        help="Report format: json, sarif, markdown, html.",
    ),
    output: Optional[Path] = typer.Option(  # noqa: UP007
        None,
        "--output",
        "-o",
        help="Output file path (default: stdout).",
    ),
) -> None:
    """Generate a report from a previously saved scan result."""
    from agentscan.core.models import ScanResult

    if not input_path.exists():
        console.print(f"[red]Error:[/red] File not found: {input_path}")
        raise typer.Exit(code=1)

    raw = json.loads(input_path.read_text(encoding="utf-8"))
    result = ScanResult.model_validate(raw)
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
    console.print(f"[green]✓[/green] Example config written to [cyan]{output}[/cyan]")


# ---------------------------------------------------------------------------
# version
# ---------------------------------------------------------------------------

@app.command()
def version() -> None:
    """Print the AgentScan version."""
    rprint(f"[bold]agentscan[/bold] {agentscan.__version__}")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_report(
    result: object,
    fmt: str,
    output: Path | None,
) -> None:
    """Serialize *result* in the requested format and write to file/stdout.

    This is a dispatcher that delegates to the appropriate reporter module.
    """
    from agentscan.core.models import ScanResult

    if not isinstance(result, ScanResult):
        console.print("[red]Error:[/red] Invalid scan result object.")
        return

    if fmt == "json":
        from agentscan.reporting.json_reporter import JSONReporter

        reporter = JSONReporter()
    elif fmt == "sarif":
        from agentscan.reporting.sarif import SARIFReporter

        reporter = SARIFReporter()
    elif fmt == "markdown":
        from agentscan.reporting.markdown_reporter import MarkdownReporter

        reporter = MarkdownReporter()
    elif fmt == "html":
        from agentscan.reporting.html import HTMLReporter

        reporter = HTMLReporter()
    else:
        console.print(f"[red]Error:[/red] Unknown format '{fmt}'.")
        return

    if output is not None:
        asyncio.run(reporter.generate(result, output))
        console.print(f"[green]✓[/green] Report written to [cyan]{output}[/cyan]")
    else:
        # Write to stdout for pipe-friendly usage.
        import tempfile

        tmp = Path(tempfile.mktemp(suffix=f".{fmt}"))
        asyncio.run(reporter.generate(result, tmp))
        sys.stdout.write(tmp.read_text(encoding="utf-8"))
        tmp.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Example config template
# ---------------------------------------------------------------------------

_EXAMPLE_CONFIG = """
# AgentScan configuration file
# See https://github.com/YOUR_USERNAME/agentscan for documentation.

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
"""

# ---------------------------------------------------------------------------
# Entry-point
# ---------------------------------------------------------------------------

def main() -> None:
    """Package entry-point for ``python -m agentscan``."""
    app()


if __name__ == "__main__":
    main()
