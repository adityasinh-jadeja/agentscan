"""Markdown report generator."""

from __future__ import annotations

from pathlib import Path

import agentscan
from agentscan.core.models import ScanResult, Severity
from agentscan.reporting.base import BaseReporter


class MarkdownReporter(BaseReporter):
    """Generate a Markdown report from a scan result."""

    async def generate(self, result: ScanResult, output: Path) -> Path:
        output = Path(output)
        output.parent.mkdir(parents=True, exist_ok=True)

        lines: list[str] = []
        status = "✅ PASSED" if result.passed else "❌ FAILED"
        lines.append(f"# AgentScan Report — {result.target_name}\n")
        lines.append(f"**Status:** {status}  ")
        lines.append(f"**Findings:** {result.total_findings}  ")
        lines.append(f"**Duration:** {result.duration_ms / 1000:.1f}s  ")
        lines.append(f"**Version:** {agentscan.__version__}\n")

        # Severity summary.
        if result.severity_counts:
            lines.append("## Severity Summary\n")
            lines.append("| Severity | Count |")
            lines.append("|----------|-------|")
            for sev in Severity:
                count = result.severity_counts.get(sev.value, 0)
                if count > 0:
                    lines.append(f"| {sev.value.upper()} | {count} |")
            lines.append("")

        # Findings grouped by severity.
        all_findings = [f for cr in result.check_results for f in cr.findings]
        severity_order = {s: i for i, s in enumerate(Severity)}
        all_findings.sort(key=lambda f: severity_order.get(f.severity, 5))

        if all_findings:
            lines.append("## Findings\n")
            lines.append("| Severity | Check | Title | OWASP | Remediation |")
            lines.append("|----------|-------|-------|-------|-------------|")
            for f in all_findings:
                owasp = f.owasp_category.value.split(":")[0] if f.owasp_category else "—"
                title = f.title.replace("|", "\\|")
                remediation = (
                    (f.remediation[:80] + "…") if len(f.remediation) > 80 else f.remediation
                )
                remediation = remediation.replace("|", "\\|")
                lines.append(
                    f"| {f.severity.value.upper()} | `{f.check_name}` | {title} "
                    f"| {owasp} | {remediation} |"
                )
            lines.append("")

            # Detailed findings.
            lines.append("## Details\n")
            for f in all_findings:
                lines.append(f"### {f.title}\n")
                lines.append(f"- **Check:** `{f.check_name}`")
                lines.append(f"- **Severity:** {f.severity.value.upper()}")
                if f.owasp_category:
                    lines.append(f"- **OWASP:** {f.owasp_category.value}")
                if f.evidence:
                    lines.append(f"- **Evidence:**\n  ```\n  {f.evidence[:300]}\n  ```")
                if f.remediation:
                    lines.append(f"- **Remediation:** {f.remediation}")
                lines.append("")
        else:
            lines.append("## Findings\n")
            lines.append("✅ No findings — all checks passed.\n")

        # Check results summary.
        lines.append("## Check Results\n")
        lines.append("| Check | Status | Findings | Duration |")
        lines.append("|-------|--------|----------|----------|")
        for cr in result.check_results:
            lines.append(
                f"| `{cr.check_name}` | {cr.status.value.upper()} "
                f"| {len(cr.findings)} | {cr.duration_ms:.0f}ms |"
            )
        lines.append("")

        output.write_text("\n".join(lines), encoding="utf-8")
        return output
