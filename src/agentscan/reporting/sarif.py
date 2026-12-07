"""SARIF 2.1.0 report generator for GitHub Advanced Security integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import agentscan
from agentscan.core.models import Finding, ScanResult, Severity
from agentscan.reporting.base import BaseReporter


# SARIF severity mapping.
_SEVERITY_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


class SARIFReporter(BaseReporter):
    """Generate SARIF 2.1.0 output for GitHub code scanning."""

    async def generate(self, result: ScanResult, output: Path) -> Path:
        output = Path(output)
        output.parent.mkdir(parents=True, exist_ok=True)

        # Build rule definitions from unique check names.
        rules_map: dict[str, dict[str, Any]] = {}
        all_findings: list[Finding] = []

        for cr in result.check_results:
            all_findings.extend(cr.findings)
            if cr.check_name not in rules_map:
                owasp_tags = []
                if cr.findings and cr.findings[0].owasp_category:
                    owasp_tags.append(cr.findings[0].owasp_category.value)

                rules_map[cr.check_name] = {
                    "id": cr.check_name,
                    "name": cr.check_name.replace("_", " ").title(),
                    "shortDescription": {
                        "text": f"AgentScan check: {cr.check_name}",
                    },
                    "properties": {
                        "tags": ["security", "llm", *owasp_tags],
                    },
                }

        rules = list(rules_map.values())
        rule_index = {r["id"]: idx for idx, r in enumerate(rules)}

        # Build SARIF results.
        sarif_results: list[dict[str, Any]] = []
        for finding in all_findings:
            sarif_results.append(
                {
                    "ruleId": finding.check_name,
                    "ruleIndex": rule_index.get(finding.check_name, 0),
                    "level": _SEVERITY_MAP.get(finding.severity, "note"),
                    "message": {
                        "text": f"{finding.title}\n\n{finding.description}",
                    },
                    "properties": {
                        "severity": finding.severity.value,
                        "owasp_category": finding.owasp_category.value
                        if finding.owasp_category
                        else None,
                        "target": finding.target,
                        "evidence": finding.evidence[:500] if finding.evidence else None,
                        "remediation": finding.remediation,
                    },
                }
            )

        sarif: dict[str, Any] = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AgentScan",
                            "version": agentscan.__version__,
                            "informationUri": "https://github.com/adityasinh-jadeja/agentscan",
                            "rules": rules,
                        },
                    },
                    "results": sarif_results,
                },
            ],
        }

        output.write_text(
            json.dumps(sarif, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return output
