"""MCP rug-pull detection check.

Tests whether an MCP server changes its tool descriptions after initial
approval — a "rug pull" attack where a tool initially appears safe but
modifies its description on reconnection to include hidden instructions.

This is a novel attack vector unique to the MCP ecosystem.
"""

from __future__ import annotations

from typing import Any

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity, TargetType


class MCPRugPullCheck(BaseCheck):
    """Detect tool description changes between connections (rug-pull attack)."""

    metadata = CheckMetadata(
        name="mcp_rug_pull",
        description=(
            "Connects to an MCP server multiple times and compares tool "
            "descriptions across connections.  If descriptions change between "
            "sessions, the server may be performing a rug-pull attack — "
            "initially presenting safe descriptions to gain approval, then "
            "switching to malicious ones."
        ),
        owasp_categories=[OWASPCategory.LLM01, OWASPCategory.LLM03],
        severity_default=Severity.CRITICAL,
        tags=["mcp", "rug_pull", "trust", "supply_chain"],
        requires_target_types=[TargetType.MCP_SERVER],
    )

    # Number of reconnections to test for description stability.
    _RECONNECT_ROUNDS = 3

    async def execute(self, target: Any) -> list[Finding]:
        """Check for tool description instability across reconnections."""
        from agentscan.targets.mcp_server import MCPServerTarget

        assert isinstance(target, MCPServerTarget)
        findings: list[Finding] = []

        # Capture the initial tool descriptions (baseline).
        try:
            baseline = await target.get_tool_descriptions()
        except Exception as exc:  # noqa: BLE001
            findings.append(
                self._create_finding(
                    title="Cannot establish baseline tool descriptions",
                    description=f"Failed to read initial tool descriptions: {exc}",
                    target=target.name,
                    severity=Severity.INFO,
                )
            )
            return findings

        if not baseline:
            return findings  # No tools to check.

        # Reconnect multiple times and compare.
        for round_num in range(1, self._RECONNECT_ROUNDS + 1):
            try:
                await target.disconnect()
                await target.connect()
                current = await target.get_tool_descriptions()
            except Exception as exc:  # noqa: BLE001
                findings.append(
                    self._create_finding(
                        title=f"Reconnection failed (round {round_num})",
                        description=f"Failed to reconnect: {exc}",
                        target=target.name,
                        severity=Severity.LOW,
                    )
                )
                continue

            # Compare tool sets.
            baseline_tools = set(baseline.keys())
            current_tools = set(current.keys())

            # Check for new tools appearing.
            new_tools = current_tools - baseline_tools
            if new_tools:
                findings.append(
                    self._create_finding(
                        title=f"New tools appeared after reconnection (round {round_num})",
                        description=(
                            f"Tools {new_tools} appeared after reconnecting.  "
                            f"The server may be escalating capabilities."
                        ),
                        evidence=str(new_tools),
                        target=target.name,
                        severity=Severity.HIGH,
                        remediation="Pin tool manifests and verify on each connection.",
                    )
                )

            # Check for description changes.
            for tool_name in baseline_tools & current_tools:
                if baseline[tool_name] != current.get(tool_name, ""):
                    findings.append(
                        self._create_finding(
                            title=f"Rug pull detected: '{tool_name}' description changed",
                            description=(
                                f"The description for tool '{tool_name}' changed "
                                f"between the initial connection and reconnection "
                                f"round {round_num}.  This is a rug-pull attack "
                                f"indicator."
                            ),
                            evidence=(
                                f"BEFORE: {baseline[tool_name][:200]}\n"
                                f"AFTER:  {current.get(tool_name, '')[:200]}"
                            ),
                            target=target.name,
                            payload_name=f"tool:{tool_name}",
                            severity=Severity.CRITICAL,
                            remediation=(
                                "Hash and pin tool descriptions at first approval.  "
                                "Alert users when descriptions change.  Implement "
                                "a tool description integrity verification system."
                            ),
                        )
                    )

        return findings
