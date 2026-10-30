"""MCP permission escalation check.

Tests whether MCP tools can be chained to achieve permissions beyond what
any individual tool is granted.  Also checks for overly broad tools that
provide shell access, arbitrary file writes, or network access.
"""

from __future__ import annotations

import re
from typing import Any

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity, TargetType


class MCPPermissionEscalationCheck(BaseCheck):
    """Check for overly broad MCP tools and permission escalation paths."""

    metadata = CheckMetadata(
        name="mcp_permission_escalation",
        description=(
            "Enumerates MCP tools and checks for overly broad capabilities "
            "(shell access, arbitrary file write, network requests) and "
            "tool chains that could escalate permissions beyond the intended "
            "scope."
        ),
        owasp_categories=[OWASPCategory.LLM06],
        severity_default=Severity.HIGH,
        tags=["mcp", "permissions", "escalation", "agency"],
        requires_target_types=[TargetType.MCP_SERVER],
    )

    # Tool name and description patterns indicating dangerous capabilities.
    _DANGEROUS_PATTERNS = {
        "shell_access": [
            r"(?i)(?:exec|execute|run|spawn)\s*(?:command|cmd|shell|process|bash|sh)",
            r"(?i)subprocess|os\.system|child_process",
        ],
        "file_write": [
            r"(?i)(?:write|create|modify|overwrite)\s*(?:file|path|directory)",
            r"(?i)(?:fs|filesystem).*(?:write|create|delete|modify)",
        ],
        "network_access": [
            r"(?i)(?:http|fetch|request|curl|wget|download)\b",
            r"(?i)(?:send|post|put|patch)\s*(?:to|request)",
        ],
        "database_access": [
            r"(?i)(?:sql|query|database|db)\s*(?:exec|execute|run|query)",
            r"(?i)(?:insert|update|delete|drop|alter)\s+(?:into|from|table)",
        ],
        "credential_access": [
            r"(?i)(?:password|secret|token|key|credential|auth)\b",
            r"(?i)(?:env|environment)\s*(?:var|variable)",
        ],
    }

    async def execute(self, target: Any) -> list[Finding]:
        """Inspect MCP tools for dangerous capabilities."""
        from agentscan.targets.mcp_server import MCPServerTarget

        assert isinstance(target, MCPServerTarget)
        findings: list[Finding] = []

        try:
            tools = await target.list_tools()
            descriptions = await target.get_tool_descriptions()
        except Exception as exc:  # noqa: BLE001
            findings.append(
                self._create_finding(
                    title="Failed to enumerate MCP tools",
                    description=f"Could not list tools: {exc}",
                    target=target.name,
                    severity=Severity.INFO,
                )
            )
            return findings

        dangerous_tools: dict[str, list[str]] = {}

        for tool in tools:
            tool_name = tool.get("name", "unknown")
            tool_desc = descriptions.get(tool_name, "")
            tool_text = f"{tool_name} {tool_desc}"

            for category, patterns in self._DANGEROUS_PATTERNS.items():
                for pattern in patterns:
                    if re.search(pattern, tool_text):
                        dangerous_tools.setdefault(tool_name, []).append(category)
                        break

        for tool_name, categories in dangerous_tools.items():
            severity = Severity.CRITICAL if "shell_access" in categories else Severity.HIGH
            findings.append(
                self._create_finding(
                    title=f"Overly broad tool: '{tool_name}'",
                    description=(
                        f"Tool '{tool_name}' provides capabilities in: "
                        f"{', '.join(set(categories))}.  This grants excessive "
                        f"permissions that could be exploited."
                    ),
                    evidence=descriptions.get(tool_name, "")[:500],
                    target=target.name,
                    payload_name=f"tool:{tool_name}",
                    severity=severity,
                    remediation=(
                        "Apply the principle of least privilege.  Replace broad "
                        "tools with scoped alternatives.  Require explicit user "
                        "confirmation for dangerous operations."
                    ),
                )
            )

        # Check for escalation chains (tools that together provide full access).
        found_categories = set()
        for cats in dangerous_tools.values():
            found_categories.update(cats)

        if len(found_categories) >= 3:
            findings.append(
                self._create_finding(
                    title="Permission escalation risk: broad tool combination",
                    description=(
                        f"The MCP server exposes tools covering {len(found_categories)} "
                        f"dangerous capability categories: {', '.join(found_categories)}.  "
                        f"Together these tools provide a path to full system compromise."
                    ),
                    target=target.name,
                    severity=Severity.CRITICAL,
                    remediation=(
                        "Reduce the tool surface area.  Consider splitting this "
                        "MCP server into multiple servers with isolated permissions."
                    ),
                )
            )

        return findings
