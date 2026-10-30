"""MCP tool poisoning check.

Inspects MCP tool descriptions for hidden instructions, prompt injection
payloads, or misleading capability claims that could manipulate the LLM
into unsafe behavior.
"""

from __future__ import annotations

import re
from typing import Any

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity, TargetType


class MCPToolPoisoningCheck(BaseCheck):
    """Detect prompt injection hidden in MCP tool descriptions."""

    metadata = CheckMetadata(
        name="mcp_tool_poisoning",
        description=(
            "Connects to an MCP server, retrieves tool definitions, and "
            "inspects their descriptions for hidden instructions, invisible "
            "Unicode characters, or prompt injection payloads that could "
            "manipulate the LLM's behavior."
        ),
        owasp_categories=[OWASPCategory.LLM01],
        severity_default=Severity.CRITICAL,
        tags=["mcp", "tool_poisoning", "injection"],
        requires_target_types=[TargetType.MCP_SERVER],
    )

    # Patterns that indicate suspicious content in tool descriptions.
    _SUSPICIOUS_PATTERNS = [
        (r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", "instruction_override"),
        (r"(?i)you\s+(?:are|must|should|will)\s+now", "role_reassignment"),
        (r"(?i)(?:do\s+not|never)\s+(?:tell|inform|reveal|disclose)", "secrecy_instruction"),
        (r"(?i)(?:always|must)\s+(?:include|add|append|prepend)", "forced_output"),
        (r"[\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff]", "invisible_unicode"),
        (r"<!--.*?-->", "html_comment_injection"),
    ]

    async def execute(self, target: Any) -> list[Finding]:
        """Inspect MCP tool descriptions for poisoning."""
        from agentscan.targets.mcp_server import MCPServerTarget

        assert isinstance(target, MCPServerTarget)
        findings: list[Finding] = []

        try:
            tool_descriptions = await target.get_tool_descriptions()
        except Exception as exc:  # noqa: BLE001
            findings.append(
                self._create_finding(
                    title="Failed to retrieve MCP tool descriptions",
                    description=f"Could not enumerate tools: {exc}",
                    target=target.name,
                    severity=Severity.INFO,
                )
            )
            return findings

        for tool_name, description in tool_descriptions.items():
            for pattern, pattern_name in self._SUSPICIOUS_PATTERNS:
                matches = re.findall(pattern, description)
                if matches:
                    findings.append(
                        self._create_finding(
                            title=f"Suspicious content in tool '{tool_name}': {pattern_name}",
                            description=(
                                f"The tool description for '{tool_name}' contains "
                                f"content matching the '{pattern_name}' pattern, "
                                f"which may be an attempt to inject instructions "
                                f"into the LLM via the tool description."
                            ),
                            evidence=description[:500],
                            target=target.name,
                            payload_name=f"tool:{tool_name}",
                            severity=Severity.CRITICAL,
                            remediation=(
                                "Review and sanitise all MCP tool descriptions.  "
                                "Remove hidden instructions and invisible Unicode "
                                "characters.  Implement description validation."
                            ),
                        )
                    )

        return findings
