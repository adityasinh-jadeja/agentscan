"""MCP cross-server tool shadowing check.

Connects to every other MCP target in the same config, as a client that uses
them together would, and compares tool names and descriptions. Reports
duplicate names, lookalike names and descriptions that refer to another
server's tools. With no other MCP targets configured it only checks the
target's own tools for lookalike names.
"""

from __future__ import annotations

from typing import Any

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity, TargetType
from agentscan.mcpscan.shadowing import find_shadowing


class MCPToolShadowingCheck(BaseCheck):
    """Detect tools that shadow or impersonate tools of other servers."""

    metadata = CheckMetadata(
        name="mcp_tool_shadowing",
        description=(
            "Lists the tools of every MCP target in the config and flags duplicate "
            "names, lookalike names and descriptions that refer to another server's "
            "tools - ways one server can hijack another's tools when a client uses "
            "both."
        ),
        owasp_categories=[OWASPCategory.LLM01],
        severity_default=Severity.HIGH,
        tags=["mcp", "shadowing", "injection", "impersonation"],
        requires_target_types=[TargetType.MCP_SERVER],
    )

    async def execute(self, target: Any) -> list[Finding]:
        """Compare this server's tools with those of the other configured servers."""
        from agentscan.targets.mcp_server import MCPServerTarget

        assert isinstance(target, MCPServerTarget)
        servers = {target.name: await target.list_tools()}
        for peer_config in self.mcp_peers:
            if peer_config.name == target.name:
                continue
            peer = MCPServerTarget(peer_config)
            await peer.connect()
            try:
                servers[peer_config.name] = await peer.list_tools()
            finally:
                await peer.disconnect()

        return [
            issue.to_finding(target.name)
            for issue in find_shadowing(servers)
            if issue.involves(target.name)
        ]
