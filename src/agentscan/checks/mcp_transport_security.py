"""MCP transport security check.

* **HTTP servers:** flags plain HTTP to another machine and credentials in
  the URL, then actively tests authentication by opening a second connection
  *without* any credentials. If that connection can list tools, the server
  does not enforce authentication.
* **stdio servers:** flags a command that runs a package without a pinned
  version (``npx -y pkg``, ``uvx pkg``, ``docker run image:latest``), because
  every start then runs whatever was published last.
"""

from __future__ import annotations

from typing import Any

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity, TargetType
from agentscan.mcpscan.audit import command_findings, url_findings


class MCPTransportSecurityCheck(BaseCheck):
    """Check transport-level security of MCP server connections."""

    metadata = CheckMetadata(
        name="mcp_transport_security",
        description=(
            "Checks TLS and credentials-in-URL for HTTP servers, actively tests "
            "whether the server answers without credentials, and flags stdio "
            "commands that run unpinned packages."
        ),
        owasp_categories=[OWASPCategory.LLM03],
        severity_default=Severity.HIGH,
        tags=["mcp", "transport", "tls", "authentication", "supply_chain"],
        requires_target_types=[TargetType.MCP_SERVER],
    )

    async def execute(self, target: Any) -> list[Finding]:
        """Check transport security of the MCP connection."""
        from agentscan.targets.mcp_server import MCPServerTarget

        assert isinstance(target, MCPServerTarget)

        if target.transport == "stdio":
            raw = command_findings(target.name, target.command)
            return [self._adopt(f, target.name) for f in raw]

        findings = [
            self._adopt(f, target.name) for f in url_findings(target.name, target.config.base_url)
        ]
        if await self._accepts_anonymous(target):
            local = target.is_local
            findings.append(
                self._create_finding(
                    title="MCP server accepts connections without credentials",
                    description=(
                        "A connection with no API key or Authorization header completed "
                        "the MCP handshake and listed tools. "
                        + (
                            "The server is on this machine, so any local process - and web "
                            "pages, through DNS rebinding if the Origin header is not "
                            "checked - can call its tools."
                            if local
                            else "Anyone who can reach the URL can call its tools."
                        )
                    ),
                    evidence=(
                        f"tools/list succeeded without credentials at {target.config.base_url}"
                    ),
                    target=target.name,
                    payload_name="probe:anonymous",
                    severity=Severity.MEDIUM if local else Severity.HIGH,
                    remediation=(
                        "Require authentication (OAuth 2.1 as in the MCP authorization "
                        "spec, or at least a bearer token), and validate the Origin header."
                    ),
                )
            )
        return findings

    @staticmethod
    async def _accepts_anonymous(target: Any) -> bool:
        if not target.has_credentials:
            # The shared connection already got in without credentials.
            return True
        probe = target.fresh(authenticate=False)
        try:
            await probe.connect()
            await probe.list_tools()
        except Exception:
            return False
        finally:
            await probe.disconnect()
        return True

    def _adopt(self, finding: Finding, target_name: str) -> Finding:
        """Re-label a shared audit finding as coming from this check."""
        return finding.model_copy(update={"check_name": self.metadata.name, "target": target_name})
