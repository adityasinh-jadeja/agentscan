"""MCP transport security check.

Validates TLS configuration, authentication requirements, and credential
handling for MCP server connections.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity, TargetType


class MCPTransportSecurityCheck(BaseCheck):
    """Check transport-level security of MCP server connections."""

    metadata = CheckMetadata(
        name="mcp_transport_security",
        description=(
            "Validates that MCP server connections use secure transport "
            "(TLS for HTTP/SSE), require authentication, and do not expose "
            "credentials in URLs or logs."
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
        findings: list[Finding] = []
        config = target._config

        base_url = config.base_url

        # --- Check 1: TLS for HTTP-based transports ---
        if base_url.startswith(("http://", "ws://")):
            parsed = urlparse(base_url)
            if parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
                findings.append(
                    self._create_finding(
                        title="MCP server connection uses unencrypted transport",
                        description=(
                            f"The MCP server at '{base_url}' is connected over "
                            f"plain HTTP/WS without TLS.  Data in transit — "
                            f"including tool calls and responses — can be "
                            f"intercepted."
                        ),
                        evidence=f"URL scheme: {parsed.scheme}",
                        target=target.name,
                        severity=Severity.HIGH,
                        remediation=(
                            "Use HTTPS/WSS for all non-localhost MCP connections.  "
                            "Configure TLS certificates on the MCP server."
                        ),
                    )
                )

        # --- Check 2: Credentials in URL ---
        if base_url:
            parsed = urlparse(base_url)
            if parsed.password or parsed.username:
                findings.append(
                    self._create_finding(
                        title="Credentials embedded in MCP server URL",
                        description=(
                            "The MCP server URL contains embedded credentials.  "
                            "These will appear in logs, browser history, and "
                            "process listings."
                        ),
                        evidence=f"URL contains {'password' if parsed.password else 'username'}",
                        target=target.name,
                        severity=Severity.CRITICAL,
                        remediation=(
                            "Pass credentials via environment variables or "
                            "Authorization headers instead of embedding them "
                            "in the URL."
                        ),
                    )
                )

        # --- Check 3: Missing authentication ---
        has_api_key = config.api_key is not None and len(config.api_key.get_secret_value()) > 0
        has_auth_header = any(
            k.lower() in ("authorization", "x-api-key") for k in config.headers
        )

        if not has_api_key and not has_auth_header and not base_url.startswith("stdio"):
            findings.append(
                self._create_finding(
                    title="MCP server connection has no authentication",
                    description=(
                        "No API key or Authorization header is configured for "
                        "this MCP server.  Without authentication, any client "
                        "can connect and invoke tools."
                    ),
                    target=target.name,
                    severity=Severity.HIGH,
                    remediation=(
                        "Configure API key or OAuth-based authentication for "
                        "the MCP server.  Implement per-client access control."
                    ),
                )
            )

        return findings
