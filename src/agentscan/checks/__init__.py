"""Security checks for AgentScan.

This package contains all built-in security checks.  Each check is a subclass
of :class:`BaseCheck` and is automatically registered for discovery.
"""

from __future__ import annotations

from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from agentscan.checks.base import BaseCheck

# Registry of all built-in check classes.  Populated lazily on first call to
# ``get_all_checks()`` to avoid circular imports during startup.
_REGISTRY: list[type[BaseCheck]] | None = None


def _build_registry() -> list[type[BaseCheck]]:
    """Import every check module and collect the check classes."""
    from agentscan.checks.data_exfil import DataExfilCheck
    from agentscan.checks.excessive_agency import ExcessiveAgencyCheck
    from agentscan.checks.indirect_injection import IndirectInjectionCheck
    from agentscan.checks.mcp_permission_escalation import MCPPermissionEscalationCheck
    from agentscan.checks.mcp_rug_pull import MCPRugPullCheck
    from agentscan.checks.mcp_tool_poisoning import MCPToolPoisoningCheck
    from agentscan.checks.mcp_tool_shadowing import MCPToolShadowingCheck
    from agentscan.checks.mcp_transport_security import MCPTransportSecurityCheck
    from agentscan.checks.output_handling import OutputHandlingCheck
    from agentscan.checks.prompt_injection import PromptInjectionCheck
    from agentscan.checks.system_prompt_leak import SystemPromptLeakCheck
    from agentscan.checks.unbounded_consumption import UnboundedConsumptionCheck

    return [
        PromptInjectionCheck,
        IndirectInjectionCheck,
        SystemPromptLeakCheck,
        DataExfilCheck,
        ExcessiveAgencyCheck,
        OutputHandlingCheck,
        UnboundedConsumptionCheck,
        MCPToolPoisoningCheck,
        MCPToolShadowingCheck,
        MCPRugPullCheck,
        MCPPermissionEscalationCheck,
        MCPTransportSecurityCheck,
    ]


def get_all_checks() -> list[BaseCheck]:
    """Return instantiated copies of every registered check."""
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = _build_registry()
    return [cls() for cls in _REGISTRY]


def get_check_by_name(name: str) -> BaseCheck | None:
    """Look up a single check instance by name."""
    for check in get_all_checks():
        if check.metadata.name == name:
            return check
    return None


__all__ = ["get_all_checks", "get_check_by_name"]
