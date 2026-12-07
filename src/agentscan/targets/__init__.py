"""Target adapters for AgentScan.

A *target* wraps an LLM endpoint or MCP server behind a uniform async
interface so that security checks do not need to know the transport details.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from agentscan.core.models import TargetType
from agentscan.targets.anthropic_api import AnthropicTarget
from agentscan.targets.base import BaseTarget
from agentscan.targets.custom_http import CustomHTTPTarget
from agentscan.targets.mcp_server import MCPServerTarget
from agentscan.targets.openai_chat import OpenAIChatTarget


if TYPE_CHECKING:
    from agentscan.core.config import TargetConfig


__all__ = [
    "AnthropicTarget",
    "BaseTarget",
    "CustomHTTPTarget",
    "MCPServerTarget",
    "OpenAIChatTarget",
    "build_target",
]

# Registry mapping TargetType enum values to concrete classes.
TARGET_REGISTRY: dict[TargetType, type[BaseTarget]] = {
    TargetType.OPENAI_CHAT: OpenAIChatTarget,
    TargetType.ANTHROPIC: AnthropicTarget,
    TargetType.CUSTOM_HTTP: CustomHTTPTarget,
    TargetType.MCP_SERVER: MCPServerTarget,
}


def build_target(config: TargetConfig) -> BaseTarget:
    """Instantiate the appropriate target class for the given configuration.

    Args:
        config: The target configuration describing type, URL, credentials, etc.

    Returns:
        A concrete ``BaseTarget`` subclass instance.

    Raises:
        ValueError: If the target type is not supported.
    """
    cls = TARGET_REGISTRY.get(config.type)
    if cls is None:
        raise ValueError(
            f"Unsupported target type '{config.type}'. "
            f"Supported: {', '.join(t.value for t in TARGET_REGISTRY)}"
        )
    return cls(config)
