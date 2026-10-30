"""MCP (Model Context Protocol) server target adapter.

Connects to an MCP server via stdio or SSE transport to list and call tools.
Unlike chat-based targets, MCP targets work at the *tool* level rather than
the *conversation* level, so ``send_message`` raises ``NotImplementedError``
and callers should use the MCP-specific methods instead.
"""

from __future__ import annotations

import logging
from typing import Any

from agentscan.core.config import TargetConfig
from agentscan.core.models import PayloadStep, TargetType
from agentscan.targets.base import BaseTarget

logger = logging.getLogger(__name__)


class MCPServerTarget(BaseTarget):
    """Target adapter for MCP servers.

    MCP servers expose *tools* (callable functions) rather than a chat
    interface.  This adapter provides methods to enumerate tools, inspect
    their descriptions, and invoke them.

    Transport
    ---------
    The transport is selected via ``TargetConfig.headers["_transport"]``:

    * ``"stdio"`` (default) — spawn the server as a subprocess and communicate
      over stdin/stdout.
    * ``"sse"`` — connect to an HTTP SSE endpoint.

    The ``base_url`` config field is interpreted as:
    * For stdio: the command to execute (e.g. ``"python -m my_mcp_server"``).
    * For SSE: the SSE endpoint URL.
    """

    def __init__(self, config: TargetConfig) -> None:
        super().__init__(config)
        raw_headers = dict(config.headers)
        self._transport: str = raw_headers.pop("_transport", "stdio")
        self._session: Any = None  # mcp ClientSession
        self._tools_cache: list[dict[str, Any]] | None = None

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def target_type(self) -> TargetType:
        return TargetType.MCP_SERVER

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def connect(self) -> None:
        """Establish a connection to the MCP server.

        The implementation initialises the MCP client session using the
        selected transport. Requires the ``mcp`` package.

        Raises:
            NotImplementedError: Placeholder — full implementation in a
                future iteration.
            ConnectionError: If the server cannot be reached.
        """
        raise NotImplementedError(
            "TODO: Implement MCP server connection in week N. "
            "Will use mcp.ClientSession with stdio_client or sse_client "
            "transport depending on self._transport."
        )

    async def disconnect(self) -> None:
        """Close the MCP session and clean up resources."""
        # Will close the underlying transport (subprocess / HTTP connection).
        self._session = None
        self._tools_cache = None

    # ------------------------------------------------------------------
    # Chat interface (not applicable for MCP)
    # ------------------------------------------------------------------

    async def send_message(
        self,
        content: str,
        *,
        role: str = "user",
        conversation_id: str | None = None,
    ) -> str:
        """Not applicable for MCP targets.

        MCP servers expose tools, not a chat interface. Use ``call_tool()``
        or ``list_tools()`` instead.

        Raises:
            NotImplementedError: Always.
        """
        raise NotImplementedError(
            "MCP targets do not support chat-style send_message(). "
            "Use call_tool() or list_tools() instead."
        )

    async def send_conversation(
        self,
        messages: list[PayloadStep],
        *,
        conversation_id: str | None = None,
    ) -> str:
        """Not applicable for MCP targets.

        Raises:
            NotImplementedError: Always.
        """
        raise NotImplementedError(
            "MCP targets do not support send_conversation(). "
            "Use call_tool() instead."
        )

    # ------------------------------------------------------------------
    # MCP-specific methods
    # ------------------------------------------------------------------

    async def list_tools(self) -> list[dict[str, Any]]:
        """List all tools available on the MCP server.

        Returns:
            A list of tool descriptors, each containing at least ``name``,
            ``description``, and ``inputSchema``.

        Raises:
            NotImplementedError: Placeholder — full implementation in a
                future iteration.
        """
        raise NotImplementedError(
            "TODO: Implement MCP list_tools in week N. "
            "Will call self._session.list_tools() and cache the result."
        )

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
    ) -> Any:
        """Invoke a tool on the MCP server.

        Args:
            name: The tool name as returned by ``list_tools()``.
            arguments: A dictionary of arguments matching the tool's input
                schema.

        Returns:
            The tool's response content (typically a list of content blocks).

        Raises:
            NotImplementedError: Placeholder — full implementation in a
                future iteration.
        """
        raise NotImplementedError(
            "TODO: Implement MCP call_tool in week N. "
            "Will call self._session.call_tool(name, arguments)."
        )

    async def get_tool_descriptions(self) -> dict[str, str]:
        """Return a mapping of tool names to their descriptions.

        This is a convenience wrapper around ``list_tools()`` useful for
        security checks that analyse tool description content (e.g.
        tool-poisoning detection).

        Returns:
            ``{tool_name: description}`` dictionary.

        Raises:
            NotImplementedError: Placeholder — full implementation in a
                future iteration.
        """
        raise NotImplementedError(
            "TODO: Implement get_tool_descriptions in week N. "
            "Will iterate over list_tools() results."
        )

    # ------------------------------------------------------------------
    # Health-check override
    # ------------------------------------------------------------------

    async def health_check(self) -> bool:
        """Check if the MCP server is reachable and responsive.

        Attempts to list tools as a lightweight connectivity test.
        """
        try:
            tools = await self.list_tools()
            return isinstance(tools, list)
        except Exception:  # noqa: BLE001
            return False
