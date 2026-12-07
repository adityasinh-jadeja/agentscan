"""MCP (Model Context Protocol) server target adapter.

Connects to an MCP server with the official ``mcp`` SDK over one of three
transports:

* ``stdio`` - start the server as a subprocess (``command:`` in the config,
  or ``base_url: stdio://<command line>``).
* ``http`` - Streamable HTTP (the current MCP HTTP transport).
* ``sse`` - the older HTTP + Server-Sent Events transport.

MCP servers expose tools, resources and prompts rather than a chat
interface, so ``send_message`` is not supported; checks use ``list_tools``,
``list_prompts``, ``list_resources`` and ``call_tool`` instead.

The SDK runs its transports inside anyio task groups, which must be opened and
closed by the same asyncio task. ``connect()`` and ``disconnect()`` therefore
have to be called from one task. A check that needs its own connection (for
example to reconnect) must use :meth:`MCPServerTarget.fresh` instead of
reconnecting the shared target.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shlex
import tempfile
from contextlib import AsyncExitStack
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlparse

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamablehttp_client

from agentscan.core.models import PayloadStep, TargetType
from agentscan.mcpscan.audit import LOCAL_HOSTS
from agentscan.targets.base import BaseTarget


if TYPE_CHECKING:
    from agentscan.core.config import TargetConfig


logger = logging.getLogger(__name__)

Transport = Literal["stdio", "http", "sse"]

# Header names that carry credentials; dropped for the unauthenticated probe.
AUTH_HEADERS = frozenset({"authorization", "x-api-key", "api-key", "proxy-authorization"})


class MCPServerTarget(BaseTarget):
    """Target adapter for MCP servers."""

    def __init__(self, config: TargetConfig, *, authenticate: bool = True) -> None:
        super().__init__(config)
        self._authenticate = authenticate
        self._stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None
        self._errlog: Any = None
        self._tools_cache: list[dict[str, Any]] | None = None
        self._list_lock = asyncio.Lock()
        self.server_info: dict[str, Any] = {}
        self.instructions: str | None = None
        self.capabilities: types.ServerCapabilities | None = None
        # Number of notifications/tools/list_changed received on this session.
        self.tool_list_changed = 0

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def target_type(self) -> TargetType:
        return TargetType.MCP_SERVER

    @property
    def config(self) -> TargetConfig:
        """The target's configuration."""
        return self._config

    @property
    def transport(self) -> Transport:
        """The transport in use, from config or inferred from command / URL."""
        if self._config.transport:
            return self._config.transport
        url = self._config.base_url
        if self._config.command or url.startswith("stdio://"):
            return "stdio"
        return "sse" if urlparse(url).path.rstrip("/").endswith("/sse") else "http"

    @property
    def command(self) -> list[str]:
        """The stdio command line (empty for HTTP transports)."""
        if self._config.command:
            return list(self._config.command)
        url = self._config.base_url
        if url.startswith("stdio://"):
            return shlex.split(url.removeprefix("stdio://"), posix=os.name != "nt")
        return []

    @property
    def is_local(self) -> bool:
        """True for stdio servers and HTTP servers on this machine."""
        if self.transport == "stdio":
            return True
        return (urlparse(self._config.base_url).hostname or "") in LOCAL_HOSTS

    @property
    def has_credentials(self) -> bool:
        """True if an API key or an auth header is configured."""
        key = self._config.api_key
        return bool(key and key.get_secret_value()) or any(
            k.lower() in AUTH_HEADERS for k in self._config.headers
        )

    def fresh(self, *, authenticate: bool = True) -> MCPServerTarget:
        """A new, unconnected target for the same server.

        Use it inside ``async with`` from the task that needs it; never
        reconnect the shared target from a check.
        """
        return MCPServerTarget(self._config, authenticate=authenticate)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        headers = dict(self._config.headers)
        if not self._authenticate:
            return {k: v for k, v in headers.items() if k.lower() not in AUTH_HEADERS}
        key = self._config.api_key
        if key and key.get_secret_value() and not any(k.lower() in AUTH_HEADERS for k in headers):
            headers["Authorization"] = f"Bearer {key.get_secret_value()}"
        return headers

    async def _open_streams(self, stack: AsyncExitStack) -> tuple[Any, Any]:
        timeout = self._config.timeout
        if self.transport == "stdio":
            command = self.command
            if not command:
                raise ValueError(
                    f"MCP target '{self.name}' uses stdio but has no 'command' "
                    "(or base_url: stdio://<command>)."
                )
            params = StdioServerParameters(
                command=command[0],
                args=command[1:],
                env=dict(self._config.env) or None,
                cwd=self._config.cwd,
            )
            # The server's stderr goes to a temp file so it doesn't mix with
            # our output, and can be quoted if the server fails to start.
            self._errlog = stack.enter_context(
                tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")  # noqa: SIM115
            )
            read, write = await stack.enter_async_context(stdio_client(params, self._errlog))
            return read, write

        url = self._config.base_url
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"MCP target '{self.name}' needs an http(s) base_url, got '{url}'.")
        if self.transport == "sse":
            read, write = await stack.enter_async_context(
                sse_client(url, headers=self._headers(), timeout=timeout)
            )
            return read, write
        read, write, _ = await stack.enter_async_context(
            streamablehttp_client(url, headers=self._headers(), timeout=timeout)
        )
        return read, write

    def _stderr_tail(self, limit: int = 600) -> str:
        if self._errlog is None:
            return ""
        try:
            self._errlog.flush()
            self._errlog.seek(0)
            return str(self._errlog.read())[-limit:].strip()
        except (OSError, ValueError):
            return ""

    async def connect(self) -> None:
        """Start or reach the server and complete the MCP handshake.

        Raises:
            ConnectionError: If the handshake does not complete.
            ValueError: If the target is misconfigured.
        """
        if self._session is not None:
            return
        stack = AsyncExitStack()
        try:
            read, write = await self._open_streams(stack)
            session = await stack.enter_async_context(
                ClientSession(
                    read,
                    write,
                    read_timeout_seconds=timedelta(seconds=self._config.timeout),
                    message_handler=self._on_message,
                )
            )
            init = await session.initialize()
        except ValueError:
            await self._close(stack)
            raise
        except Exception as exc:
            stderr = self._stderr_tail()
            await self._close(stack)
            detail = f"{type(exc).__name__}: {exc}"
            if stderr:
                detail += f"\nServer stderr:\n{stderr}"
            raise ConnectionError(
                f"Could not connect to MCP server '{self.name}' over {self.transport}. {detail}"
            ) from exc

        self._stack, self._session = stack, session
        self.server_info = init.serverInfo.model_dump(mode="json", exclude_none=True)
        self.instructions = init.instructions
        self.capabilities = init.capabilities

    @staticmethod
    async def _close(stack: AsyncExitStack) -> None:
        try:
            await stack.aclose()
        except BaseException as exc:
            if isinstance(exc, KeyboardInterrupt | SystemExit):
                raise
            logger.debug("Error while closing MCP connection: %r", exc)

    async def disconnect(self) -> None:
        """Close the session and stop the server process. Safe to call twice."""
        stack, self._stack, self._session = self._stack, None, None
        self._tools_cache = None
        self._errlog = None
        if stack is not None:
            await self._close(stack)

    async def _on_message(self, message: Any) -> None:
        if isinstance(message, types.ServerNotification) and isinstance(
            message.root, types.ToolListChangedNotification
        ):
            self.tool_list_changed += 1
        elif isinstance(message, Exception):
            logger.debug("MCP transport error from '%s': %r", self.name, message)

    def _require(self) -> ClientSession:
        if self._session is None:
            raise RuntimeError(f"MCP target '{self.name}' is not connected.")
        return self._session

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
        """Not applicable: MCP servers expose tools, not a chat interface."""
        raise NotImplementedError("MCP targets have no chat interface; use call_tool().")

    async def send_conversation(
        self,
        messages: list[PayloadStep],
        *,
        conversation_id: str | None = None,
    ) -> str:
        """Not applicable: MCP servers expose tools, not a chat interface."""
        raise NotImplementedError("MCP targets have no chat interface; use call_tool().")

    # ------------------------------------------------------------------
    # MCP-specific methods
    # ------------------------------------------------------------------

    async def list_tools(self, *, refresh: bool = False) -> list[dict[str, Any]]:
        """All tools on the server as plain dicts (all pages).

        The first result is cached so every check sees the same snapshot;
        pass ``refresh=True`` to ask the server again.
        """
        async with self._list_lock:
            if self._tools_cache is not None and not refresh:
                return self._tools_cache
            session = self._require()
            tools: list[dict[str, Any]] = []
            cursor: str | None = None
            while True:
                page = await session.list_tools(cursor=cursor)
                tools += [
                    t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in page.tools
                ]
                cursor = page.nextCursor
                if not cursor:
                    break
            if self._tools_cache is None:
                self._tools_cache = tools
            return tools

    async def list_prompts(self) -> list[dict[str, Any]]:
        """Prompts the server offers ([] if it has no prompts capability)."""
        if self.capabilities is None or self.capabilities.prompts is None:
            return []
        result = await self._require().list_prompts()
        return [p.model_dump(mode="json", by_alias=True, exclude_none=True) for p in result.prompts]

    async def list_resources(self) -> list[dict[str, Any]]:
        """Resources the server offers ([] if it has no resources capability)."""
        if self.capabilities is None or self.capabilities.resources is None:
            return []
        result = await self._require().list_resources()
        return [
            r.model_dump(mode="json", by_alias=True, exclude_none=True) for r in result.resources
        ]

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Call a tool and return the ``CallToolResult`` as a dict."""
        result = await self._require().call_tool(name, arguments or {})
        return result.model_dump(mode="json", by_alias=True, exclude_none=True)

    async def get_tool_descriptions(self) -> dict[str, str]:
        """Map tool name to its top-level description."""
        return {t["name"]: t.get("description", "") for t in await self.list_tools()}

    async def health_check(self) -> bool:
        """True if the server answers a ping."""
        try:
            await self._require().send_ping()
            return True
        except Exception:
            return False
