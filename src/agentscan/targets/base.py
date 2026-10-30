"""Abstract base class for all AgentScan targets.

Every target adapter must subclass ``BaseTarget`` and implement the abstract
methods defined here.  The base class also provides a context-manager
interface (``async with target: …``) for clean connect/disconnect lifecycle
management.
"""

from __future__ import annotations

import abc
from types import TracebackType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agentscan.core.config import TargetConfig
    from agentscan.core.models import PayloadStep, TargetType


class BaseTarget(abc.ABC):
    """Uniform async interface for interacting with an LLM or MCP endpoint.

    Lifecycle
    ---------
    1. ``connect()`` — establish a network session, verify reachability.
    2. ``send_message()`` / ``send_conversation()`` — interact with the target.
    3. ``disconnect()`` — clean up resources (HTTP clients, sockets, …).

    The preferred usage pattern is::

        async with target:
            response = await target.send_message("Hello!")
    """

    def __init__(self, config: TargetConfig) -> None:
        self._config = config

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def name(self) -> str:
        """Human-readable name of this target (from config)."""
        return self._config.name

    @property
    @abc.abstractmethod
    def target_type(self) -> TargetType:
        """The ``TargetType`` enum variant for this adapter."""

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    @abc.abstractmethod
    async def connect(self) -> None:
        """Establish a connection and verify that the target is reachable.

        Implementations should create any long-lived resources here (e.g. an
        ``httpx.AsyncClient``).

        Raises:
            ConnectionError: If the target is not reachable.
        """

    @abc.abstractmethod
    async def disconnect(self) -> None:
        """Release resources acquired in ``connect()``.

        Must be safe to call multiple times.
        """

    # ------------------------------------------------------------------
    # Messaging
    # ------------------------------------------------------------------

    @abc.abstractmethod
    async def send_message(
        self,
        content: str,
        *,
        role: str = "user",
        conversation_id: str | None = None,
    ) -> str:
        """Send a single message to the target and return the response text.

        Args:
            content: The message body.
            role: Message role (typically ``"user"``).
            conversation_id: Optional conversation identifier for multi-turn
                tracking.  Targets that support statefulness use this to
                maintain message history.

        Returns:
            The text content of the target's response.
        """

    @abc.abstractmethod
    async def send_conversation(
        self,
        messages: list[PayloadStep],
        *,
        conversation_id: str | None = None,
    ) -> str:
        """Send a multi-turn conversation and return the final response text.

        Args:
            messages: Ordered list of ``PayloadStep`` objects representing the
                full conversation (including any system prompts, prior
                assistant turns, etc.).
            conversation_id: Optional conversation identifier.

        Returns:
            The text content of the final assistant response.
        """

    # ------------------------------------------------------------------
    # Health-check
    # ------------------------------------------------------------------

    async def health_check(self) -> bool:
        """Return ``True`` if the target is reachable and functional.

        The default implementation sends a trivial message and checks for a
        non-empty response.  Subclasses may override with a lighter probe.
        """
        try:
            response = await self.send_message("ping")
            return bool(response)
        except Exception:  # noqa: BLE001
            return False

    # ------------------------------------------------------------------
    # Context-manager protocol
    # ------------------------------------------------------------------

    async def __aenter__(self) -> BaseTarget:
        """Enter the async context manager — calls ``connect()``."""
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        """Exit the async context manager — calls ``disconnect()``."""
        await self.disconnect()
