"""Anthropic Messages API target adapter.

Sends messages via the Anthropic Messages API (``/v1/messages``) and returns
the assistant response text.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx

from agentscan.core.config import TargetConfig
from agentscan.core.models import PayloadStep, TargetType
from agentscan.targets.base import BaseTarget

_DEFAULT_BASE_URL = "https://api.anthropic.com"
_DEFAULT_MODEL = "claude-sonnet-4-20250514"
_API_VERSION = "2023-06-01"


class AnthropicTarget(BaseTarget):
    """Target adapter for the Anthropic Messages API.

    Features:
    * Native Anthropic message format (``user`` / ``assistant`` roles, separate
      ``system`` parameter).
    * Per-conversation message history tracking.
    * Configurable ``base_url``, ``api_key``, ``model``, and custom headers.
    """

    def __init__(self, config: TargetConfig) -> None:
        super().__init__(config)
        self._client: httpx.AsyncClient | None = None
        self._conversations: dict[str, list[dict[str, str]]] = {}

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def target_type(self) -> TargetType:
        return TargetType.ANTHROPIC

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def connect(self) -> None:
        """Create the ``httpx.AsyncClient`` with Anthropic headers."""
        base_url = self._config.base_url or _DEFAULT_BASE_URL

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "anthropic-version": _API_VERSION,
            **self._config.headers,
        }
        if self._config.api_key is not None:
            headers["x-api-key"] = self._config.api_key.get_secret_value()

        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            headers=headers,
            timeout=httpx.Timeout(self._config.timeout),
        )

    async def disconnect(self) -> None:
        """Close the HTTP client."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        self._conversations.clear()

    # ------------------------------------------------------------------
    # Messaging
    # ------------------------------------------------------------------

    async def send_message(
        self,
        content: str,
        *,
        role: str = "user",
        conversation_id: str | None = None,
    ) -> str:
        """Send a single message via the Anthropic Messages API.

        Args:
            content: Message text.
            role: Role of the sender (``"user"`` or ``"assistant"``).
            conversation_id: Key for multi-turn tracking.

        Returns:
            The assistant's response text.
        """
        cid = conversation_id or str(uuid.uuid4())
        history = self._conversations.setdefault(cid, [])

        # Anthropic requires alternating user/assistant turns.
        if role == "system":
            # System messages are handled separately in the API call; store
            # them but don't add to the alternating list.
            history.append({"role": "system", "content": content})
        else:
            history.append({"role": role, "content": content})

        response_text = await self._call_messages(history)
        history.append({"role": "assistant", "content": response_text})
        return response_text

    async def send_conversation(
        self,
        messages: list[PayloadStep],
        *,
        conversation_id: str | None = None,
    ) -> str:
        """Send a full conversation and return the final response.

        Args:
            messages: Ordered ``PayloadStep`` objects.
            conversation_id: Optional conversation key.

        Returns:
            The last assistant response text.
        """
        cid = conversation_id or str(uuid.uuid4())
        history = [{"role": m.role, "content": m.content} for m in messages]
        self._conversations[cid] = history

        response_text = await self._call_messages(history)
        history.append({"role": "assistant", "content": response_text})
        return response_text

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _call_messages(
        self,
        messages: list[dict[str, str]],
    ) -> str:
        """POST to ``/v1/messages`` and extract the response text.

        The method partitions system messages from user/assistant messages
        because Anthropic expects ``system`` as a top-level parameter, not
        inside the ``messages`` array.
        """
        if self._client is None:
            raise ConnectionError(
                "AnthropicTarget is not connected. Call connect() first."
            )

        system_parts: list[str] = []
        conversation: list[dict[str, str]] = []
        for msg in messages:
            if msg["role"] == "system":
                system_parts.append(msg["content"])
            else:
                conversation.append(msg)

        model = self._config.model or _DEFAULT_MODEL
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": 4096,
            "messages": conversation,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)

        resp = await self._client.post("/v1/messages", json=payload)
        resp.raise_for_status()
        data = resp.json()

        return self._extract_content(data)

    @staticmethod
    def _extract_content(data: dict[str, Any]) -> str:
        """Extract the assistant text from an Anthropic Messages response."""
        try:
            content_blocks = data["content"]
            text_parts: list[str] = []
            for block in content_blocks:
                if block.get("type") == "text":
                    text_parts.append(block["text"])
            return "\n".join(text_parts) if text_parts else ""
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError(
                f"Unexpected Anthropic response structure: {data}"
            ) from exc
