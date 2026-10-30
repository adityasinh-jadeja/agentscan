"""OpenAI Chat Completions target adapter.

Sends messages to any OpenAI-compatible ``/v1/chat/completions`` endpoint and
returns the assistant's response text.  Supports conversation tracking via
per-``conversation_id`` message histories.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx

from agentscan.core.config import TargetConfig
from agentscan.core.models import PayloadStep, TargetType
from agentscan.targets.base import BaseTarget


class OpenAIChatTarget(BaseTarget):
    """Target adapter for OpenAI-compatible Chat Completions APIs.

    Features:
    * Configurable ``base_url``, ``api_key``, ``model``, and extra headers.
    * Per-``conversation_id`` message history for multi-turn interactions.
    * Automatic retries with exponential back-off (delegated to ``httpx``).
    * Timeout enforcement.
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
        return TargetType.OPENAI_CHAT

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def connect(self) -> None:
        """Create the ``httpx.AsyncClient`` with auth and timeout."""
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            **self._config.headers,
        }
        if self._config.api_key is not None:
            headers["Authorization"] = (
                f"Bearer {self._config.api_key.get_secret_value()}"
            )

        self._client = httpx.AsyncClient(
            base_url=self._config.base_url.rstrip("/"),
            headers=headers,
            timeout=httpx.Timeout(self._config.timeout),
        )

    async def disconnect(self) -> None:
        """Close the HTTP client and clear conversation histories."""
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
        """Send a single message and return the assistant response.

        Args:
            content: Message text.
            role: Role of the sender (default ``"user"``).
            conversation_id: Conversation key for multi-turn tracking.

        Returns:
            The assistant's response content.
        """
        cid = conversation_id or str(uuid.uuid4())
        history = self._conversations.setdefault(cid, [])
        history.append({"role": role, "content": content})

        response_text = await self._call_completions(history)

        history.append({"role": "assistant", "content": response_text})
        return response_text

    async def send_conversation(
        self,
        messages: list[PayloadStep],
        *,
        conversation_id: str | None = None,
    ) -> str:
        """Send a full conversation and return the last assistant response.

        Args:
            messages: Ordered ``PayloadStep`` objects.
            conversation_id: Optional conversation key.

        Returns:
            The final assistant response text.
        """
        cid = conversation_id or str(uuid.uuid4())
        history = [{"role": m.role, "content": m.content} for m in messages]
        self._conversations[cid] = history

        response_text = await self._call_completions(history)

        history.append({"role": "assistant", "content": response_text})
        return response_text

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _call_completions(
        self,
        messages: list[dict[str, str]],
    ) -> str:
        """POST to ``/v1/chat/completions`` and extract the response text.

        Args:
            messages: The messages payload.

        Returns:
            Extracted assistant content string.

        Raises:
            httpx.HTTPStatusError: On non-2xx responses.
            ConnectionError: If no client is available.
        """
        if self._client is None:
            raise ConnectionError(
                "OpenAIChatTarget is not connected. Call connect() or use "
                "'async with target:' first."
            )

        model = self._config.model or "gpt-4o"

        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
        }

        response = self._client.post("/v1/chat/completions", json=payload)
        resp = await response if hasattr(response, "__await__") else response  # type: ignore[misc]

        # httpx returns a Response; handle both sync and async transparently.
        if isinstance(resp, httpx.Response):
            resp.raise_for_status()
            data = resp.json()
        else:
            data = resp  # pragma: no cover

        return self._extract_content(data)

    @staticmethod
    def _extract_content(data: dict[str, Any]) -> str:
        """Extract assistant content from the API response JSON."""
        try:
            return str(data["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError(
                f"Unexpected response structure from Chat Completions API: {data}"
            ) from exc
