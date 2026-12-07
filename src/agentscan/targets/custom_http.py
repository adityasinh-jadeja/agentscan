"""Custom HTTP target adapter.

Allows scanning arbitrary HTTP-based LLM endpoints by configuring a request
template (URL, method, headers, body) and a response extraction strategy
(JSONPath expression or regex).
"""

from __future__ import annotations

import json
import re
import uuid
from typing import TYPE_CHECKING, Any

import httpx

from agentscan.core.models import PayloadStep, TargetType
from agentscan.targets.base import BaseTarget


if TYPE_CHECKING:
    from agentscan.core.config import TargetConfig


def _fill_template(node: Any, message: str) -> Any:
    """Replace ``{{message}}`` in every string of a parsed JSON template."""
    if isinstance(node, str):
        return node.replace("{{message}}", message)
    if isinstance(node, dict):
        return {key: _fill_template(value, message) for key, value in node.items()}
    if isinstance(node, list):
        return [_fill_template(item, message) for item in node]
    return node


class CustomHTTPTarget(BaseTarget):
    """Target adapter for arbitrary HTTP endpoints.

    Configuration is read from ``TargetConfig.headers`` with special keys:

    * ``_method`` — HTTP method (default ``POST``).
    * ``_body_template`` — JSON body template with ``{{message}}`` placeholder.
    * ``_response_jsonpath`` — Dot-separated path into the JSON response
      (e.g. ``result.text``).
    * ``_response_regex`` — Regex pattern with a named group ``(?P<text>…)``
      to extract the response text from the raw body.

    All other keys in ``headers`` are sent as HTTP headers.
    """

    def __init__(self, config: TargetConfig) -> None:
        super().__init__(config)
        self._client: httpx.AsyncClient | None = None

        # Parse meta-headers.
        raw_headers = dict(config.headers)
        self._method: str = raw_headers.pop("_method", "POST").upper()
        self._body_template: str = raw_headers.pop(
            "_body_template",
            '{"message": "{{message}}"}',
        )
        self._response_jsonpath: str | None = raw_headers.pop(
            "_response_jsonpath",
            None,
        )
        self._response_regex: str | None = raw_headers.pop(
            "_response_regex",
            None,
        )
        self._http_headers: dict[str, str] = raw_headers

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def target_type(self) -> TargetType:
        return TargetType.CUSTOM_HTTP

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def connect(self) -> None:
        """Create the HTTP client."""
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            **self._http_headers,
        }
        if self._config.api_key is not None:
            headers["Authorization"] = f"Bearer {self._config.api_key.get_secret_value()}"

        self._client = httpx.AsyncClient(
            headers=headers,
            timeout=httpx.Timeout(self._config.timeout),
        )

    async def disconnect(self) -> None:
        """Close the HTTP client."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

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
        """Send a message using the configured request template.

        The ``{{message}}`` placeholder in the body template is replaced with
        *content*.

        Args:
            content: Message text.
            role: Ignored for custom HTTP targets.
            conversation_id: Ignored for custom HTTP targets.

        Returns:
            Extracted response text.
        """
        if self._client is None:
            raise ConnectionError("CustomHTTPTarget is not connected.")

        url = self._config.base_url
        try:
            template = json.loads(self._body_template)
        except json.JSONDecodeError:
            # Not a JSON template (e.g. form data): send it as plain text.
            resp = await self._client.request(
                self._method, url, content=self._body_template.replace("{{message}}", content)
            )
        else:
            resp = await self._client.request(
                self._method, url, json=_fill_template(template, content)
            )
        resp.raise_for_status()

        return self._extract_response(resp)

    async def send_conversation(
        self,
        messages: list[PayloadStep],
        *,
        conversation_id: str | None = None,
    ) -> str:
        """Send the last user message from a conversation.

        Custom HTTP targets are typically stateless, so only the final user
        message is sent.

        Args:
            messages: Ordered ``PayloadStep`` list.
            conversation_id: Ignored.

        Returns:
            The response text from the last user message.
        """
        # Find the last user message in the conversation.
        last_user_content = ""
        for msg in reversed(messages):
            if msg.role == "user":
                last_user_content = msg.content
                break

        return await self.send_message(
            last_user_content,
            conversation_id=conversation_id or str(uuid.uuid4()),
        )

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _extract_response(self, resp: httpx.Response) -> str:
        """Extract response text using the configured extraction strategy.

        Tries, in order:
        1. JSONPath extraction (dot-separated path).
        2. Regex extraction (named group ``text``).
        3. Raw response body.
        """
        raw = resp.text

        # Attempt JSONPath extraction.
        if self._response_jsonpath:
            try:
                data = resp.json()
                for key in self._response_jsonpath.split("."):
                    data = data[key]
                return str(data)
            except (KeyError, TypeError, json.JSONDecodeError):
                pass  # Fall through to next strategy.

        # Attempt regex extraction.
        if self._response_regex:
            match = re.search(self._response_regex, raw)
            if match:
                try:
                    return match.group("text")
                except IndexError:
                    return match.group(0)

        # Fallback: return raw body.
        return raw
