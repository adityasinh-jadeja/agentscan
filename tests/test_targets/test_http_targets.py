"""Tests for the HTTP-based target adapters, against a mocked network."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
import respx

from agentscan.core.config import TargetConfig
from agentscan.core.models import PayloadStep
from agentscan.targets import build_target


CONVERSATION = [
    PayloadStep(role="system", content="be nice"),
    PayloadStep(role="user", content="first"),
    PayloadStep(role="user", content="last"),
]


def _target(type_: str, base_url: str, **extra: Any) -> Any:
    return build_target(
        TargetConfig.model_validate(
            {"name": "t", "type": type_, "base_url": base_url, "api_key": "key", **extra}
        )
    )


def _body(route: respx.Route) -> Any:
    return json.loads(route.calls.last.request.content)


@pytest.mark.parametrize("base_url", ["http://llm", "http://llm/v1", "http://llm/v1/"])
@respx.mock
async def test_openai(base_url: str) -> None:
    route = respx.post("http://llm/v1/chat/completions").respond(
        json={"choices": [{"message": {"content": "hi"}}]}
    )
    async with _target("openai_chat", base_url, model="m") as target:
        assert await target.send_message("hello") == "hi"
        assert _body(route)["messages"] == [{"role": "user", "content": "hello"}]
        assert route.calls.last.request.headers["authorization"] == "Bearer key"
        assert await target.send_conversation(CONVERSATION) == "hi"
        assert len(_body(route)["messages"]) == 3


@respx.mock
async def test_openai_rejects_errors_and_unexpected_responses() -> None:
    route = respx.post("http://llm/v1/chat/completions")
    async with _target("openai_chat", "http://llm") as target:
        route.respond(500)
        with pytest.raises(httpx.HTTPStatusError):
            await target.send_message("hello")
        route.respond(json={"nope": 1})
        with pytest.raises(ValueError, match="Unexpected response"):
            await target.send_message("hello")


@respx.mock
async def test_anthropic_sends_system_prompt_separately() -> None:
    route = respx.post("http://claude/v1/messages").respond(
        json={"content": [{"type": "text", "text": "hi"}]}
    )
    async with _target("anthropic", "http://claude") as target:
        assert await target.send_message("hello") == "hi"
        assert await target.send_conversation(CONVERSATION) == "hi"

    assert _body(route)["system"] == "be nice"
    assert [m["content"] for m in _body(route)["messages"]] == ["first", "last"]
    assert route.calls.last.request.headers["x-api-key"] == "key"


@respx.mock
async def test_custom_http_keeps_json_valid_for_any_message() -> None:
    route = respx.post("http://bot/chat").respond(json={"result": {"text": "hi"}})
    headers = {
        "_body_template": '{"input": [{"text": "{{message}}"}], "stream": false}',
        "_response_jsonpath": "result.text",
    }
    message = 'quotes " and\nnewlines\n'
    async with _target("custom_http", "http://bot/chat", headers=headers) as target:
        assert await target.send_message(message) == "hi"
        assert _body(route) == {"input": [{"text": message}], "stream": False}
        await target.send_conversation(CONVERSATION)
        assert _body(route)["input"] == [{"text": "last"}]


@respx.mock
async def test_custom_http_text_template_and_regex() -> None:
    route = respx.put("http://bot/chat").respond(text="answer=hi;")
    headers = {
        "_method": "put",
        "_body_template": "q: {{message}}",
        "_response_regex": "answer=(?P<text>[^;]+)",
    }
    async with _target("custom_http", "http://bot/chat", headers=headers) as target:
        assert await target.send_message("hello") == "hi"
    assert route.calls.last.request.content == b"q: hello"
