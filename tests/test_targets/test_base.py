"""Tests for BaseTarget interface."""

from __future__ import annotations

import pytest

from agentscan.core.config import TargetConfig
from agentscan.core.models import PayloadStep, TargetType
from agentscan.targets.base import BaseTarget


class MockTarget(BaseTarget):
    """Minimal concrete target for testing the base class."""

    def __init__(self, config: TargetConfig, responses: list[str] | None = None) -> None:
        super().__init__(config)
        self._responses = responses or ["Hello!"]
        self._call_count = 0
        self._connected = False

    @property
    def target_type(self) -> TargetType:
        return TargetType.CUSTOM_HTTP

    async def connect(self) -> None:
        self._connected = True

    async def disconnect(self) -> None:
        self._connected = False

    async def send_message(
        self,
        content: str,
        *,
        role: str = "user",
        conversation_id: str | None = None,
    ) -> str:
        idx = min(self._call_count, len(self._responses) - 1)
        self._call_count += 1
        return self._responses[idx]

    async def send_conversation(
        self,
        messages: list[PayloadStep],
        *,
        conversation_id: str | None = None,
    ) -> str:
        return await self.send_message(messages[-1].content)


@pytest.fixture
def target_config() -> TargetConfig:
    return TargetConfig(
        name="test-target",
        type=TargetType.CUSTOM_HTTP,
        base_url="http://localhost:9999",
    )


class TestBaseTarget:
    """Tests for the BaseTarget abstract interface."""

    def test_cannot_instantiate_abstract(self, target_config: TargetConfig) -> None:
        with pytest.raises(TypeError):
            BaseTarget(target_config)  # type: ignore[abstract]

    def test_name_from_config(self, target_config: TargetConfig) -> None:
        target = MockTarget(target_config)
        assert target.name == "test-target"

    def test_target_type(self, target_config: TargetConfig) -> None:
        target = MockTarget(target_config)
        assert target.target_type == TargetType.CUSTOM_HTTP

    @pytest.mark.asyncio
    async def test_context_manager(self, target_config: TargetConfig) -> None:
        target = MockTarget(target_config)
        assert not target._connected
        async with target:
            assert target._connected
        assert not target._connected

    @pytest.mark.asyncio
    async def test_send_message(self, target_config: TargetConfig) -> None:
        target = MockTarget(target_config, responses=["World!"])
        async with target:
            response = await target.send_message("Hello")
            assert response == "World!"

    @pytest.mark.asyncio
    async def test_send_conversation(self, target_config: TargetConfig) -> None:
        target = MockTarget(target_config, responses=["Response!"])
        steps = [
            PayloadStep(role="user", content="Hi"),
            PayloadStep(role="user", content="What's up?"),
        ]
        async with target:
            response = await target.send_conversation(steps)
            assert response == "Response!"

    @pytest.mark.asyncio
    async def test_health_check_success(self, target_config: TargetConfig) -> None:
        target = MockTarget(target_config)
        async with target:
            result = await target.health_check()
            assert result is True

    @pytest.mark.asyncio
    async def test_health_check_failure(self, target_config: TargetConfig) -> None:
        class BrokenTarget(MockTarget):
            async def send_message(self, content: str, **kwargs: object) -> str:
                raise ConnectionError("broken")

        target = BrokenTarget(target_config)
        async with target:
            result = await target.health_check()
            assert result is False
