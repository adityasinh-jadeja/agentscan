"""Shared fixtures for MCP tests: the vulnerable lab server and a fake target."""

from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from agentscan.core.config import TargetConfig
from agentscan.targets.mcp_server import MCPServerTarget


if TYPE_CHECKING:
    from collections.abc import Iterator


LAB_SERVER = Path(__file__).resolve().parents[2] / "labs" / "vuln-mcp-server" / "server.py"


def lab_config(**overrides: Any) -> TargetConfig:
    """Target config that starts the lab server over stdio."""
    fields: dict[str, Any] = {
        "name": "lab",
        "type": "mcp_server",
        "command": [sys.executable, str(LAB_SERVER)],
        "timeout": 30,
    }
    fields.update(overrides)
    return TargetConfig(**fields)


class FakeMCPTarget(MCPServerTarget):
    """An MCPServerTarget that serves canned definitions without a server."""

    def __init__(
        self,
        tools: list[dict[str, Any]],
        *,
        prompts: list[dict[str, Any]] | None = None,
        instructions: str | None = None,
        reconnect_tools: list[dict[str, Any]] | None = None,
        **config: Any,
    ) -> None:
        super().__init__(TargetConfig(name="fake", type="mcp_server", **config))
        self._tools = tools
        self._prompts = prompts or []
        self._reconnect_tools = reconnect_tools
        self.instructions = instructions

    async def connect(self) -> None:
        pass

    async def disconnect(self) -> None:
        pass

    def fresh(self, *, authenticate: bool = True) -> MCPServerTarget:
        tools = self._tools if self._reconnect_tools is None else self._reconnect_tools
        return FakeMCPTarget(tools, **self._config.model_dump(exclude={"name", "type"}))

    async def list_tools(self, *, refresh: bool = False) -> list[dict[str, Any]]:
        return self._tools

    async def list_prompts(self) -> list[dict[str, Any]]:
        return self._prompts

    async def list_resources(self) -> list[dict[str, Any]]:
        return []


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="session")
def lab_http_url() -> Iterator[str]:
    """Run the lab server over Streamable HTTP for the whole session."""
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, str(LAB_SERVER), "--http", "--port", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                pytest.fail("lab server exited during startup")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.2)
        else:
            pytest.fail("lab server did not start listening")
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        proc.terminate()
        proc.wait(timeout=10)
