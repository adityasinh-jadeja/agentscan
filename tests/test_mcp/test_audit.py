"""Offline audit of MCP client config files."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from agentscan.core.models import Severity
from agentscan.mcpscan.audit import audit_config_file, load_config_file, unpinned_package


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        (
            ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
            "@modelcontextprotocol/server-filesystem",
        ),
        (["npx", "-y", "@scope/pkg@1.2.3"], None),
        (["npx", "pkg@latest"], "pkg@latest"),
        (["npx", "pkg@^1.0.0"], "pkg@^1.0.0"),
        (["npx", "--package=pkg@2.0.0", "run-it"], None),
        (["C:/Program Files/nodejs/npx.cmd", "-y", "pkg@2.0.0"], None),
        (["pnpm", "dlx", "pkg"], "pkg"),
        (["uvx", "mcp-server-fetch"], "mcp-server-fetch"),
        (["uvx", "mcp-server-fetch==2025.1.1"], None),
        (["uvx", "--from", "git+https://x/y", "tool"], "git+https://x/y"),
        (["pipx", "run", "tool==1.0"], None),
        (["docker", "run", "-i", "--rm", "-e", "TOKEN", "mcp/fetch"], "mcp/fetch"),
        (["docker", "run", "mcp/fetch:1.4"], None),
        (["docker", "run", "mcp/fetch@sha256:abc"], None),
        (["python", "server.py"], None),
        ([], None),
    ],
)
def test_unpinned_package(command: list[str], expected: str | None) -> None:
    assert unpinned_package(command) == expected


CONFIG = """{
  // Claude Desktop style, with a comment and a trailing comma
  "mcpServers": {
    "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]},
    "gh": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server:v0.5.0"],
      "env": {"GITHUB_TOKEN": "ghp_abcdefghijklmnopqrstuvwxyz0123456789"}
    },
    "remote": {"url": "http://mcp.example.com/mcp?api_key=abc"},
    "local": {"url": "http://localhost:3000/mcp"},
    "safe": {"command": "uvx", "args": ["mcp-server-fetch==2025.1.1"],
             "env": {"API_KEY": "${env:API_KEY}", "DEBUG": "true"}},
  }
}"""


def test_audit_flags_the_risky_entries(tmp_path: Path) -> None:
    path = tmp_path / "claude_desktop_config.json"
    path.write_text(CONFIG, encoding="utf-8")
    found = {(f.target, f.severity, f.title.split(" (")[0]) for f in audit_config_file(path)}
    assert found == {
        (
            "fs",
            Severity.MEDIUM,
            "MCP server package '@modelcontextprotocol/server-filesystem' is not pinned to a "
            "version",
        ),
        ("gh", Severity.HIGH, "Secret written in plain text"),
        ("remote", Severity.HIGH, "MCP server is reached over plain HTTP"),
        ("remote", Severity.HIGH, "Credentials embedded in MCP server URL"),
    }


def test_secret_is_masked_in_evidence(tmp_path: Path) -> None:
    path = tmp_path / "mcp.json"
    path.write_text(CONFIG, encoding="utf-8")
    evidence = " ".join(f.evidence for f in audit_config_file(path))
    assert "ghp_abcdefghij" not in evidence


def test_other_client_layouts(tmp_path: Path) -> None:
    vscode = tmp_path / "mcp.json"
    vscode.write_text(json.dumps({"servers": {"a": {"command": "npx", "args": ["x"]}}}))
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"mcp": {"servers": {"b": {"url": "https://x"}}}}))
    claude_code = tmp_path / ".claude.json"
    claude_code.write_text(json.dumps({"projects": {"/p": {"mcpServers": {"c": {}}}}}))
    assert set(load_config_file(vscode)) == {"a"}
    assert set(load_config_file(settings)) == {"b"}
    assert set(load_config_file(claude_code)) == {"/p:c"}


def test_invalid_json_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{ not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_config_file(path)
