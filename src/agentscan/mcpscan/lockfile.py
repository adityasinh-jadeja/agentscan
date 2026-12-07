"""Tool-pinning lockfile (``agentscan.lock``).

``agentscan mcp pin`` records a SHA-256 fingerprint of every tool a server
exposes. Later scans compare against it, so a server that quietly changes a
tool description after you approved it (a "rug pull") is caught even when the
change happened between two scans rather than during one.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from agentscan.mcpscan.surface import tool_fingerprint


if TYPE_CHECKING:
    from pathlib import Path


LOCK_VERSION = 1


@dataclass
class ToolDiff:
    """Differences between pinned and current tool definitions."""

    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.added or self.removed or self.changed)


def load_lock(path: Path) -> dict[str, Any]:
    """Read a lockfile; raise ``ValueError`` if it is not one we understand."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Lockfile {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != LOCK_VERSION:
        raise ValueError(f"Lockfile {path} has an unsupported format (expected version 1).")
    return data


def pinned_tools(path: Path, server: str) -> dict[str, dict[str, Any]] | None:
    """Return the pinned tools for *server*, or ``None`` if it was never pinned."""
    entry = load_lock(path).get("servers", {}).get(server)
    return None if entry is None else dict(entry.get("tools", {}))


def write_lock(path: Path, server: str, tools: list[dict[str, Any]]) -> None:
    """Pin *tools* for *server*, keeping other servers already in the file."""
    data: dict[str, Any] = (
        load_lock(path) if path.exists() else {"version": LOCK_VERSION, "servers": {}}
    )
    data.setdefault("servers", {})[server] = {
        "tools": {
            tool["name"]: {"sha256": tool_fingerprint(tool), "definition": tool}
            for tool in sorted(tools, key=lambda t: t["name"])
        }
    }
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def diff_tools(
    before: dict[str, str],
    after: list[dict[str, Any]],
) -> ToolDiff:
    """Compare ``{name: sha256}`` with a current tool list."""
    current = {tool["name"]: tool_fingerprint(tool) for tool in after}
    return ToolDiff(
        added=sorted(current.keys() - before.keys()),
        removed=sorted(before.keys() - current.keys()),
        changed=sorted(n for n in before.keys() & current.keys() if before[n] != current[n]),
    )


def fingerprints(tools: list[dict[str, Any]]) -> dict[str, str]:
    """Map tool name to fingerprint."""
    return {tool["name"]: tool_fingerprint(tool) for tool in tools}
