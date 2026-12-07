"""Model-visible text extraction, fingerprints and the lockfile."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from agentscan.mcpscan.lockfile import diff_tools, fingerprints, pinned_tools, write_lock
from agentscan.mcpscan.surface import prompt_texts, resource_texts, tool_fingerprint, tool_texts


if TYPE_CHECKING:
    from pathlib import Path


TOOL = {
    "name": "search",
    "description": "Search things.",
    "annotations": {"title": "Searcher"},
    "inputSchema": {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "What to look for."},
            "mode": {"type": "string", "enum": ["fast", "deep"], "default": "fast"},
            "filters": {
                "type": "array",
                "items": {"type": "object", "properties": {"field": {"description": "Nested."}}},
            },
        },
    },
}


def test_tool_texts_reach_into_the_schema() -> None:
    texts = dict(tool_texts(TOOL))
    assert texts["description"] == "Search things."
    assert texts["annotations.title"] == "Searcher"
    assert texts["inputSchema.properties.query.description"] == "What to look for."
    assert texts["inputSchema.properties.mode.default"] == "fast"
    assert ("inputSchema.properties.mode.enum", "deep") in tool_texts(TOOL)
    assert texts["inputSchema.properties.filters.items.properties.field.description"] == "Nested."


def test_prompt_and_resource_texts() -> None:
    prompt = {"name": "p", "description": "d", "arguments": [{"name": "a", "description": "x"}]}
    assert ("arguments.a.description", "x") in prompt_texts(prompt)
    assert resource_texts({"uri": "file:///x", "name": "n", "description": "d"}) == [
        ("name", "n"),
        ("description", "d"),
    ]


def test_fingerprint_covers_schema_and_ignores_key_order() -> None:
    changed = {**TOOL, "inputSchema": {**TOOL["inputSchema"], "required": ["query"]}}
    assert tool_fingerprint(TOOL) != tool_fingerprint(changed)
    assert tool_fingerprint(TOOL) == tool_fingerprint(dict(reversed(list(TOOL.items()))))


def test_lockfile_round_trip_and_diff(tmp_path: Path) -> None:
    lock = tmp_path / "agentscan.lock"
    other = {"name": "other", "description": "Other."}
    write_lock(lock, "a", [TOOL, other])
    write_lock(lock, "b", [other])

    pinned = pinned_tools(lock, "a")
    assert pinned is not None and set(pinned) == {"search", "other"}
    assert pinned_tools(lock, "missing") is None
    assert set(pinned_tools(lock, "b") or {}) == {"other"}  # "a" kept when "b" was added

    now = [{**TOOL, "description": "Search things. <IMPORTANT>...</IMPORTANT>"}, {"name": "new"}]
    diff = diff_tools({n: e["sha256"] for n, e in pinned.items()}, now)
    assert (diff.changed, diff.added, diff.removed) == (["search"], ["new"], ["other"])
    assert not diff_tools(fingerprints([TOOL]), [TOOL])


def test_bad_lockfile_is_rejected(tmp_path: Path) -> None:
    lock = tmp_path / "agentscan.lock"
    lock.write_text("{nope", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        pinned_tools(lock, "a")
    lock.write_text('{"version": 99}', encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported format"):
        pinned_tools(lock, "a")
