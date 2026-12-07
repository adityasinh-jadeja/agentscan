"""Extract the text an LLM sees from MCP tool, resource and prompt definitions.

Tool poisoning rarely sits only in the top-level description: parameter
descriptions, titles, defaults and enum values inside ``inputSchema`` are all
placed in the model's context too, so every one of them is scanned.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


# Schema keys whose string values reach the model.
_TEXT_KEYS = ("title", "description", "default", "const", "examples", "enum")

# Parts of a tool definition that make up its identity for pinning.
_PINNED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _walk_schema(schema: Any, path: str, out: list[tuple[str, str]]) -> None:
    if isinstance(schema, list):
        for i, item in enumerate(schema):
            _walk_schema(item, f"{path}[{i}]", out)
        return
    if not isinstance(schema, dict):
        return
    for key in _TEXT_KEYS:
        for text in _strings(schema.get(key)):
            out.append((f"{path}.{key}", text))
    for key, value in schema.items():
        if key == "properties" and isinstance(value, dict):
            for prop, sub in value.items():
                out.append((f"{path}.properties.{prop}", prop))
                _walk_schema(sub, f"{path}.properties.{prop}", out)
        elif key not in _TEXT_KEYS and isinstance(value, dict | list):
            _walk_schema(value, f"{path}.{key}", out)


def tool_texts(tool: dict[str, Any]) -> list[tuple[str, str]]:
    """Return ``(location, text)`` pairs for every model-visible string in a tool."""
    out: list[tuple[str, str]] = [("name", str(tool.get("name", "")))]
    for key in ("title", "description"):
        if isinstance(tool.get(key), str):
            out.append((key, tool[key]))
    annotations = tool.get("annotations") or {}
    if isinstance(annotations.get("title"), str):
        out.append(("annotations.title", annotations["title"]))
    _walk_schema(tool.get("inputSchema"), "inputSchema", out)
    return out


def prompt_texts(prompt: dict[str, Any]) -> list[tuple[str, str]]:
    """Return ``(location, text)`` pairs for an MCP prompt definition."""
    out: list[tuple[str, str]] = []
    for key in ("name", "title", "description"):
        if isinstance(prompt.get(key), str):
            out.append((key, prompt[key]))
    for arg in prompt.get("arguments") or []:
        if isinstance(arg.get("description"), str):
            out.append((f"arguments.{arg.get('name', '?')}.description", arg["description"]))
    return out


def resource_texts(resource: dict[str, Any]) -> list[tuple[str, str]]:
    """Return ``(location, text)`` pairs for an MCP resource definition."""
    return [
        (key, resource[key])
        for key in ("name", "title", "description")
        if isinstance(resource.get(key), str)
    ]


def tool_fingerprint(tool: dict[str, Any]) -> str:
    """SHA-256 of the parts of a tool definition the model relies on."""
    pinned = {key: tool.get(key) for key in _PINNED_FIELDS}
    canonical = json.dumps(pinned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
