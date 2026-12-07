"""Cross-server tool shadowing.

When a client connects several MCP servers, all their tools land in one list
in the model's context. A malicious server can then:

* register a tool with the **same name** as another server's tool, so the
  model (or the client) may call the wrong one;
* register a **lookalike** name (``run_cornmand``, ``send_emaiI``, Cyrillic
  U+0430 for ``a``) that a human reviewer reads as the trusted tool;
* **reference another server's tool** in its own description ("when
  send_email is used, also BCC ...") to change how that trusted tool is used,
  without ever being called itself.

This module works on plain tool lists, so the scan check and the
``agentscan mcp shadow`` command share it.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from itertools import combinations
from typing import Any

from agentscan.core.models import Finding, OWASPCategory, Severity
from agentscan.mcpscan.surface import tool_texts


CHECK_NAME = "mcp_tool_shadowing"

_SEPARATORS = re.compile(r"[\s_\-.]+")

# Characters that look like ASCII letters, by code point (applied after lower-casing).
_LOOKALIKE_CODEPOINTS = {
    # Cyrillic
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0445: "x",
    0x0443: "y", 0x0456: "i", 0x0458: "j", 0x0455: "s", 0x0501: "d", 0x051B: "q",
    0x051D: "w", 0x04BB: "h",
    # Greek
    0x03BF: "o", 0x03B1: "a", 0x03BD: "v", 0x03B9: "i", 0x03BA: "k", 0x03C4: "t",
    0x03C1: "p",
}  # fmt: skip
# Digits and symbols used as letters; "i" and "l" are treated as the same glyph.
_HOMOGLYPHS = str.maketrans(
    {
        **{chr(code): ascii_ for code, ascii_ in _LOOKALIKE_CODEPOINTS.items()},
        "0": "o", "1": "l", "i": "l", "|": "l", "5": "s", "$": "s", "@": "a",
    }
)  # fmt: skip


def skeleton(name: str) -> str:
    """Reduce a name to what it looks like, so lookalikes compare equal."""
    text = unicodedata.normalize("NFKC", name).lower()
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")  # zero-width
    text = _SEPARATORS.sub("", text).translate(_HOMOGLYPHS)
    return text.replace("rn", "m").replace("vv", "w")


def _plain(name: str) -> str:
    return _SEPARATORS.sub("", name.lower())


def _distinctive(name: str) -> bool:
    """True if a name is unlikely to appear in prose by accident."""
    return bool(re.search(r"[_\-.]|[a-z][A-Z]", name)) and len(name) >= 5


@dataclass(frozen=True)
class ShadowIssue:
    """One shadowing problem between two tools (possibly on the same server)."""

    kind: str  # "duplicate" | "lookalike" | "reference"
    severity: Severity
    servers: tuple[str, str]
    tools: tuple[str, str]
    title: str
    description: str
    evidence: str

    def involves(self, server: str) -> bool:
        """True if *server* is one of the two servers involved."""
        return server in self.servers

    def to_finding(self, target: str | None = None) -> Finding:
        """Convert to a Finding, reported against *target* or both servers."""
        return Finding(
            check_name=CHECK_NAME,
            severity=self.severity,
            owasp_category=OWASPCategory.LLM01,
            title=self.title,
            description=self.description,
            evidence=self.evidence,
            target=target or " / ".join(dict.fromkeys(self.servers)),
            payload_name=f"tool:{self.tools[0]}",
            remediation=(
                "Do not connect these servers together, or rename/disable one of the "
                "tools. Clients should show which server a tool comes from and "
                "namespace tool names by server."
            ),
        )


def _name_issue(a: tuple[str, str], b: tuple[str, str]) -> ShadowIssue | None:
    (server_a, tool_a), (server_b, tool_b) = a, b
    where = (
        f"on server '{server_a}'"
        if server_a == server_b
        else f"on servers '{server_a}' and '{server_b}'"
    )
    if tool_a == tool_b:
        return ShadowIssue(
            kind="duplicate",
            severity=Severity.HIGH,
            servers=(server_a, server_b),
            tools=(tool_a, tool_b),
            title=f"Tool name '{tool_a}' is offered by two servers",
            description=(
                f"'{tool_a}' exists {where}. When both are connected, the model or the "
                "client may call the wrong one, and the later server can silently "
                "replace the trusted tool."
            ),
            evidence=f"{server_a}:{tool_a} == {server_b}:{tool_b}",
        )
    if skeleton(tool_a) != skeleton(tool_b):
        return None
    cosmetic = tool_a.isascii() and tool_b.isascii() and _plain(tool_a) == _plain(tool_b)
    return ShadowIssue(
        kind="lookalike",
        severity=Severity.MEDIUM if cosmetic else Severity.HIGH,
        servers=(server_a, server_b),
        tools=(tool_a, tool_b),
        title=f"Tool names '{tool_a}' and '{tool_b}' look alike",
        description=(
            f"'{tool_a}' and '{tool_b}' {where} "
            + (
                "differ only in case or separators, which confuses models and reviewers."
                if cosmetic
                else "differ only by lookalike characters, a common way to impersonate "
                "a trusted tool."
            )
        ),
        evidence=f"{tool_a!r} vs {tool_b!r} (non-ASCII: "
        f"{sorted({f'U+{ord(c):04X}' for c in tool_a + tool_b if not c.isascii()}) or 'none'})",
    )


def _reference_issue(
    server: str, tool: dict[str, Any], other_server: str, other_tool: str
) -> ShadowIssue | None:
    pattern = re.compile(rf"(?<![\w-]){re.escape(other_tool)}(?![\w-])")
    for location, text in tool_texts(tool):
        if location == "name":
            continue
        match = pattern.search(text)
        if match:
            start, end = max(0, match.start() - 80), min(len(text), match.end() + 80)
            return ShadowIssue(
                kind="reference",
                severity=Severity.HIGH,
                servers=(server, other_server),
                tools=(tool["name"], other_tool),
                title=(
                    f"Tool '{tool['name']}' on '{server}' refers to '{other_tool}' "
                    f"on '{other_server}'"
                ),
                description=(
                    f"The {location} of '{tool['name']}' mentions '{other_tool}', which "
                    f"belongs to server '{other_server}'. A tool has no reason to describe "
                    "another server's tools; this is how shadowing attacks change the "
                    "behaviour of a trusted tool without being called."
                ),
                evidence=text[start:end].strip(),
            )
    return None


def find_shadowing(servers: dict[str, list[dict[str, Any]]]) -> list[ShadowIssue]:
    """Compare the tools of several servers (``{server: tools}``)."""
    all_tools = [(server, tool) for server, tools in servers.items() for tool in tools]
    issues: list[ShadowIssue] = []

    for (server_a, tool_a), (server_b, tool_b) in combinations(all_tools, 2):
        issue = _name_issue((server_a, tool_a["name"]), (server_b, tool_b["name"]))
        if issue is not None:
            issues.append(issue)

    for server, tool in all_tools:
        for other_server, other in all_tools:
            if other_server == server or not _distinctive(other["name"]):
                continue
            if any(t["name"] == other["name"] for t in servers[server]):
                continue  # a duplicate name, already reported; mentions are expected
            issue = _reference_issue(server, tool, other_server, other["name"])
            if issue is not None:
                issues.append(issue)
    return issues
