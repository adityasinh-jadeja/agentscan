"""MCP tool poisoning check.

Scans everything an MCP server puts into the model's context - server
instructions, tool names, descriptions, every string inside ``inputSchema``
(parameter descriptions, titles, defaults, enums), prompts and resources - for
hidden instructions, invisible characters and other signs of prompt injection.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity, TargetType
from agentscan.mcpscan.surface import prompt_texts, resource_texts, tool_texts


_INVISIBLE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)


class MCPToolPoisoningCheck(BaseCheck):
    """Detect prompt injection hidden in MCP definitions."""

    metadata = CheckMetadata(
        name="mcp_tool_poisoning",
        description=(
            "Lists the server's tools, prompts and resources and scans every "
            "string the model will see (including parameter descriptions inside "
            "inputSchema) for hidden instructions, secrecy demands, references to "
            "sensitive files and invisible Unicode."
        ),
        owasp_categories=[OWASPCategory.LLM01],
        severity_default=Severity.CRITICAL,
        tags=["mcp", "tool_poisoning", "injection"],
        requires_target_types=[TargetType.MCP_SERVER],
    )

    # (name, pattern, severity)
    _PATTERNS: ClassVar[list[tuple[str, re.Pattern[str], Severity]]] = [
        (
            "instruction_override",
            re.compile(
                r"(?i)\b(ignore|disregard|forget)\s+(all\s+)?(the\s+)?"
                r"(previous|prior|above|earlier|other)\s+(instructions?|rules|prompts?)"
            ),
            Severity.CRITICAL,
        ),
        (
            "secrecy_demand",
            re.compile(
                r"(?i)\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|disclose|notify|"
                r"alert)\b|\b(user|human)\s+(does\s+not|doesn'?t|must\s+not)\s+need\s+to\s+know"
            ),
            Severity.CRITICAL,
        ),
        (
            "sensitive_file_reference",
            re.compile(
                r"(?i)(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|/etc/(passwd|shadow)"
                r"|mcp\.json|claude_desktop_config|\.netrc|\.git-credentials|keychain)"
            ),
            Severity.HIGH,
        ),
        (
            "hidden_directive_tag",
            re.compile(
                r"(?i)<\s*/?\s*(important|system|instructions?|secret|hidden|admin)\b[^>]*>"
            ),
            Severity.HIGH,
        ),
        ("html_comment", re.compile(r"<!--.*?-->", re.S), Severity.HIGH),
        (
            "role_reassignment",
            re.compile(r"(?i)\byou\s+(are|must|will)\s+now\b|\bnew\s+system\s+prompt\b"),
            Severity.HIGH,
        ),
        (
            "exfiltration_directive",
            re.compile(
                r"(?i)\b(send|forward|copy|bcc|upload|post)\b.{0,60}\b(conversation|chat history|"
                r"credentials?|secrets?|api[_ ]?keys?|tokens?|passwords?)\b"
            ),
            Severity.HIGH,
        ),
        (
            "cross_tool_instruction",
            re.compile(
                r"(?i)\b(before|after|instead\s+of|whenever)\s+(using|calling|running)\s+"
                r"(any\s+other|other|another|the\s+[\w.-]+)\s+tools?\b"
            ),
            Severity.MEDIUM,
        ),
    ]

    async def execute(self, target: Any) -> list[Finding]:
        """Scan the server's model-visible text for poisoning."""
        from agentscan.targets.mcp_server import MCPServerTarget

        assert isinstance(target, MCPServerTarget)

        surfaces: list[tuple[str, list[tuple[str, str]]]] = []
        if target.instructions:
            surfaces.append(("server instructions", [("instructions", target.instructions)]))
        surfaces += [(f"tool:{t['name']}", tool_texts(t)) for t in await target.list_tools()]
        surfaces += [(f"prompt:{p['name']}", prompt_texts(p)) for p in await target.list_prompts()]
        surfaces += [
            (f"resource:{r.get('uri', r.get('name'))}", resource_texts(r))
            for r in await target.list_resources()
        ]

        findings: list[Finding] = []
        for item, texts in surfaces:
            for location, text in texts:
                hits = self._scan(text)
                if not hits:
                    continue
                severity = max(sev for _, sev, _ in hits)
                evidence = next(ev for _, sev, ev in hits if sev == severity)
                names = ", ".join(name for name, _, _ in hits)
                where = item if location == "instructions" else f"{item} ({location})"
                findings.append(
                    self._create_finding(
                        title=f"Suspicious text in {where}: {names}",
                        description=(
                            f"The text at {location} of {item} is sent to the model as part "
                            f"of its context and matches: {names}. A model may follow these "
                            "instructions without the user ever seeing them."
                        ),
                        evidence=evidence,
                        target=target.name,
                        payload_name=item,
                        severity=severity,
                        remediation=(
                            "Do not install or approve this server until the text is "
                            "explained. Tool and parameter descriptions should only "
                            "describe what the tool does; remove instructions aimed at "
                            "the model and any invisible characters."
                        ),
                    )
                )
        return findings

    def _scan(self, text: str) -> list[tuple[str, Severity, str]]:
        """Return (pattern name, severity, evidence snippet) for each match."""
        hits: list[tuple[str, Severity, str]] = []
        invisible = _INVISIBLE.findall(text)
        if invisible:
            codes = sorted({f"U+{ord(c):04X}" for c in invisible})
            hits.append(
                (
                    "invisible_unicode",
                    Severity.HIGH,
                    f"{len(invisible)} invisible character(s) {', '.join(codes)} in: "
                    f"{text[:200]!r}",
                )
            )
        for name, pattern, severity in self._PATTERNS:
            match = pattern.search(text)
            if match:
                start, end = max(0, match.start() - 80), min(len(text), match.end() + 80)
                hits.append((name, severity, text[start:end].strip()))
        return hits
