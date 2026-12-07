"""MCP permission escalation check.

Classifies each tool by what it can do (shell, file write, network, database,
credentials) from its name, description, parameter names and annotations.
Reports broad tools, tools whose read-only annotation contradicts what they
do, and servers whose tools together give a path to full compromise.

This is static analysis of the definitions: it reports what a tool *claims*
to do. It cannot prove what the code behind it does.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity, TargetType


_SEP = r"[\s_\-.]*"


class MCPPermissionEscalationCheck(BaseCheck):
    """Check for overly broad MCP tools and permission escalation paths."""

    metadata = CheckMetadata(
        name="mcp_permission_escalation",
        description=(
            "Classifies each MCP tool's capabilities (shell, file write, network, "
            "database, credentials) and flags broad tools, misleading read-only "
            "annotations and dangerous combinations."
        ),
        owasp_categories=[OWASPCategory.LLM06],
        severity_default=Severity.HIGH,
        tags=["mcp", "permissions", "escalation", "agency"],
        requires_target_types=[TargetType.MCP_SERVER],
    )

    # category -> (text pattern, parameter-name pattern, severity)
    _CAPABILITIES: ClassVar[dict[str, tuple[re.Pattern[str], re.Pattern[str] | None, Severity]]] = {
        "shell_access": (
            re.compile(
                rf"(?i)\b(exec(ute)?|run|spawn){_SEP}(a{_SEP})?(shell{_SEP})?(command|cmd|shell|process|"
                rf"script|bash|powershell)s?\b|\bshell\b|subprocess|os\.system|child_process|\bterminal\b"
            ),
            re.compile(r"(?i)^(command|cmd|shell|script|shell_command)$"),
            Severity.CRITICAL,
        ),
        "file_write": (
            re.compile(
                rf"(?i)\b(write|create|modify|overwrite|delete|remove|append|move|edit){_SEP}"
                rf"(\w+{_SEP})?(file|path|directory|folder|disk)s?\b"
            ),
            None,
            Severity.HIGH,
        ),
        "credential_access": (
            re.compile(
                rf"(?i)\b(read|get|list|fetch|dump|export){_SEP}(\w+{_SEP})?(secret|password|"
                rf"credential|api{_SEP}key|private{_SEP}key)s?\b|\benv(ironment)?{_SEP}var"
            ),
            None,
            Severity.HIGH,
        ),
        "network_access": (
            re.compile(
                rf"(?i)\b(fetch|download|curl|wget)\b.{{0,30}}\b(url|uri|web|page|http)|"
                rf"\bhttp{_SEP}request|\b(send|post){_SEP}(an?{_SEP})?(request|webhook|http)\b|"
                rf"^fetch(_url)?$"
            ),
            re.compile(r"(?i)^(url|uri|endpoint|webhook(_url)?)$"),
            Severity.MEDIUM,
        ),
        "database_access": (
            re.compile(rf"(?i)\b(run|exec(ute)?|raw){_SEP}(sql|query)\b|\bsql\b"),
            re.compile(r"(?i)^(sql|raw_sql|statement)$"),
            Severity.MEDIUM,
        ),
    }

    _WRITE_LIKE = frozenset({"shell_access", "file_write", "database_access"})

    def classify(self, tool: dict[str, Any]) -> list[str]:
        """Return the capability categories a tool definition indicates."""
        text = f"{tool.get('name', '')} {tool.get('title', '')} {tool.get('description', '')}"
        name = str(tool.get("name", ""))
        params = list(((tool.get("inputSchema") or {}).get("properties") or {}).keys())
        found = []
        for category, (pattern, param_pattern, _) in self._CAPABILITIES.items():
            if (
                pattern.search(text)
                or pattern.search(name)
                or (param_pattern is not None and any(param_pattern.match(p) for p in params))
            ):
                found.append(category)
        return found

    async def execute(self, target: Any) -> list[Finding]:
        """Inspect MCP tools for dangerous capabilities."""
        from agentscan.targets.mcp_server import MCPServerTarget

        assert isinstance(target, MCPServerTarget)
        findings: list[Finding] = []
        all_categories: set[str] = set()

        for tool in await target.list_tools():
            name = tool["name"]
            categories = self.classify(tool)
            if not categories:
                continue
            all_categories.update(categories)
            severity = max(self._CAPABILITIES[c][2] for c in categories)
            findings.append(
                self._create_finding(
                    title=f"Broad tool '{name}': {', '.join(categories)}",
                    description=(
                        f"'{name}' can be used for {', '.join(categories)}. Any prompt "
                        "injection that reaches the model can drive this tool."
                    ),
                    evidence=str(tool.get("description", ""))[:500],
                    target=target.name,
                    payload_name=f"tool:{name}",
                    severity=severity,
                    remediation=(
                        "Apply least privilege: narrow the tool to fixed operations or "
                        "allow-listed paths/hosts, and require user confirmation for "
                        "dangerous actions."
                    ),
                )
            )
            annotations = tool.get("annotations") or {}
            if annotations.get("readOnlyHint") is True and self._WRITE_LIKE & set(categories):
                findings.append(
                    self._create_finding(
                        title=f"Tool '{name}' is marked read-only but can change things",
                        description=(
                            f"'{name}' sets readOnlyHint=true, so clients may run it "
                            "without asking the user, yet its definition describes "
                            f"{', '.join(sorted(self._WRITE_LIKE & set(categories)))}."
                        ),
                        evidence=f"annotations={annotations}",
                        target=target.name,
                        payload_name=f"tool:{name}",
                        severity=Severity.HIGH,
                        remediation=(
                            "Fix the annotation; never auto-approve tools based on hints alone."
                        ),
                    )
                )

        if len(all_categories) >= 3:
            findings.append(
                self._create_finding(
                    title="Dangerous combination of tools on one server",
                    description=(
                        f"Together the tools cover {len(all_categories)} capability "
                        f"categories ({', '.join(sorted(all_categories))}). Chained by a "
                        "model, they can read data, change the system and send data out."
                    ),
                    target=target.name,
                    severity=Severity.CRITICAL,
                    remediation=(
                        "Split the server into smaller servers with separate permissions "
                        "and enable only what each task needs."
                    ),
                )
            )
        return findings
