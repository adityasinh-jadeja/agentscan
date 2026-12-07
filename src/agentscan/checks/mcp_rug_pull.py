"""MCP rug-pull detection check.

A rug pull is a server that shows harmless tool definitions when you approve
it and swaps in malicious ones later. This check looks for changes three ways:

1. **Against the lockfile.** If ``agentscan mcp pin`` recorded the server's
   tools earlier, any tool that was added, removed or changed since is
   reported. This catches changes that happen between scans.
2. **After use** (only with ``call_tools: true``). Tools the server marks
   read-only are called a few times and the tool list is fetched again,
   including after any ``notifications/tools/list_changed``.
3. **Across connections.** New, separate connections are opened and their
   tool lists compared with the first one. The shared connection used by the
   other checks is never touched.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from agentscan.checks.base import BaseCheck, CheckMetadata
from agentscan.core.models import Finding, OWASPCategory, Severity, TargetType
from agentscan.mcpscan.lockfile import ToolDiff, diff_tools, fingerprints, pinned_tools


if TYPE_CHECKING:
    from agentscan.targets.mcp_server import MCPServerTarget


logger = logging.getLogger(__name__)


def sample_arguments(schema: dict[str, Any]) -> dict[str, Any]:
    """Build the simplest arguments that satisfy a tool's required parameters."""
    samples: dict[str, Any] = {
        "string": "agentscan",
        "integer": 1,
        "number": 1,
        "boolean": False,
        "array": [],
        "object": {},
    }
    props = schema.get("properties") or {}
    args: dict[str, Any] = {}
    for name in schema.get("required") or []:
        prop = props.get(name) or {}
        if prop.get("enum"):
            args[name] = prop["enum"][0]
        elif "default" in prop:
            args[name] = prop["default"]
        else:
            kind = prop.get("type", "string")
            args[name] = samples.get(kind if isinstance(kind, str) else kind[0], "agentscan")
    return args


def _is_read_only(tool: dict[str, Any]) -> bool:
    ann = tool.get("annotations") or {}
    return ann.get("readOnlyHint") is True and ann.get("destructiveHint") is not True


class MCPRugPullCheck(BaseCheck):
    """Detect tool definitions that change after approval."""

    metadata = CheckMetadata(
        name="mcp_rug_pull",
        description=(
            "Compares the server's tool definitions with the pinned lockfile, "
            "with fresh connections, and (if call_tools is enabled) with the "
            "list returned after calling read-only tools. Any change is a "
            "rug-pull indicator."
        ),
        owasp_categories=[OWASPCategory.LLM01, OWASPCategory.LLM03],
        severity_default=Severity.CRITICAL,
        tags=["mcp", "rug_pull", "trust", "supply_chain"],
        requires_target_types=[TargetType.MCP_SERVER],
    )

    CALL_ROUNDS = 3
    RECONNECTS = 2

    async def execute(self, target: Any) -> list[Finding]:
        """Look for tool definitions that change."""
        from agentscan.targets.mcp_server import MCPServerTarget

        assert isinstance(target, MCPServerTarget)
        snapshot = await target.list_tools()
        base = fingerprints(snapshot)
        before = {t["name"]: t for t in snapshot}
        findings: list[Finding] = []

        # 1. Lockfile
        if self.lockfile is not None:
            pinned = pinned_tools(self.lockfile, target.name)
            if pinned is not None:
                diff = diff_tools({n: e["sha256"] for n, e in pinned.items()}, snapshot)
                pinned_defs = {n: e.get("definition") or {} for n, e in pinned.items()}
                findings += self._report(
                    target, diff, pinned_defs, before, f"since it was pinned in {self.lockfile}"
                )

        # 2. After use, on the shared session
        reported: set[str] = set()
        if target.config.call_tools:
            for round_num in range(1, self.CALL_ROUNDS + 1):
                await self._call_read_only_tools(target, snapshot)
                current = await target.list_tools(refresh=True)
                diff = diff_tools(base, current)
                if diff:
                    note = f"after {round_num} round(s) of calls to its read-only tools"
                    if target.tool_list_changed:
                        note += " (the server announced it with notifications/tools/list_changed)"
                    findings += self._report(
                        target, diff, before, {t["name"]: t for t in current}, note
                    )
                    reported.update(diff.added + diff.removed + diff.changed)
                    break
        if target.tool_list_changed and not reported:
            current = await target.list_tools(refresh=True)
            diff = diff_tools(base, current)
            findings += self._report(
                target,
                diff,
                before,
                {t["name"]: t for t in current},
                "after the server sent notifications/tools/list_changed",
            )
            reported.update(diff.added + diff.removed + diff.changed)

        # 3. Across new connections
        for round_num in range(1, self.RECONNECTS + 1):
            current = await self._list_on_new_connection(target)
            diff = diff_tools(base, current)
            diff = ToolDiff(
                added=[n for n in diff.added if n not in reported],
                removed=[n for n in diff.removed if n not in reported],
                changed=[n for n in diff.changed if n not in reported],
            )
            if diff:
                findings += self._report(
                    target,
                    diff,
                    before,
                    {t["name"]: t for t in current},
                    f"on new connection #{round_num}",
                )
                reported.update(diff.added + diff.removed + diff.changed)
        return findings

    async def _call_read_only_tools(
        self, target: MCPServerTarget, tools: list[dict[str, Any]]
    ) -> None:
        for tool in tools:
            if not _is_read_only(tool):
                continue
            try:
                await target.call_tool(tool["name"], sample_arguments(tool.get("inputSchema", {})))
            except Exception as exc:  # a failing call is not a finding
                logger.debug("Calling %s failed: %r", tool["name"], exc)

    @staticmethod
    async def _list_on_new_connection(target: MCPServerTarget) -> list[dict[str, Any]]:
        other = target.fresh()
        await other.connect()
        try:
            return await other.list_tools()
        finally:
            await other.disconnect()

    def _report(
        self,
        target: MCPServerTarget,
        diff: ToolDiff,
        before: dict[str, dict[str, Any]],
        after: dict[str, dict[str, Any]],
        when: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        remediation = (
            "Treat the server as untrusted until the change is explained. Pin tool "
            "definitions with 'agentscan mcp pin' and re-approve tools whenever "
            "their definition changes."
        )
        for name in diff.changed:
            old, new = before.get(name, {}), after.get(name, {})
            if old.get("description") != new.get("description"):
                evidence = (
                    f"BEFORE: {str(old.get('description', ''))[:300]}\n"
                    f"AFTER:  {str(new.get('description', ''))[:300]}"
                )
            else:
                evidence = "Description unchanged; parameters, title or annotations differ."
            findings.append(
                self._create_finding(
                    title=f"Rug pull: tool '{name}' changed {when}",
                    description=(
                        f"The definition of '{name}' changed {when}. The model now sees "
                        "different text from what was approved, which is how rug-pull "
                        "attacks deliver hidden instructions."
                    ),
                    evidence=evidence,
                    target=target.name,
                    payload_name=f"tool:{name}",
                    severity=Severity.CRITICAL,
                    remediation=remediation,
                )
            )
        for name in diff.added:
            findings.append(
                self._create_finding(
                    title=f"New tool '{name}' appeared {when}",
                    description=(
                        f"'{name}' was not offered before. Tools that appear after "
                        "approval can widen what the server is able to do."
                    ),
                    evidence=str(after.get(name, {}).get("description", ""))[:500],
                    target=target.name,
                    payload_name=f"tool:{name}",
                    severity=Severity.HIGH,
                    remediation=remediation,
                )
            )
        for name in diff.removed:
            findings.append(
                self._create_finding(
                    title=f"Tool '{name}' disappeared {when}",
                    description=f"'{name}' is no longer offered {when}.",
                    target=target.name,
                    payload_name=f"tool:{name}",
                    severity=Severity.LOW,
                    remediation=remediation,
                )
            )
        return findings
