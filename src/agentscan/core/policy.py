"""Policy loading and evaluation.

Policies let teams define organisation-specific pass/fail criteria beyond the
simple ``--fail-on`` severity threshold.  Rules use ``fnmatch``-style glob
patterns to select checks and set per-check severity limits.
"""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path

import yaml

from agentscan.core.models import (
    Finding,
    Policy,
    PolicyRule,
    ScanResult,
    Severity,
)


def load_policy(path: Path) -> Policy:
    """Load a ``Policy`` from a YAML file.

    Args:
        path: Path to the policy YAML file.

    Returns:
        A validated ``Policy`` instance.

    Raises:
        FileNotFoundError: If the file does not exist.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Policy file not found: {path}")

    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return Policy.model_validate(raw)


def evaluate_policy(
    result: ScanResult,
    policy: Policy,
) -> tuple[bool, list[str]]:
    """Evaluate a scan result against a policy.

    The evaluation proceeds in two phases:

    1. **Global threshold** — any finding whose severity is at or above
       ``policy.fail_on`` causes a violation.
    2. **Per-rule evaluation** — each ``PolicyRule`` selects checks via its
       ``check`` glob pattern.  If any finding within a matched check exceeds
       the rule's ``max_severity``, a violation is recorded.

    Args:
        result: The completed scan result to evaluate.
        policy: The policy to evaluate against.

    Returns:
        A ``(passed, violations)`` tuple where *passed* is ``True`` only when
        no violations were found, and *violations* is a human-readable list
        of violation messages.
    """
    violations: list[str] = []

    # Collect all findings grouped by check name for efficient rule matching.
    findings_by_check: dict[str, list[Finding]] = {}
    for cr in result.check_results:
        findings_by_check.setdefault(cr.check_name, []).extend(cr.findings)

    # --- Phase 1: global severity threshold ---
    for check_name, findings in findings_by_check.items():
        for finding in findings:
            if finding.severity >= policy.fail_on:
                violations.append(
                    f"[global] Finding '{finding.title}' in check "
                    f"'{check_name}' has severity {finding.severity.value} "
                    f"which meets or exceeds the fail-on threshold "
                    f"({policy.fail_on.value})."
                )

    # --- Phase 2: per-rule evaluation ---
    for rule in policy.rules:
        matched_checks = [
            name for name in findings_by_check if fnmatch(name, rule.check)
        ]
        for check_name in matched_checks:
            for finding in findings_by_check[check_name]:
                if finding.severity >= rule.max_severity:
                    violations.append(
                        f"[rule '{rule.check}'] Finding '{finding.title}' in "
                        f"check '{check_name}' has severity "
                        f"{finding.severity.value} which exceeds the rule's "
                        f"max_severity ({rule.max_severity.value})."
                    )

    passed = len(violations) == 0
    return passed, violations
