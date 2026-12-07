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
    Policy,
    ScanResult,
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

    Each finding is compared with the ``fail_on`` severity of the last rule whose
    ``check`` glob matches its check, or with ``policy.fail_on`` if none does.
    A rule can therefore be stricter or more lenient than the global threshold.

    Args:
        result: The completed scan result to evaluate.
        policy: The policy to evaluate against.

    Returns:
        A ``(passed, violations)`` tuple where *passed* is ``True`` only when
        no violations were found, and *violations* is a human-readable list
        of violation messages.
    """
    violations: list[str] = []

    for check_result in result.check_results:
        threshold, source = policy.fail_on, "global"
        for rule in policy.rules:
            if fnmatch(check_result.check_name, rule.check):
                threshold, source = rule.fail_on, f"rule '{rule.check}'"

        for finding in check_result.findings:
            if finding.severity >= threshold:
                violations.append(
                    f"[{source}] Finding '{finding.title}' in check "
                    f"'{check_result.check_name}' has severity {finding.severity.value}, "
                    f"which meets or exceeds the fail-on threshold ({threshold.value})."
                )

    passed = len(violations) == 0
    return passed, violations
