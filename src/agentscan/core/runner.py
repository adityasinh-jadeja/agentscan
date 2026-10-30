"""Async scan orchestrator.

The ``ScanRunner`` is responsible for resolving which checks to run, executing
them concurrently against a target, collecting results, evaluating policies,
and producing a ``ScanResult``.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from fnmatch import fnmatch
from typing import TYPE_CHECKING

from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from agentscan.core.config import ScanConfig, TargetConfig
from agentscan.core.models import (
    CheckResult,
    CheckStatus,
    Policy,
    ScanResult,
    Severity,
)
from agentscan.core.policy import evaluate_policy, load_policy

if TYPE_CHECKING:
    from pathlib import Path

    from agentscan.checks.base import BaseCheck
    from agentscan.targets.base import BaseTarget


class ScanRunner:
    """Orchestrates the execution of security checks against a target.

    The runner handles:
    * Resolving which checks should run based on include/exclude patterns.
    * Concurrency limiting via ``asyncio.Semaphore``.
    * Per-check error isolation so a single failing check does not abort the
      scan.
    * Policy evaluation after all checks have completed.
    * Rich progress-bar integration for interactive use.
    """

    def __init__(self, config: ScanConfig) -> None:
        self._config = config
        self._semaphore = asyncio.Semaphore(config.concurrency.max_concurrent)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def run(
        self,
        target_config: TargetConfig,
        checks: list[str] | None = None,
    ) -> ScanResult:
        """Execute a full scan against the specified target.

        Args:
            target_config: Configuration for the target to scan.
            checks: Optional explicit list of check names.  When ``None``
                the include/exclude patterns from ``ScanConfig`` are used.

        Returns:
            A ``ScanResult`` aggregating every check outcome.
        """
        from agentscan.targets import build_target  # deferred to avoid circular imports

        started_at = datetime.now(timezone.utc)
        t0 = time.perf_counter()

        target = build_target(target_config)

        resolved_checks = self._resolve_checks(
            include=checks or self._config.checks.include,
            exclude=self._config.checks.exclude,
        )

        # Filter checks by compatible target type.
        compatible = [
            c
            for c in resolved_checks
            if not c.metadata.requires_target_types
            or target_config.type in c.metadata.requires_target_types
        ]

        check_results: list[CheckResult] = []

        async with target:
            with Progress(
                SpinnerColumn(),
                TextColumn("[bold]{task.description}"),
                TimeElapsedColumn(),
            ) as progress:
                task_id = progress.add_task(
                    f"Scanning {target_config.name}…",
                    total=len(compatible),
                )

                tasks = [
                    self._run_check_guarded(chk, target, progress, task_id)
                    for chk in compatible
                ]
                results = await asyncio.gather(*tasks)
                check_results.extend(results)

        elapsed_ms = (time.perf_counter() - t0) * 1000
        completed_at = datetime.now(timezone.utc)

        scan_result = ScanResult(
            target_name=target_config.name,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=elapsed_ms,
            check_results=check_results,
        )

        # Policy evaluation
        policy = self._load_policy()
        if policy is not None:
            passed, _ = evaluate_policy(scan_result, policy)
            scan_result.passed = passed
        else:
            # Fall back to simple severity threshold.
            scan_result.passed = self._evaluate_simple_threshold(scan_result)

        return scan_result

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _run_check_guarded(
        self,
        check: BaseCheck,
        target: BaseTarget,
        progress: Progress,
        task_id: object,
    ) -> CheckResult:
        """Wrap ``_run_check`` with semaphore and progress updates."""
        async with self._semaphore:
            result = await self._run_check(check, target)
            progress.advance(task_id)  # type: ignore[arg-type]
            return result

    async def _run_check(
        self,
        check: BaseCheck,
        target: BaseTarget,
    ) -> CheckResult:
        """Run a single check with setup/teardown and error isolation.

        Args:
            check: The check instance to execute.
            target: The connected target to test against.

        Returns:
            A ``CheckResult`` regardless of whether the check succeeded or
            raised an exception.
        """
        t0 = time.perf_counter()
        try:
            await check.setup(target)
            findings = await check.execute(target)
            await check.teardown(target)
            elapsed = (time.perf_counter() - t0) * 1000
            status = CheckStatus.FAILED if findings else CheckStatus.PASSED
            return CheckResult(
                check_name=check.metadata.name,
                status=status,
                findings=findings,
                duration_ms=elapsed,
            )
        except Exception as exc:  # noqa: BLE001
            elapsed = (time.perf_counter() - t0) * 1000
            return CheckResult(
                check_name=check.metadata.name,
                status=CheckStatus.ERROR,
                findings=[],
                duration_ms=elapsed,
                error=f"{type(exc).__name__}: {exc}",
            )

    def _resolve_checks(
        self,
        include: list[str],
        exclude: list[str],
    ) -> list[BaseCheck]:
        """Select checks based on include/exclude glob patterns.

        Args:
            include: Glob patterns for checks to include.
            exclude: Glob patterns for checks to exclude.

        Returns:
            Instantiated check objects matching the selection.
        """
        from agentscan.checks import get_all_checks

        all_checks = get_all_checks()
        selected: list[BaseCheck] = []
        for check in all_checks:
            name = check.metadata.name
            included = any(fnmatch(name, pat) for pat in include)
            excluded = any(fnmatch(name, pat) for pat in exclude)
            if included and not excluded:
                selected.append(check)
        return selected

    def _load_policy(self) -> Policy | None:
        """Load the policy file referenced in config, if any."""
        if self._config.policy is None:
            return None
        from pathlib import Path

        path = Path(self._config.policy)
        if not path.exists():
            return None
        return load_policy(path)

    def _evaluate_simple_threshold(self, result: ScanResult) -> bool:
        """Determine pass/fail using the simple ``severity`` config field."""
        threshold = self._config.severity
        for cr in result.check_results:
            for finding in cr.findings:
                if finding.severity >= threshold:
                    return False
        return True

    @staticmethod
    def _evaluate_policy(result: ScanResult, policy: Policy) -> bool:
        """Convenience static wrapper around ``evaluate_policy``."""
        passed, _ = evaluate_policy(result, policy)
        return passed
