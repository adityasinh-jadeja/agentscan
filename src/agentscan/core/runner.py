"""Async scan orchestrator.

The ``ScanRunner`` is responsible for resolving which checks to run, executing
them concurrently against a target, collecting results, evaluating policies,
and producing a ``ScanResult``.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime
from fnmatch import fnmatch
from pathlib import Path
from typing import TYPE_CHECKING

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from agentscan.core.models import (
    CheckResult,
    CheckStatus,
    ScanResult,
    TargetType,
)
from agentscan.core.policy import evaluate_policy, load_policy


if TYPE_CHECKING:
    from agentscan.checks.base import BaseCheck
    from agentscan.core.config import ScanConfig, TargetConfig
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
        # Loaded up front so a wrong path fails before any request is sent.
        self._policy = load_policy(Path(config.policy)) if config.policy else None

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

        Raises:
            ValueError: If no check applies to the target.
        """
        from agentscan.targets import build_target  # deferred to avoid circular imports

        started_at = datetime.now(UTC)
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

        if not compatible:
            raise ValueError(
                f"No selected check can run against '{target_config.name}' "
                f"(type {target_config.type.value})."
            )

        check_results: list[CheckResult] = []

        async with target:
            with Progress(
                SpinnerColumn(),
                TextColumn("[bold]{task.description}"),
                TimeElapsedColumn(),
                console=Console(stderr=True),  # stdout is reserved for the report
            ) as progress:
                task_id = progress.add_task(
                    f"Scanning {target_config.name}...",
                    total=len(compatible),
                )

                tasks = [
                    self._run_check_guarded(chk, target, progress, task_id) for chk in compatible
                ]
                results = await asyncio.gather(*tasks)
                check_results.extend(results)

        elapsed_ms = (time.perf_counter() - t0) * 1000
        completed_at = datetime.now(UTC)

        scan_result = ScanResult(
            target_name=target_config.name,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=elapsed_ms,
            check_results=check_results,
        )

        scan_result.passed = self.evaluate(scan_result)
        return scan_result

    def evaluate(self, result: ScanResult) -> bool:
        """Decide whether *result* passes the policy or severity threshold.

        A check that errored never passes: the target was not actually tested.
        """
        if any(cr.status is CheckStatus.ERROR for cr in result.check_results):
            return False
        if self._policy is not None:
            return evaluate_policy(result, self._policy)[0]
        return self._evaluate_simple_threshold(result)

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
            if check.inconclusive:
                status = CheckStatus.ERROR
            else:
                status = CheckStatus.FAILED if findings else CheckStatus.PASSED
            return CheckResult(
                check_name=check.metadata.name,
                status=status,
                findings=findings,
                duration_ms=elapsed,
                error=check.delivery_error,
            )
        except Exception as exc:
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
                check.payloads_config = self._config.payloads
                lock = Path(self._config.lockfile)
                check.lockfile = lock if lock.is_file() else None
                check.mcp_peers = tuple(
                    t for t in self._config.targets if t.type is TargetType.MCP_SERVER
                )
                selected.append(check)
        return selected

    def _evaluate_simple_threshold(self, result: ScanResult) -> bool:
        """Determine pass/fail using the simple ``severity`` config field."""
        threshold = self._config.severity
        for cr in result.check_results:
            for finding in cr.findings:
                if finding.severity >= threshold:
                    return False
        return True
