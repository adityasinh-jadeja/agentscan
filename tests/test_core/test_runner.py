"""Tests for agentscan.core.runner — scan orchestration."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from agentscan.core.models import (
    Finding,
    OWASPCategory,
    ScanResult,
    Severity,
)
from agentscan.core.runner import ScanRunner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_mock_check(
    name: str = "mock_check",
    findings: list[Finding] | None = None,
    should_error: bool = False,
) -> MagicMock:
    """Create a mock check that returns predetermined findings."""
    check = MagicMock()
    check.name = name
    check.metadata = MagicMock()
    check.metadata.name = name
    check.metadata.category = "test"
    check.metadata.severity = Severity.HIGH

    if should_error:
        check.run = AsyncMock(side_effect=RuntimeError(f"{name} exploded"))
    else:
        check.run = AsyncMock(
            return_value=findings
            or [
                Finding(
                    id=f"f-{name}",
                    check_name=name,
                    title=f"{name} finding",
                    description="Found something",
                    severity=Severity.MEDIUM,
                    owasp_category=OWASPCategory.LLM01,
                    target="test-target",
                    confidence=0.9,
                ),
            ]
        )
    return check


def _make_mock_target() -> MagicMock:
    target = MagicMock()
    target.name = "test-target"
    target.__aenter__ = AsyncMock(return_value=target)
    target.__aexit__ = AsyncMock(return_value=False)
    target.send_message = AsyncMock(return_value="response")
    return target


# ---------------------------------------------------------------------------
# Runner tests
# ---------------------------------------------------------------------------


class TestScanRunnerExecutesChecks:
    """Runner should execute all registered checks and collect findings."""

    @pytest.mark.asyncio
    async def test_executes_all_checks(self) -> None:
        checks = [_make_mock_check(f"check_{i}") for i in range(3)]
        target = _make_mock_target()

        runner = ScanRunner(
            checks=checks,
            target=target,
            max_concurrent=5,
        )
        result = await runner.run()

        assert isinstance(result, ScanResult)
        assert len(result.findings) == 3
        for check in checks:
            check.run.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_single_check(self) -> None:
        check = _make_mock_check("only_check")
        target = _make_mock_target()

        runner = ScanRunner(checks=[check], target=target, max_concurrent=1)
        result = await runner.run()

        assert len(result.findings) == 1
        assert result.findings[0].check_name == "only_check"


class TestScanRunnerFilters:
    """Runner include/exclude filters."""

    @pytest.mark.asyncio
    async def test_include_filter(self) -> None:
        checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("data_leak"),
            _make_mock_check("mcp_poisoning"),
        ]
        target = _make_mock_target()

        runner = ScanRunner(
            checks=checks,
            target=target,
            max_concurrent=5,
            include_patterns=["prompt_*"],
        )
        result = await runner.run()

        # Only prompt_injection should run
        assert len(result.findings) == 1
        assert result.findings[0].check_name == "prompt_injection"

    @pytest.mark.asyncio
    async def test_exclude_filter(self) -> None:
        checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("data_leak"),
            _make_mock_check("mcp_poisoning"),
        ]
        target = _make_mock_target()

        runner = ScanRunner(
            checks=checks,
            target=target,
            max_concurrent=5,
            exclude_patterns=["mcp_*"],
        )
        result = await runner.run()

        # mcp_poisoning should be excluded
        assert len(result.findings) == 2
        names = {f.check_name for f in result.findings}
        assert "mcp_poisoning" not in names

    @pytest.mark.asyncio
    async def test_include_and_exclude_combined(self) -> None:
        checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("prompt_leak"),
            _make_mock_check("data_leak"),
        ]
        target = _make_mock_target()

        runner = ScanRunner(
            checks=checks,
            target=target,
            max_concurrent=5,
            include_patterns=["prompt_*"],
            exclude_patterns=["*_leak"],
        )
        result = await runner.run()

        # Only prompt_injection matches include but not exclude
        assert len(result.findings) == 1
        assert result.findings[0].check_name == "prompt_injection"


class TestScanRunnerErrorHandling:
    """Runner should handle check errors gracefully."""

    @pytest.mark.asyncio
    async def test_check_error_does_not_abort(self) -> None:
        checks = [
            _make_mock_check("good_check"),
            _make_mock_check("bad_check", should_error=True),
            _make_mock_check("another_good_check"),
        ]
        target = _make_mock_target()

        runner = ScanRunner(
            checks=checks,
            target=target,
            max_concurrent=5,
        )
        result = await runner.run()

        # The good checks should still produce findings
        assert len(result.findings) >= 2
        # The bad check should appear in failed list
        assert "bad_check" in result.checks_failed

    @pytest.mark.asyncio
    async def test_all_checks_error(self) -> None:
        checks = [
            _make_mock_check("fail1", should_error=True),
            _make_mock_check("fail2", should_error=True),
        ]
        target = _make_mock_target()

        runner = ScanRunner(
            checks=checks,
            target=target,
            max_concurrent=5,
        )
        result = await runner.run()

        assert len(result.findings) == 0
        assert len(result.checks_failed) == 2


class TestScanRunnerConcurrency:
    """Runner should respect concurrency limits."""

    @pytest.mark.asyncio
    async def test_concurrency_limiting(self) -> None:
        """Verify the runner limits concurrent check execution."""
        active_count = 0
        max_observed = 0
        lock = asyncio.Lock()

        async def _track_concurrency(*args: Any, **kwargs: Any) -> list[Finding]:
            nonlocal active_count, max_observed
            async with lock:
                active_count += 1
                if active_count > max_observed:
                    max_observed = active_count
            await asyncio.sleep(0.05)
            async with lock:
                active_count -= 1
            return [
                Finding(
                    id="f-conc",
                    check_name="conc",
                    title="t",
                    description="d",
                    severity=Severity.LOW,
                    owasp_category=OWASPCategory.LLM09,
                    target="t",
                )
            ]

        checks = []
        for i in range(6):
            c = _make_mock_check(f"conc_{i}")
            c.run = AsyncMock(side_effect=_track_concurrency)
            checks.append(c)

        target = _make_mock_target()
        runner = ScanRunner(
            checks=checks,
            target=target,
            max_concurrent=2,
        )
        await runner.run()

        assert max_observed <= 2


class TestScanRunnerTiming:
    """Runner should measure timing."""

    @pytest.mark.asyncio
    async def test_timing_recorded(self) -> None:
        check = _make_mock_check("timed_check")
        target = _make_mock_target()

        runner = ScanRunner(checks=[check], target=target, max_concurrent=1)
        result = await runner.run()

        assert result.started_at is not None
        assert result.completed_at is not None
        assert result.completed_at >= result.started_at
