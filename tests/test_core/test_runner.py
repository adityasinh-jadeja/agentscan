"""Tests for agentscan.core.runner — scan orchestration."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from agentscan.checks.base import CheckMetadata
from agentscan.core.config import ConcurrencyConfig, ScanConfig
from agentscan.core.models import (
    CheckResult,
    CheckStatus,
    Finding,
    OWASPCategory,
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
    """Create a mock check that works with ``ScanRunner._run_check``.

    The mock exposes:
    * ``metadata`` — a real :class:`CheckMetadata` instance.
    * ``setup`` / ``teardown`` — no-op async mocks.
    * ``execute`` — returns *findings* (or a single default finding), or
      raises ``RuntimeError`` when *should_error* is ``True``.
    """
    check = MagicMock()
    check.metadata = CheckMetadata(name=name, severity_default=Severity.HIGH)

    check.inconclusive = False
    check.delivery_error = None
    check.setup = AsyncMock()
    check.teardown = AsyncMock()

    if should_error:
        check.execute = AsyncMock(side_effect=RuntimeError(f"{name} exploded"))
    else:
        check.execute = AsyncMock(
            return_value=findings
            if findings is not None
            else [
                Finding(
                    check_name=name,
                    title=f"{name} finding",
                    severity=Severity.MEDIUM,
                    owasp_category=OWASPCategory.LLM01,
                    target="test-target",
                )
            ]
        )
    return check


# ---------------------------------------------------------------------------
# _run_check tests
# ---------------------------------------------------------------------------


class TestRunCheckMethod:
    """Test ``ScanRunner._run_check`` directly."""

    @pytest.mark.asyncio
    async def test_successful_check_with_findings(self, mock_target: MagicMock) -> None:
        """A check that returns findings should produce FAILED status."""
        config = ScanConfig()
        runner = ScanRunner(config)
        check = _make_mock_check("test_check")

        result = await runner._run_check(check, mock_target)

        assert isinstance(result, CheckResult)
        assert result.check_name == "test_check"
        assert result.status == CheckStatus.FAILED
        assert len(result.findings) == 1
        assert result.duration_ms > 0
        check.setup.assert_awaited_once()
        check.execute.assert_awaited_once()
        check.teardown.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_successful_check_no_findings(self, mock_target: MagicMock) -> None:
        """A check that returns an empty list of findings should PASS."""
        config = ScanConfig()
        runner = ScanRunner(config)
        check = _make_mock_check("clean_check", findings=[])

        result = await runner._run_check(check, mock_target)

        assert result.status == CheckStatus.PASSED
        assert len(result.findings) == 0
        assert result.check_name == "clean_check"

    @pytest.mark.asyncio
    async def test_erroring_check_captured(self, mock_target: MagicMock) -> None:
        """An exception during execute should be captured as ERROR status."""
        config = ScanConfig()
        runner = ScanRunner(config)
        check = _make_mock_check("bad_check", should_error=True)

        result = await runner._run_check(check, mock_target)

        assert result.status == CheckStatus.ERROR
        assert result.error is not None
        assert "exploded" in result.error
        assert len(result.findings) == 0

    @pytest.mark.asyncio
    async def test_error_format_includes_exception_class(self, mock_target: MagicMock) -> None:
        """The error string should contain ``ExceptionType: message``."""
        config = ScanConfig()
        runner = ScanRunner(config)
        check = _make_mock_check("bad_check", should_error=True)

        result = await runner._run_check(check, mock_target)

        assert result.error is not None
        assert result.error.startswith("RuntimeError:")

    @pytest.mark.asyncio
    async def test_timing_recorded(self, mock_target: MagicMock) -> None:
        """``duration_ms`` must be a non-negative number."""
        config = ScanConfig()
        runner = ScanRunner(config)
        check = _make_mock_check("timed_check")

        result = await runner._run_check(check, mock_target)

        assert result.duration_ms >= 0

    @pytest.mark.asyncio
    async def test_setup_called_before_execute(self, mock_target: MagicMock) -> None:
        """``setup`` must be called before ``execute``."""
        call_order: list[str] = []

        config = ScanConfig()
        runner = ScanRunner(config)
        check = _make_mock_check("order_check", findings=[])

        async def record_setup(target):
            call_order.append("setup")

        async def record_execute(target):
            call_order.append("execute")
            return []

        async def record_teardown(target):
            call_order.append("teardown")

        check.setup = AsyncMock(side_effect=record_setup)
        check.execute = AsyncMock(side_effect=record_execute)
        check.teardown = AsyncMock(side_effect=record_teardown)

        await runner._run_check(check, mock_target)

        assert call_order == ["setup", "execute", "teardown"]

    @pytest.mark.asyncio
    async def test_teardown_not_called_on_error(self, mock_target: MagicMock) -> None:
        """When ``execute`` raises, ``teardown`` is NOT called (no try/finally)."""
        config = ScanConfig()
        runner = ScanRunner(config)
        check = _make_mock_check("error_check", should_error=True)

        await runner._run_check(check, mock_target)

        # The source code catches the exception and returns immediately,
        # so teardown is never called on error.
        check.teardown.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_multiple_findings_returned(self, mock_target: MagicMock) -> None:
        """A check returning multiple findings should propagate them all."""
        findings = [
            Finding(
                check_name="multi_check",
                title=f"Finding {i}",
                severity=Severity.LOW,
                owasp_category=OWASPCategory.LLM01,
                target="test-target",
            )
            for i in range(3)
        ]
        config = ScanConfig()
        runner = ScanRunner(config)
        check = _make_mock_check("multi_check", findings=findings)

        result = await runner._run_check(check, mock_target)

        assert result.status == CheckStatus.FAILED
        assert len(result.findings) == 3

    @pytest.mark.asyncio
    async def test_check_name_from_metadata(self, mock_target: MagicMock) -> None:
        """``CheckResult.check_name`` should come from ``check.metadata.name``."""
        config = ScanConfig()
        runner = ScanRunner(config)
        check = _make_mock_check("metadata_name_test", findings=[])

        result = await runner._run_check(check, mock_target)

        assert result.check_name == "metadata_name_test"


# ---------------------------------------------------------------------------
# _resolve_checks tests
# ---------------------------------------------------------------------------


class TestResolveChecks:
    """Test ``ScanRunner._resolve_checks`` with a mocked registry."""

    def test_include_all(self) -> None:
        """``["*"]`` include pattern should select every check."""
        config = ScanConfig()
        runner = ScanRunner(config)

        mock_checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("data_exfil"),
            _make_mock_check("mcp_poisoning"),
        ]

        with patch("agentscan.checks.get_all_checks", return_value=mock_checks):
            selected = runner._resolve_checks(include=["*"], exclude=[])

        assert len(selected) == 3

    def test_include_pattern(self) -> None:
        """Only checks matching the include glob should be returned."""
        config = ScanConfig()
        runner = ScanRunner(config)

        mock_checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("data_exfil"),
            _make_mock_check("mcp_poisoning"),
        ]

        with patch("agentscan.checks.get_all_checks", return_value=mock_checks):
            selected = runner._resolve_checks(include=["prompt_*"], exclude=[])

        assert len(selected) == 1
        assert selected[0].metadata.name == "prompt_injection"

    def test_exclude_pattern(self) -> None:
        """Checks matching the exclude glob should be removed."""
        config = ScanConfig()
        runner = ScanRunner(config)

        mock_checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("data_exfil"),
            _make_mock_check("mcp_poisoning"),
        ]

        with patch("agentscan.checks.get_all_checks", return_value=mock_checks):
            selected = runner._resolve_checks(include=["*"], exclude=["mcp_*"])

        assert len(selected) == 2
        names = {c.metadata.name for c in selected}
        assert "mcp_poisoning" not in names

    def test_include_and_exclude_combined(self) -> None:
        """Include narrows first, then exclude removes from that set."""
        config = ScanConfig()
        runner = ScanRunner(config)

        mock_checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("prompt_leak"),
            _make_mock_check("data_exfil"),
        ]

        with patch("agentscan.checks.get_all_checks", return_value=mock_checks):
            selected = runner._resolve_checks(include=["prompt_*"], exclude=["*_leak"])

        assert len(selected) == 1
        assert selected[0].metadata.name == "prompt_injection"

    def test_no_checks_match(self) -> None:
        """When no checks match the include pattern, the result is empty."""
        config = ScanConfig()
        runner = ScanRunner(config)

        mock_checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("data_exfil"),
        ]

        with patch("agentscan.checks.get_all_checks", return_value=mock_checks):
            selected = runner._resolve_checks(include=["nonexistent_*"], exclude=[])

        assert len(selected) == 0

    def test_all_excluded(self) -> None:
        """When everything is excluded, the result is empty."""
        config = ScanConfig()
        runner = ScanRunner(config)

        mock_checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("data_exfil"),
        ]

        with patch("agentscan.checks.get_all_checks", return_value=mock_checks):
            selected = runner._resolve_checks(include=["*"], exclude=["*"])

        assert len(selected) == 0

    def test_multiple_include_patterns(self) -> None:
        """Multiple include patterns should be OR-ed together."""
        config = ScanConfig()
        runner = ScanRunner(config)

        mock_checks = [
            _make_mock_check("prompt_injection"),
            _make_mock_check("data_exfil"),
            _make_mock_check("mcp_poisoning"),
        ]

        with patch("agentscan.checks.get_all_checks", return_value=mock_checks):
            selected = runner._resolve_checks(include=["prompt_*", "mcp_*"], exclude=[])

        assert len(selected) == 2
        names = {c.metadata.name for c in selected}
        assert names == {"prompt_injection", "mcp_poisoning"}


# ---------------------------------------------------------------------------
# Concurrency tests
# ---------------------------------------------------------------------------


class TestScanRunnerConcurrency:
    """Test that the semaphore in ``_run_check_guarded`` limits concurrency."""

    @pytest.mark.asyncio
    async def test_semaphore_limits_concurrency(self) -> None:
        """No more than ``max_concurrent`` checks should run at the same time."""
        config = ScanConfig(concurrency=ConcurrencyConfig(max_concurrent=2))
        runner = ScanRunner(config)

        active = 0
        max_active = 0
        lock = asyncio.Lock()

        async def slow_execute(target):
            nonlocal active, max_active
            async with lock:
                active += 1
                max_active = max(max_active, active)
            await asyncio.sleep(0.05)
            async with lock:
                active -= 1
            return []

        mock_target = MagicMock()
        mock_target.__aenter__ = AsyncMock(return_value=mock_target)
        mock_target.__aexit__ = AsyncMock(return_value=False)

        # Progress mock — advance must be a plain callable.
        progress = MagicMock()
        progress.advance = MagicMock()
        task_id = 0

        checks = []
        for i in range(6):
            c = _make_mock_check(f"check_{i}", findings=[])
            c.execute = AsyncMock(side_effect=slow_execute)
            checks.append(c)

        tasks = [runner._run_check_guarded(c, mock_target, progress, task_id) for c in checks]
        results = await asyncio.gather(*tasks)

        assert max_active <= 2
        assert len(results) == 6
        # Every check should have triggered a progress.advance call.
        assert progress.advance.call_count == 6

    @pytest.mark.asyncio
    async def test_default_concurrency_is_five(self) -> None:
        """The default ``ScanConfig`` should allow up to 5 concurrent checks."""
        config = ScanConfig()
        runner = ScanRunner(config)

        # Verify the semaphore was initialised with the default value.
        assert runner._semaphore._value == 5


# ---------------------------------------------------------------------------
# ScanRunner constructor tests
# ---------------------------------------------------------------------------


class TestScanRunnerInit:
    """Test ``ScanRunner.__init__``."""

    def test_stores_config(self) -> None:
        config = ScanConfig()
        runner = ScanRunner(config)
        assert runner._config is config

    def test_custom_concurrency(self) -> None:
        config = ScanConfig(concurrency=ConcurrencyConfig(max_concurrent=10))
        runner = ScanRunner(config)
        assert runner._semaphore._value == 10
