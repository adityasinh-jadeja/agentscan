"""Abstract base class for report generators."""

from __future__ import annotations

import abc
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from pathlib import Path

    from agentscan.core.models import ScanResult


class BaseReporter(abc.ABC):
    """Base class for all report generators.

    Subclasses must implement :meth:`generate` which writes the scan result
    to a file in the chosen format.
    """

    @abc.abstractmethod
    async def generate(self, result: ScanResult, output: Path) -> Path:
        """Generate a report and write it to *output*.

        Args:
            result: The completed scan result to report on.
            output: Path to write the report to.

        Returns:
            The path to the written report file.
        """
