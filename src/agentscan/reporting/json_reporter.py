"""JSON report generator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from agentscan.reporting.base import BaseReporter


if TYPE_CHECKING:
    from agentscan.core.models import ScanResult


class JSONReporter(BaseReporter):
    """Export a :class:`ScanResult` as pretty-printed JSON."""

    async def generate(self, result: ScanResult, output: Path) -> Path:
        output = Path(output)
        output.parent.mkdir(parents=True, exist_ok=True)
        data = result.model_dump(mode="json")
        output.write_text(
            json.dumps(data, indent=2, default=str, ensure_ascii=False),
            encoding="utf-8",
        )
        return output
