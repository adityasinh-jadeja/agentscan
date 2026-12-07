"""AgentScan — an open-source security scanner for LLM and MCP-based applications."""

from __future__ import annotations

from agentscan.core.config import ScanConfig
from agentscan.core.models import (
    Finding,
    ScanResult,
    Severity,
)


__version__ = "0.1.0"

__all__ = [
    "Finding",
    "ScanConfig",
    "ScanResult",
    "Severity",
    "__version__",
]
