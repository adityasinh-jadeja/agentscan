"""Scan configuration loading and validation.

Supports loading from a YAML file (`.agentscan.yaml`) with environment-variable
interpolation via the ``${ENV_VAR}`` syntax.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, SecretStr

from agentscan.core.models import Severity, TargetType

# Regex that matches ${VAR_NAME} or ${VAR_NAME:-default}
_ENV_VAR_RE = re.compile(r"\$\{(?P<var>[A-Za-z_][A-Za-z0-9_]*)(?::-(?P<default>[^}]*))?\}")

# Default config file name searched for in the working directory.
DEFAULT_CONFIG_FILENAME = ".agentscan.yaml"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _interpolate_env(value: str) -> str:
    """Replace ``${VAR}`` and ``${VAR:-default}`` placeholders with env values.

    Args:
        value: The raw string potentially containing ``${…}`` placeholders.

    Returns:
        The string with all recognised placeholders expanded.

    Raises:
        ValueError: If a referenced environment variable is not set and no
            default is provided.
    """

    def _replace(match: re.Match[str]) -> str:
        var = match.group("var")
        default = match.group("default")
        env_value = os.environ.get(var)
        if env_value is not None:
            return env_value
        if default is not None:
            return default
        raise ValueError(
            f"Environment variable '${{{var}}}' is referenced in the config "
            f"but is not set and has no default value."
        )

    return _ENV_VAR_RE.sub(_replace, value)


def _deep_interpolate(obj: Any) -> Any:
    """Recursively walk a parsed YAML structure and interpolate strings."""
    if isinstance(obj, str):
        return _interpolate_env(obj)
    if isinstance(obj, dict):
        return {k: _deep_interpolate(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_deep_interpolate(item) for item in obj]
    return obj


# ---------------------------------------------------------------------------
# Config models
# ---------------------------------------------------------------------------

class TargetConfig(BaseModel):
    """Configuration for a single scan target."""

    model_config = {"arbitrary_types_allowed": True}

    name: str = Field(..., description="Human-readable name for this target.")
    type: TargetType = Field(..., description="Target type selector.")
    base_url: str = Field("", description="Base URL of the target API or server.")
    api_key: SecretStr | None = Field(
        None,
        description="API key / bearer token. Use ${ENV_VAR} in YAML.",
    )
    model: str | None = Field(
        None,
        description="Model identifier (e.g. 'gpt-4o').",
    )
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Additional HTTP headers to send with every request.",
    )
    timeout: float = Field(
        30.0,
        description="Request timeout in seconds.",
    )


class ChecksFilter(BaseModel):
    """Include / exclude patterns for selecting checks."""

    include: list[str] = Field(
        default_factory=lambda: ["*"],
        description="Glob patterns of checks to include.",
    )
    exclude: list[str] = Field(
        default_factory=list,
        description="Glob patterns of checks to exclude.",
    )


class ReportingConfig(BaseModel):
    """Reporting configuration section."""

    formats: list[str] = Field(
        default_factory=lambda: ["json"],
        description="Output formats to produce (json, sarif, html, markdown).",
    )
    output_dir: str = Field(
        "reports",
        description="Directory for generated reports.",
    )


class PayloadsConfig(BaseModel):
    """Payload loading configuration."""

    custom_dirs: list[str] = Field(
        default_factory=list,
        description="Extra directories containing custom payload YAML files.",
    )
    exclude: list[str] = Field(
        default_factory=list,
        description="Payload name patterns to exclude.",
    )


class ConcurrencyConfig(BaseModel):
    """Concurrency settings for the scan runner."""

    max_concurrent: int = Field(
        5,
        ge=1,
        description="Maximum number of checks to run concurrently.",
    )


class ScanConfig(BaseModel):
    """Top-level scan configuration."""

    targets: list[TargetConfig] = Field(
        default_factory=list,
        description="List of targets to scan.",
    )
    checks: ChecksFilter = Field(
        default_factory=ChecksFilter,
        description="Check selection filters.",
    )
    severity: Severity = Field(
        Severity.HIGH,
        description="Fail the scan on findings at or above this severity.",
    )
    reporting: ReportingConfig = Field(
        default_factory=ReportingConfig,
        description="Reporting settings.",
    )
    payloads: PayloadsConfig = Field(
        default_factory=PayloadsConfig,
        description="Payload loading settings.",
    )
    concurrency: ConcurrencyConfig = Field(
        default_factory=ConcurrencyConfig,
        description="Concurrency settings.",
    )
    policy: str | None = Field(
        None,
        description="Path to a policy YAML file.",
    )


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------

def load_config(path: Path | None = None) -> ScanConfig:
    """Load scan configuration from a YAML file.

    If *path* is ``None``, the loader searches the current working directory
    for a file named ``.agentscan.yaml``.  If that file does not exist either,
    a default ``ScanConfig`` is returned.

    Environment variable placeholders of the form ``${VAR}`` or
    ``${VAR:-default}`` are expanded before Pydantic validation.

    Args:
        path: Explicit path to the configuration file, or ``None``.

    Returns:
        A validated ``ScanConfig`` instance.

    Raises:
        FileNotFoundError: If an explicit *path* is given but does not exist.
        ValueError: If an environment variable placeholder cannot be resolved.
    """
    if path is None:
        candidate = Path.cwd() / DEFAULT_CONFIG_FILENAME
        if not candidate.exists():
            return ScanConfig()
        path = candidate
    else:
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {path}")

    raw_text = path.read_text(encoding="utf-8")
    raw_data = yaml.safe_load(raw_text)

    if raw_data is None:
        return ScanConfig()

    interpolated = _deep_interpolate(raw_data)
    return ScanConfig.model_validate(interpolated)
