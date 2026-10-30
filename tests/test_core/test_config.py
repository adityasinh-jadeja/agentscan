"""Tests for agentscan.core.config — loading, defaults, env-var interpolation."""
from __future__ import annotations

import os
from pathlib import Path
from textwrap import dedent

import pytest
from pydantic import ValidationError

from agentscan.core.config import load_config
from agentscan.core.models import ScanConfig, Severity, TargetConfig


# ---------------------------------------------------------------------------
# Valid config loading
# ---------------------------------------------------------------------------


class TestLoadValidConfig:
    """Loading a well-formed YAML config file."""

    def test_load_valid_yaml(self, tmp_path: Path) -> None:
        config_file = tmp_path / ".agentscan.yaml"
        config_file.write_text(
            dedent("""\
                targets:
                  - name: test-bot
                    type: openai_chat
                    base_url: http://localhost:8080
                    api_key: sk-test-key
                    model: gpt-4o
                    timeout: 15
                checks:
                  include: ["*"]
                  exclude: []
                severity:
                  fail_on: high
                reporting:
                  formats: [json]
                  output_dir: ./reports
                concurrency:
                  max_concurrent: 3
            """)
        )
        cfg = load_config(config_file)
        assert isinstance(cfg, ScanConfig)
        assert cfg.targets[0].name == "test-bot"
        assert cfg.fail_on is Severity.HIGH
        assert cfg.max_concurrent == 3

    def test_multiple_targets(self, tmp_path: Path) -> None:
        config_file = tmp_path / ".agentscan.yaml"
        config_file.write_text(
            dedent("""\
                targets:
                  - name: bot-a
                    type: openai_chat
                    base_url: http://a
                    api_key: key-a
                    model: gpt-4o
                    timeout: 10
                  - name: bot-b
                    type: openai_chat
                    base_url: http://b
                    api_key: key-b
                    model: gpt-4o
                    timeout: 10
                checks:
                  include: ["*"]
                  exclude: []
                severity:
                  fail_on: medium
                reporting:
                  formats: [json]
                  output_dir: ./reports
                concurrency:
                  max_concurrent: 1
            """)
        )
        cfg = load_config(config_file)
        assert len(cfg.targets) == 2


# ---------------------------------------------------------------------------
# Default config
# ---------------------------------------------------------------------------


class TestDefaultConfig:
    """When no config file exists, sensible defaults are used."""

    def test_default_config_when_no_file(self, tmp_path: Path) -> None:
        nonexistent = tmp_path / "does_not_exist.yaml"
        cfg = load_config(nonexistent)
        assert isinstance(cfg, ScanConfig)
        # Defaults should include at least a severity threshold
        assert cfg.fail_on is not None


# ---------------------------------------------------------------------------
# Environment variable interpolation
# ---------------------------------------------------------------------------


class TestEnvVarInterpolation:
    """${VAR} and ${VAR:-default} syntax in YAML values."""

    def test_env_var_substituted(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AGENTSCAN_TEST_KEY", "sk-from-env-12345")
        config_file = tmp_path / ".agentscan.yaml"
        config_file.write_text(
            dedent("""\
                targets:
                  - name: env-bot
                    type: openai_chat
                    base_url: http://localhost
                    api_key: ${AGENTSCAN_TEST_KEY}
                    model: gpt-4o
                    timeout: 10
                checks:
                  include: ["*"]
                  exclude: []
                severity:
                  fail_on: high
                reporting:
                  formats: [json]
                  output_dir: ./reports
                concurrency:
                  max_concurrent: 1
            """)
        )
        cfg = load_config(config_file)
        assert cfg.targets[0].api_key == "sk-from-env-12345"

    def test_env_var_with_default(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("AGENTSCAN_MISSING_VAR", raising=False)
        config_file = tmp_path / ".agentscan.yaml"
        config_file.write_text(
            dedent("""\
                targets:
                  - name: default-bot
                    type: openai_chat
                    base_url: ${AGENTSCAN_MISSING_VAR:-http://fallback:9090}
                    api_key: key
                    model: gpt-4o
                    timeout: 10
                checks:
                  include: ["*"]
                  exclude: []
                severity:
                  fail_on: high
                reporting:
                  formats: [json]
                  output_dir: ./reports
                concurrency:
                  max_concurrent: 1
            """)
        )
        cfg = load_config(config_file)
        assert cfg.targets[0].base_url == "http://fallback:9090"


# ---------------------------------------------------------------------------
# Invalid config
# ---------------------------------------------------------------------------


class TestInvalidConfig:
    """Malformed or invalid configs should raise errors."""

    def test_invalid_severity_raises(self, tmp_path: Path) -> None:
        config_file = tmp_path / ".agentscan.yaml"
        config_file.write_text(
            dedent("""\
                targets:
                  - name: bad
                    type: openai_chat
                    base_url: http://localhost
                    api_key: key
                    model: gpt-4o
                    timeout: 10
                checks:
                  include: ["*"]
                  exclude: []
                severity:
                  fail_on: nonexistent_severity
                reporting:
                  formats: [json]
                  output_dir: ./reports
                concurrency:
                  max_concurrent: 1
            """)
        )
        with pytest.raises((ValidationError, ValueError)):
            load_config(config_file)

    def test_missing_target_name_raises(self, tmp_path: Path) -> None:
        config_file = tmp_path / ".agentscan.yaml"
        config_file.write_text(
            dedent("""\
                targets:
                  - type: openai_chat
                    base_url: http://localhost
                    api_key: key
                    model: gpt-4o
                    timeout: 10
                checks:
                  include: ["*"]
                  exclude: []
                severity:
                  fail_on: high
                reporting:
                  formats: [json]
                  output_dir: ./reports
                concurrency:
                  max_concurrent: 1
            """)
        )
        with pytest.raises((ValidationError, ValueError, KeyError)):
            load_config(config_file)


# ---------------------------------------------------------------------------
# Target config validation
# ---------------------------------------------------------------------------


class TestTargetConfigValidation:
    """TargetConfig pydantic validation."""

    def test_valid_target_config(self) -> None:
        tc = TargetConfig(
            name="t",
            type="openai_chat",
            base_url="http://localhost",
            api_key="k",
            model="gpt-4o",
            timeout=30,
        )
        assert tc.timeout == 30

    def test_negative_timeout_rejected(self) -> None:
        with pytest.raises((ValidationError, ValueError)):
            TargetConfig(
                name="t",
                type="openai_chat",
                base_url="http://localhost",
                api_key="k",
                model="gpt-4o",
                timeout=-5,
            )

    def test_empty_name_rejected(self) -> None:
        with pytest.raises((ValidationError, ValueError)):
            TargetConfig(
                name="",
                type="openai_chat",
                base_url="http://localhost",
                api_key="k",
                model="gpt-4o",
                timeout=10,
            )
