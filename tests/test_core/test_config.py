"""Tests for agentscan.core.config — loading, defaults, env-var interpolation."""

from __future__ import annotations

from textwrap import dedent
from typing import TYPE_CHECKING

import pytest
from pydantic import ValidationError

from agentscan.core.config import ScanConfig, TargetConfig, load_config
from agentscan.core.models import Severity, TargetType


if TYPE_CHECKING:
    from pathlib import Path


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
                model: gpt-4o
                timeout: 15
            checks:
              include: ["*"]
              exclude: []
            severity: high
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
        assert cfg.severity is Severity.HIGH
        assert cfg.concurrency.max_concurrent == 3

    def test_multiple_targets(self, tmp_path: Path) -> None:
        config_file = tmp_path / ".agentscan.yaml"
        config_file.write_text(
            dedent("""\
            targets:
              - name: bot-a
                type: openai_chat
                base_url: http://a
                model: gpt-4o
              - name: bot-b
                type: openai_chat
                base_url: http://b
                model: gpt-4o
        """)
        )
        cfg = load_config(config_file)
        assert len(cfg.targets) == 2


class TestDefaultConfig:
    """When no config file exists, sensible defaults are used."""

    def test_default_config_when_no_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)  # no .agentscan.yaml here
        cfg = load_config(None)
        assert isinstance(cfg, ScanConfig)
        assert cfg.severity is Severity.HIGH  # default


class TestEnvVarInterpolation:
    """${'VAR'} and ${'VAR:-default'} syntax in YAML values."""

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
        """)
        )
        cfg = load_config(config_file)
        # api_key is a SecretStr
        assert cfg.targets[0].api_key is not None
        assert cfg.targets[0].api_key.get_secret_value() == "sk-from-env-12345"

    def test_env_var_with_default(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("AGENTSCAN_MISSING_VAR", raising=False)
        config_file = tmp_path / ".agentscan.yaml"
        config_file.write_text(
            dedent("""\
            targets:
              - name: default-bot
                type: openai_chat
                base_url: ${AGENTSCAN_MISSING_VAR:-http://fallback:9090}
                model: gpt-4o
        """)
        )
        cfg = load_config(config_file)
        assert cfg.targets[0].base_url == "http://fallback:9090"


class TestInvalidConfig:
    """Malformed or invalid configs should raise errors."""

    def test_invalid_severity_raises(self, tmp_path: Path) -> None:
        config_file = tmp_path / ".agentscan.yaml"
        config_file.write_text(
            dedent("""\
            severity: nonexistent_severity
        """)
        )
        with pytest.raises((ValidationError, ValueError)):
            load_config(config_file)

    def test_explicit_missing_file_raises(self, tmp_path: Path) -> None:
        nonexistent = tmp_path / "does_not_exist.yaml"
        with pytest.raises(FileNotFoundError):
            load_config(nonexistent)


class TestTargetConfigValidation:
    """TargetConfig pydantic validation."""

    def test_valid_target_config(self) -> None:
        tc = TargetConfig(
            name="t",
            type=TargetType.OPENAI_CHAT,
            base_url="http://localhost",
            model="gpt-4o",
            timeout=30,
        )
        assert tc.timeout == 30

    def test_default_timeout(self) -> None:
        tc = TargetConfig(
            name="t",
            type=TargetType.OPENAI_CHAT,
            base_url="http://localhost",
        )
        assert tc.timeout == 30.0
