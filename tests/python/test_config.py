"""Tests for application configuration."""

import pytest

from uncompile.config import (
    AIConfig,
    AnalysisConfig,
    AppConfig,
    RuntimeConfig,
    SecurityConfig,
    load_config,
)


def test_analysis_config_has_defaults() -> None:
    config = AnalysisConfig()

    assert config is not None


def test_runtime_config_has_defaults() -> None:
    config = RuntimeConfig()

    assert config is not None


def test_security_config_has_defaults() -> None:
    config = SecurityConfig()

    assert config is not None


def test_ai_config_has_defaults() -> None:
    config = AIConfig()

    assert config is not None


def test_app_config_creates_nested_configuration() -> None:
    config = AppConfig()

    assert config.analysis is not None
    assert config.runtime is not None
    assert config.security is not None
    assert config.ai is not None


def test_load_config_returns_app_config() -> None:
    config = load_config()

    assert isinstance(config, AppConfig)


def test_environment_can_override_runtime_log_level(monkeypatch) -> None:
    monkeypatch.setenv("UNCOMPILE_RUNTIME__LOG_LEVEL", "DEBUG")

    config = load_config()

    assert config.runtime.log_level.upper() == "DEBUG"


def test_environment_can_override_analysis_max_input_size(monkeypatch) -> None:
    monkeypatch.setenv("UNCOMPILE_ANALYSIS__MAX_INPUT_SIZE", "1048576")

    config = load_config()

    assert config.analysis.max_input_size == 1048576


def test_rejects_non_positive_input_limit() -> None:
    with pytest.raises(ValueError):
        AnalysisConfig(max_input_size=0)


def test_rejects_negative_runtime_timeout() -> None:
    with pytest.raises(ValueError):
        RuntimeConfig(timeout_seconds=-1)


def test_rejects_invalid_security_configuration() -> None:
    with pytest.raises(ValueError):
        SecurityConfig(max_archive_entries=0)


def test_configuration_can_be_serialized() -> None:
    config = AppConfig()

    if hasattr(config, "model_dump"):
        result = config.model_dump()
    else:
        result = config.dict()

    assert isinstance(result, dict)
    assert "analysis" in result
    assert "runtime" in result
    assert "security" in result
    assert "ai" in result
