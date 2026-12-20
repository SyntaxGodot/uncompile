"""Centralized configuration for the uncompile application."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class AnalysisConfig(BaseSettings):
    """Configuration for binary analysis operations."""

    model_config = SettingsConfigDict(
        env_prefix="UNCOMPILE_ANALYSIS_",
        extra="ignore",
    )

    max_binary_size_mb: int = Field(default=512, ge=1, le=16384)
    max_string_results: int = Field(default=100_000, ge=1)
    min_string_length: int = Field(default=4, ge=1)
    max_string_length: int = Field(default=4096, ge=1)
    max_functions: int = Field(default=250_000, ge=1)
    max_symbols: int = Field(default=500_000, ge=1)
    timeout_seconds: int = Field(default=300, ge=1, le=86400)
    workers: int = Field(default=4, ge=1, le=128)

    @field_validator("max_string_length")
    @classmethod
    def validate_string_length(
        cls,
        value: int,
        info: object,
    ) -> int:
        minimum = getattr(info, "data", {}).get("min_string_length", 1)

        if value < minimum:
            raise ValueError(
                "max_string_length must be greater than or equal to "
                "min_string_length"
            )

        return value


class RuntimeConfig(BaseSettings):
    """Runtime and output configuration."""

    model_config = SettingsConfigDict(
        env_prefix="UNCOMPILE_",
        extra="ignore",
    )

    output_directory: Path = Field(default=Path("uncompile_output"))
    cache_directory: Path | None = None
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    json_output: bool = False
    keep_temporary_files: bool = False

    @field_validator("output_directory", "cache_directory")
    @classmethod
    def normalize_path(cls, value: Path | None) -> Path | None:
        if value is None:
            return None

        return value.expanduser()


class SecurityConfig(BaseSettings):
    """Security restrictions for analysis and execution."""

    model_config = SettingsConfigDict(
        env_prefix="UNCOMPILE_SECURITY_",
        extra="ignore",
    )

    allow_binary_execution: bool = False
    allow_network_access: bool = False
    allow_filesystem_writes: bool = False
    require_explicit_authorization: bool = True
    subprocess_timeout_seconds: int = Field(default=30, ge=1, le=3600)
    max_memory_mb: int = Field(default=2048, ge=128, le=65536)


class AIConfig(BaseSettings):
    """Configuration for optional AI providers."""

    model_config = SettingsConfigDict(
        env_prefix="UNCOMPILE_AI_",
        extra="ignore",
    )

    provider: Literal["none", "openai", "anthropic", "ollama"] = "none"
    model: str | None = None
    api_key: str | None = None
    base_url: str | None = None
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: int = Field(default=8192, ge=1, le=200_000)
    request_timeout_seconds: int = Field(default=120, ge=1, le=3600)


class AppConfig:
    """Aggregated application configuration."""

    def __init__(self) -> None:
        self.analysis = AnalysisConfig()
        self.runtime = RuntimeConfig()
        self.security = SecurityConfig()
        self.ai = AIConfig()

    def ensure_directories(self) -> None:
        """Create configured output and cache directories."""
        self.runtime.output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        if self.runtime.cache_directory is not None:
            self.runtime.cache_directory.mkdir(
                parents=True,
                exist_ok=True,
            )


def load_config() -> AppConfig:
    """Load all application settings from defaults and environment."""
    return AppConfig()


__all__ = [
    "AnalysisConfig",
    "RuntimeConfig",
    "SecurityConfig",
    "AIConfig",
    "AppConfig",
    "load_config",
]
