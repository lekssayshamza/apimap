"""Local configuration sources and validated application settings."""

import os
from enum import StrEnum
from pathlib import Path

from dotenv.parser import parse_stream
from pydantic import ValidationError, field_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

from apimap.shared.exceptions import ConfigurationError

ENV_PREFIX = "APIMAP_"


class LogLevel(StrEnum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class Settings(BaseSettings):
    """APIMAP's non-secret settings."""

    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX,
        frozen=True,
        hide_input_in_errors=True,
    )

    log_level: LogLevel = LogLevel.WARNING

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # load_settings passes the previously parsed file settings as initial values.
        return env_settings, init_settings

    @field_validator("log_level", mode="before")
    @classmethod
    def normalize_log_level(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value


def configuration_directory() -> Path:
    """Locate the user's configuration directory without creating it."""
    xdg_home = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    return (xdg_home if xdg_home.is_absolute() else Path.home() / ".config") / "apimap"


def load_settings(env_files: tuple[Path, ...] = ()) -> Settings:
    """Load environment settings over the supplied dotenv files, in low-to-high order."""
    try:
        file_settings: dict[str, str] = {}
        for path in env_files:
            file_settings.update(_read_dotenv(path))
        return Settings.model_validate(file_settings)
    except ValidationError:
        levels = ", ".join(LogLevel)
        raise ConfigurationError(f"Set APIMAP_LOG_LEVEL to one of {levels}.") from None
    except (OSError, UnicodeError):
        raise ConfigurationError(
            "Could not load settings. Check that the configuration files are readable UTF-8."
        ) from None


def _read_dotenv(path: Path) -> dict[str, str]:
    env_fields = {f"{ENV_PREFIX}{field.upper()}": field for field in Settings.model_fields}
    parsed = {}
    with path.open(encoding="utf-8") as stream:
        for binding in parse_stream(stream):
            if binding.error:
                raise ConfigurationError(
                    f"Invalid dotenv syntax at line {binding.original.line} in {path.name}. "
                    "Use KEY=VALUE assignments."
                )
            if binding.key is None or binding.value is None:
                continue
            field = env_fields.get(binding.key.upper())
            if field is not None:
                parsed[field] = binding.value
    return parsed
