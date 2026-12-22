"""Local configuration sources and validated application settings."""

from enum import StrEnum
from io import StringIO
from pathlib import Path
from typing import Annotated, Self

from dotenv.parser import parse_stream
from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

from apimap.infrastructure.database.url import parse_database_url
from apimap.infrastructure.workspace import (
    WorkspacePaths,
    is_private,
    read_local_file,
    resolve_workspace,
)
from apimap.shared.exceptions import ConfigurationError

ENV_PREFIX = "APIMAP_"


class LogLevel(StrEnum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class DatabaseMode(StrEnum):
    MANAGED = "managed"
    EXTERNAL = "external"


class Settings(BaseSettings):
    """Validated non-secret settings and an optional masked external connection URL."""

    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX,
        frozen=True,
        hide_input_in_errors=True,
    )

    log_level: LogLevel = LogLevel.WARNING
    db_mode: DatabaseMode | None = None
    db_url: SecretStr | None = Field(default=None, repr=False)
    db_connect_timeout: Annotated[int, Field(ge=1, le=60)] = 5
    db_pool_size: Annotated[int, Field(ge=1, le=20)] = 5
    db_max_overflow: Annotated[int, Field(ge=0, le=20)] = 0
    db_start_timeout: Annotated[int, Field(ge=5, le=300)] = 60

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # load_settings merges validated source priorities before constructing the model.
        return (init_settings,)

    @field_validator("log_level", mode="before")
    @classmethod
    def normalize_log_level(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("db_url")
    @classmethod
    def validate_db_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            parse_database_url(value.get_secret_value())
        return value

    @model_validator(mode="after")
    def check_database_mode(self) -> Self:
        if self.db_mode == DatabaseMode.MANAGED and self.db_url is not None:
            raise ConfigurationError("Unset APIMAP_DB_URL when using managed mode.")
        return self

    @property
    def database_mode(self) -> DatabaseMode | None:
        if self.db_mode is None and self.db_url is not None:
            return DatabaseMode.EXTERNAL
        return self.db_mode


def configuration_directory() -> Path:
    """Locate the user's configuration directory without creating it."""
    return resolve_workspace().config


def load_settings(
    env_files: tuple[Path, ...] = (), *, overrides: dict[str, object] | None = None
) -> Settings:
    """Apply dotenv sources, then environment settings, then explicit overrides."""
    file_settings: dict[str, object] = {}
    for path in env_files:
        source = read_local_file(path)
        if source is None:
            continue
        values = parse_dotenv(source.text, path.name)
        if "APIMAP_DB_URL" in values and not is_private(source.info):
            raise ConfigurationError(
                f"Use owner-only permissions on {path.name} (chmod 600) to store APIMAP_DB_URL."
            )
        for field in Settings.model_fields:
            key = f"{ENV_PREFIX}{field.upper()}"
            if key in values:
                file_settings[field] = values[key]
    try:
        return Settings.model_validate(
            file_settings | EnvSettingsSource(Settings)() | (overrides or {})
        )
    except ValidationError as error:
        messages = {
            "log_level": f"Set APIMAP_LOG_LEVEL to one of {', '.join(LogLevel)}.",
            "db_mode": "Set APIMAP_DB_MODE to managed or external.",
            "db_connect_timeout": "Set APIMAP_DB_CONNECT_TIMEOUT to 1 to 60 whole seconds.",
            "db_start_timeout": "Set APIMAP_DB_START_TIMEOUT to an integer from 5 to 300 seconds.",
            "db_pool_size": "Set APIMAP_DB_POOL_SIZE to an integer from 1 to 20.",
            "db_max_overflow": "Set APIMAP_DB_MAX_OVERFLOW to an integer from 0 to 20.",
        }
        fields = error.errors(include_input=False, include_context=False)
        location = fields[0]["loc"]
        name = str(location[0]) if location else ""
        raise ConfigurationError(
            messages.get(name, "Check the APIMAP setting names and values.")
        ) from None


def load_workspace_settings(
    paths: WorkspacePaths, *, overrides: dict[str, object] | None = None
) -> Settings:
    return load_settings((paths.config_file, Path(".env")), overrides=overrides)


def parse_dotenv(source: str, filename: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for binding in parse_stream(StringIO(source)):
        if binding.error:
            raise ConfigurationError(
                f"Invalid dotenv syntax at line {binding.original.line} in {filename}. "
                "Use KEY=VALUE assignments."
            )
        if binding.key is not None and binding.value is not None:
            parsed[binding.key.upper()] = binding.value
    return parsed
