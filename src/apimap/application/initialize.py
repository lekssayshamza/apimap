"""Prepare and verify a repeatable APIMAP workspace initialization."""

from asyncio import run
from dataclasses import dataclass

from pydantic import SecretStr

from apimap.application.database import DatabaseTarget, configured_database, inspect_target
from apimap.infrastructure.configuration import (
    DatabaseMode,
    Settings,
    load_workspace_settings,
    parse_dotenv,
)
from apimap.infrastructure.credential_crypto import create_key, read_key
from apimap.infrastructure.database.auth_repository import encrypted_credentials_exist
from apimap.infrastructure.database.managed import Compose, prepare_managed
from apimap.infrastructure.database.migration import DatabaseStatus
from apimap.infrastructure.installation import require_supported_python
from apimap.infrastructure.workspace import (
    LocalFile,
    WorkspacePaths,
    initialize_directories,
    is_private,
    lock_configuration,
    read_local_file,
    resolve_workspace,
    write_private_file,
)
from apimap.shared.exceptions import ConfigurationError


@dataclass(frozen=True)
class Initialization:
    workspace: WorkspacePaths
    target: DatabaseTarget
    status: DatabaseStatus


def initialization_settings(mode: DatabaseMode | None) -> Settings:
    require_supported_python()
    return load_workspace_settings(
        resolve_workspace(), overrides={"db_mode": mode} if mode else None
    )


def _dotenv_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _save_configuration(
    paths: WorkspacePaths,
    mode: DatabaseMode,
    entered_url: SecretStr | None,
    previous: LocalFile | None,
    saved: dict[str, str],
) -> None:
    text = previous.text if previous is not None else ""
    stored_mode = saved.get("APIMAP_DB_MODE")

    additions = []
    if stored_mode is None:
        additions.append(f"APIMAP_DB_MODE={mode}\n")
    if entered_url is not None:
        stored_url = saved.get("APIMAP_DB_URL")
        if stored_url is not None and stored_url != entered_url.get_secret_value():
            raise ConfigurationError(
                "config.env already has a database URL. Update it explicitly before rerunning init."
            )
        if stored_url is None:
            additions.append(f"APIMAP_DB_URL={_dotenv_quote(entered_url.get_secret_value())}\n")
    if additions or (previous is not None and not is_private(previous.info)):
        separator = "\n" if additions and text and not text.endswith("\n") else ""
        write_private_file(
            paths.config_file, text + separator + "".join(additions), previous=previous
        )


def initialize(
    mode: DatabaseMode, *, entered_url: SecretStr | None = None, port: int | None = None
) -> Initialization:
    paths = resolve_workspace()
    overrides: dict[str, object] = {"db_mode": mode}
    if entered_url is not None:
        overrides["db_url"] = entered_url
    settings = load_workspace_settings(paths, overrides=overrides)
    if mode == DatabaseMode.EXTERNAL:
        configured_database(paths, settings)
        if port is not None:
            raise ConfigurationError("--port applies to new managed deployments only.")
    elif port is not None and not 1024 <= port <= 65535:
        raise ConfigurationError("Choose a managed port between 1024 and 65535.")

    with initialize_directories(paths):
        previous = read_local_file(paths.config_file)
        saved = parse_dotenv(previous.text if previous else "", "config.env")
        stored_mode = saved.get("APIMAP_DB_MODE")
        if stored_mode is not None and stored_mode != mode:
            raise ConfigurationError(
                "This workspace already has a different database mode. Use a separate workspace."
            )
        if mode == DatabaseMode.MANAGED:
            if stored_mode == DatabaseMode.MANAGED and read_local_file(paths.managed_file) is None:
                raise ConfigurationError(
                    "Managed db.env is missing. Restore the original file for this workspace."
                )
            prepare_managed(paths, port)
        _save_configuration(paths, mode, entered_url, previous, saved)
        settings = load_workspace_settings(paths, overrides=overrides)
        target = configured_database(paths, settings)

    if target.deployment is not None:
        Compose().start(paths, target.deployment, settings.db_start_timeout)
    status = inspect_target(target)
    if status.migration is not None:
        with lock_configuration(paths):
            if read_key(paths) is None:
                if run(encrypted_credentials_exist(target.options)):
                    raise ConfigurationError(
                        "The credential key is missing and encrypted credentials exist. "
                        "Restore the original key or those credentials cannot be recovered."
                    )
                create_key(paths)
    return Initialization(paths, target, status)
