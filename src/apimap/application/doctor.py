"""Read-only local diagnostics, independent of terminal presentation."""

import os
import platform
import stat
from asyncio import run
from dataclasses import dataclass
from enum import StrEnum
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from apimap.application.database import configured_database, inspect_target
from apimap.infrastructure.configuration import DatabaseMode, LogLevel, Settings, load_settings
from apimap.infrastructure.credential_crypto import read_key
from apimap.infrastructure.database.auth_repository import encrypted_credentials_exist
from apimap.infrastructure.database.managed import Compose
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.infrastructure.installation import installed_distribution, python_requirement
from apimap.infrastructure.workspace import WorkspacePaths, is_private, resolve_workspace
from apimap.shared.exceptions import ApimapError, ConfigurationError, DependencyError, ExitCode


class CheckStatus(StrEnum):
    OK = "OK"
    INFO = "Info"
    ERROR = "Error"


@dataclass(frozen=True)
class Diagnostic:
    name: str
    detail: str
    status: CheckStatus = CheckStatus.OK
    exit_code: ExitCode = ExitCode.SUCCESS


@dataclass(frozen=True)
class DoctorReport:
    checks: tuple[Diagnostic, ...]
    log_level: LogLevel

    @property
    def exit_code(self) -> ExitCode:
        return next(
            (check.exit_code for check in self.checks if check.exit_code != ExitCode.SUCCESS),
            ExitCode.SUCCESS,
        )


def _installation_checks() -> tuple[Diagnostic, Diagnostic]:
    runtime = platform.python_version()
    try:
        package = installed_distribution()
    except DependencyError as error:
        return (
            Diagnostic("APIMAP package", str(error), CheckStatus.ERROR, error.exit_code),
            Diagnostic("Python", f"{runtime}. Supported range unavailable.", CheckStatus.INFO),
        )

    package_check = Diagnostic("APIMAP package", package.version)
    try:
        runtime, requires_python, supported = python_requirement(package)
    except DependencyError as error:
        return package_check, Diagnostic(
            "Python",
            f"{runtime}. {error}",
            CheckStatus.ERROR,
            ExitCode.MISSING_DEPENDENCY,
        )

    if supported:
        return package_check, Diagnostic("Python", f"{runtime} satisfies {requires_python}.")
    return package_check, Diagnostic(
        "Python",
        f"{runtime}. Use a Python interpreter that satisfies {requires_python}.",
        CheckStatus.ERROR,
        ExitCode.MISSING_DEPENDENCY,
    )


def _check_configuration_path(name: str, path: Path, *, directory: bool = False) -> Diagnostic:
    kind = "directory" if directory else "file"
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        if not path.is_symlink():
            return Diagnostic(name, f"Optional {kind} is absent.", CheckStatus.INFO)
        detail = f"The {kind} symlink has no target. Fix or remove the symlink."
    except OSError:
        detail = f"Cannot inspect the {kind}. Check the path and its permissions."
    else:
        if directory and stat.S_ISDIR(mode) and os.access(path, os.R_OK | os.X_OK):
            return Diagnostic(name, "Directory is readable and searchable.")
        if not directory and stat.S_ISREG(mode) and os.access(path, os.R_OK):
            return Diagnostic(name, "File is readable.")
        if directory:
            detail = "Expected a readable, searchable directory. Check its type and permissions."
        else:
            detail = "Expected a readable regular file. Check its type and permissions."
    return Diagnostic(name, detail, CheckStatus.ERROR, ExitCode.INVALID_INPUT)


def _development_checks() -> tuple[Diagnostic, ...]:
    checks = []
    for package in ("pytest", "pytest-cov", "ruff", "mypy", "pre-commit"):
        try:
            checks.append(Diagnostic(f"Dev · {package}", version(package)))
        except PackageNotFoundError:
            checks.append(Diagnostic(f"Dev · {package}", "Optional, absent.", CheckStatus.INFO))
    return tuple(checks)


def _error(name: str, error: ApimapError) -> Diagnostic:
    return Diagnostic(name, str(error), CheckStatus.ERROR, error.exit_code)


def _database_dependencies() -> list[Diagnostic]:
    checks = []
    for package in ("SQLAlchemy", "psycopg", "Alembic"):
        try:
            checks.append(Diagnostic(package, version(package)))
        except PackageNotFoundError:
            checks.append(
                _error(package, DependencyError("Reinstall APIMAP with its dependencies."))
            )
    return checks


def _key_check(paths: WorkspacePaths, options: DatabaseOptions | None = None) -> Diagnostic:
    name = "Credential key"
    try:
        if read_key(paths) is not None:
            return Diagnostic(name, "Private regular file with valid format and mode 0600.")
        if options is not None and run(encrypted_credentials_exist(options)):
            raise ConfigurationError(
                "Missing with encrypted credentials present. Restore the original workspace key."
            )
    except ApimapError as error:
        return _error(name, error)
    return Diagnostic(name, "Uninitialized. Run apimap init when ready.", CheckStatus.INFO)


def _database_checks(paths: WorkspacePaths, settings: Settings) -> list[Diagnostic]:
    mode = settings.database_mode
    if mode is None:
        return [
            Diagnostic("Database", "Unconfigured. Run apimap init when ready.", CheckStatus.INFO),
            _key_check(paths),
        ]

    checks = [Diagnostic("Database mode", mode)]
    if mode == DatabaseMode.MANAGED:
        try:
            Compose().check()
        except DependencyError as error:
            checks.append(_error("Docker Compose", error))
        else:
            checks.append(
                Diagnostic("Docker Compose", "Available with access to the local daemon.")
            )

    try:
        target = configured_database(paths, settings)
    except ConfigurationError as error:
        return [*checks, _error("Database configuration", error)]
    checks.append(Diagnostic("Database configuration", "Effective connection settings are valid."))
    try:
        status = inspect_target(target)
    except ApimapError as error:
        return [*checks, _error("PostgreSQL", error)]

    checks.append(Diagnostic("PostgreSQL", f"Connected to PostgreSQL {status.version}."))
    if status.migration is None:
        checks.append(
            Diagnostic(
                "Migrations",
                status.migration_error or "Unavailable.",
                CheckStatus.ERROR,
                ExitCode.DATABASE_ERROR,
            )
        )
    else:
        revision = ", ".join(status.migration.current) or "none"
        if status.migration.pending:
            checks.append(
                Diagnostic(
                    "Migrations",
                    f"Revision {revision}. Run apimap db upgrade to apply pending migrations.",
                    CheckStatus.INFO,
                )
            )
        else:
            checks.append(Diagnostic("Migrations", f"Current revision {revision}. Up to date."))
    checks.append(_key_check(paths, target.options if status.migration else None))
    return checks


def _workspace_directory(name: str, path: Path) -> Diagnostic:
    check = _check_configuration_path(name, path, directory=True)
    if check.status != CheckStatus.OK:
        return check
    try:
        if not path.is_symlink() and is_private(path.stat()):
            return Diagnostic(name, "Owner-only directory is readable and searchable.")
    except OSError:
        pass
    return _error(
        name, ConfigurationError("Expected an owner-only directory with no symlink (chmod 700).")
    )


def run_doctor() -> DoctorReport:
    """Inspect the installation and validate configuration without changing local state."""
    checks = list(_installation_checks())
    paths = resolve_workspace()
    checks.append(
        _check_configuration_path("Configuration directory", paths.config, directory=True)
    )
    for name, path in (
        ("Data directory", paths.data),
        ("Cache directory", paths.cache),
        ("State directory", paths.state),
    ):
        checks.append(_workspace_directory(name, path))

    files = []
    for label, path in (
        ("User config.env", paths.config_file),
        ("Working directory .env", Path(".env")),
    ):
        check = _check_configuration_path(label, path)
        checks.append(check)
        if check.status == CheckStatus.OK:
            files.append(path)

    level = LogLevel.WARNING
    requirements = _database_dependencies()
    if any(check.exit_code == ExitCode.INVALID_INPUT for check in checks):
        checks.append(
            Diagnostic("Settings", "Check the configuration paths above.", CheckStatus.INFO)
        )
    else:
        try:
            settings = load_settings(tuple(files))
            level = settings.log_level
        except ConfigurationError as error:
            checks.append(Diagnostic("Settings", str(error), CheckStatus.ERROR, error.exit_code))
        else:
            checks.append(Diagnostic("Settings", "Effective settings passed validation."))
            if settings.database_mode is not None:
                checks.append(_workspace_directory("Configuration privacy", paths.config))
            if all(check.exit_code == ExitCode.SUCCESS for check in (*checks, *requirements)):
                checks.extend(_database_checks(paths, settings))

    return DoctorReport((*checks, *requirements, *_development_checks()), level)
