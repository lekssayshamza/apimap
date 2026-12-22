"""Read-only local diagnostics, independent of terminal presentation."""

import os
import platform
import stat
from dataclasses import dataclass
from enum import StrEnum
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet

from apimap.infrastructure.configuration import LogLevel, configuration_directory, load_settings
from apimap.infrastructure.installation import installed_distribution
from apimap.shared.exceptions import ConfigurationError, DependencyError, ExitCode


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
    requires_python = package.metadata.get("Requires-Python")
    try:
        if not isinstance(requires_python, str) or not requires_python:
            raise InvalidSpecifier
        supported = SpecifierSet(requires_python).contains(runtime, prereleases=False)
    except InvalidSpecifier:
        return package_check, Diagnostic(
            "Python",
            f"{runtime}. Reinstall APIMAP to restore the supported Python range in its metadata.",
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


def run_doctor() -> DoctorReport:
    """Inspect the installation and validate configuration without changing local state."""
    checks = list(_installation_checks())
    config_dir = configuration_directory()
    checks.append(_check_configuration_path("Configuration directory", config_dir, directory=True))

    files = []
    for label, path in (
        ("User config.env", config_dir / "config.env"),
        ("Working directory .env", Path(".env")),
    ):
        check = _check_configuration_path(label, path)
        checks.append(check)
        if check.status == CheckStatus.OK:
            files.append(path)

    level = LogLevel.WARNING
    if any(check.exit_code == ExitCode.INVALID_INPUT for check in checks):
        checks.append(
            Diagnostic("Settings", "Check the configuration paths above.", CheckStatus.INFO)
        )
    else:
        try:
            level = load_settings(tuple(files)).log_level
        except ConfigurationError as error:
            checks.append(Diagnostic("Settings", str(error), CheckStatus.ERROR, error.exit_code))
        else:
            checks.append(Diagnostic("Settings", "Effective settings passed validation."))

    return DoctorReport((*checks, *_development_checks()), level)
