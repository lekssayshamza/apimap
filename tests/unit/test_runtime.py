"""Test the application error paths and logging defaults."""

import platform
import sys
from importlib.metadata import PackageNotFoundError, version

import pytest
from typer.testing import CliRunner

import apimap
from apimap.application import doctor as diagnostics
from apimap.cli.app import create_app
from apimap.infrastructure import installation
from apimap.infrastructure.configuration import LogLevel
from apimap.infrastructure.logging import LogEvent, create_logger
from apimap.main import main
from apimap.shared.exceptions import ExitCode


def test_import_package() -> None:
    assert apimap.__name__ == "apimap"


def test_absent_optional_tools_are_informational(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(package: str) -> str:
        if package in {"SQLAlchemy", "psycopg", "Alembic"}:
            return version(package)
        raise PackageNotFoundError(package)

    monkeypatch.setattr(diagnostics, "version", missing)
    report = diagnostics.run_doctor()
    optional = [check for check in report.checks if check.name.startswith("Dev")]
    assert {check.name for check in optional} == {
        "Dev · mypy",
        "Dev · pre-commit",
        "Dev · pytest",
        "Dev · pytest-cov",
        "Dev · ruff",
    }
    assert all(check.status == diagnostics.CheckStatus.INFO for check in optional)
    assert report.exit_code == ExitCode.SUCCESS


def test_unsupported_python_uses_dependency_exit_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(platform, "python_version", lambda: "3.15.0")
    report = diagnostics.run_doctor()
    assert report.exit_code == ExitCode.MISSING_DEPENDENCY
    assert "Use a Python interpreter" in report.checks[1].detail


def test_missing_package_uses_dependency_exit_code(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(package: str) -> None:
        raise PackageNotFoundError(package)

    monkeypatch.setattr(installation, "distribution", missing)
    report = diagnostics.run_doctor()
    assert report.exit_code == ExitCode.MISSING_DEPENDENCY
    result = CliRunner().invoke(create_app(), ["--version"])
    assert result.exit_code == ExitCode.MISSING_DEPENDENCY
    assert "Install APIMAP in the active environment" in result.stderr
    assert result.stdout == ""


def test_logger_respects_levels_and_drops_unknown_or_sensitive_messages(
    capsys: pytest.CaptureFixture[str],
) -> None:
    create_logger(LogLevel.WARNING).debug(LogEvent.DOCTOR_FINISHED)
    logger = create_logger(LogLevel.DEBUG)
    logger.debug(LogEvent.DOCTOR_FINISHED)
    logger.error("do not print this value: %s", "private-test-value")
    logger.error(LogEvent.DOCTOR_FINISHED, stack_info=True)
    try:
        raise RuntimeError("private-test-value")
    except RuntimeError:
        logger.exception(LogEvent.DOCTOR_FINISHED)

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "DEBUG apimap doctor.finished\n"


@pytest.mark.parametrize("verbose", [False, True])
def test_unexpected_cli_errors_have_optional_sanitized_frames(
    verbose: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken() -> None:
        raise RuntimeError("private-test-value")

    monkeypatch.setattr("apimap.cli.commands.doctor.run_doctor", broken)
    args = ["--verbose", "doctor"] if verbose else ["doctor"]
    result = CliRunner().invoke(create_app(), args)
    assert result.exit_code == ExitCode.ERROR
    assert result.stdout == ""
    assert "unexpected error" in result.stderr
    assert ("Traceback" in result.stderr) is verbose
    assert ("in broken" in result.stderr) is verbose
    assert "private-test-value" not in result.stderr


def test_interrupt_has_cancelled_exit_code(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupt() -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(sys, "argv", ["apimap", "doctor"])
    monkeypatch.setattr("apimap.cli.commands.doctor.run_doctor", interrupt)
    assert main() == ExitCode.CANCELLED
    assert capsys.readouterr().err == "Cancelled.\n"


def test_missing_runtime_dependency_has_a_clean_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "apimap.cli.app", None)
    assert main() == ExitCode.MISSING_DEPENDENCY
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Reinstall APIMAP in this environment" in captured.err
    assert "Traceback" not in captured.err
