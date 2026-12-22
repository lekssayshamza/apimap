"""Workspace safety, configuration, and the managed lifecycle boundary."""

import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from psycopg.errors import InvalidPassword
from sqlalchemy.exc import OperationalError
from typer.testing import CliRunner

from apimap.application import doctor
from apimap.application.database import configured_database
from apimap.cli.app import create_app
from apimap.infrastructure.configuration import DatabaseMode, load_workspace_settings
from apimap.infrastructure.database.managed import Compose, load_managed, prepare_managed
from apimap.infrastructure.database.migration import DatabaseStatus, MigrationState
from apimap.infrastructure.database.session import translate_database_error
from apimap.infrastructure.database.url import parse_database_url
from apimap.infrastructure.workspace import initialize_directories, resolve_workspace
from apimap.shared.exceptions import ConfigurationError, DatabaseError, DependencyError, ExitCode


def test_workspace_xdg_and_fallbacks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = resolve_workspace()
    assert paths.config == tmp_path / "config/apimap"
    assert paths.data == tmp_path / "data/apimap"
    assert paths.cache == tmp_path / "cache/apimap"
    assert paths.state == tmp_path / "state/apimap"
    monkeypatch.setenv("XDG_CACHE_HOME", "relative/path")
    monkeypatch.delenv("XDG_STATE_HOME")
    changed = resolve_workspace()
    assert changed.cache == tmp_path / "home/.cache/apimap"
    assert changed.state == tmp_path / "home/.local/state/apimap"
    assert not paths.config.exists()


def test_initialization_refuses_a_symlink_workspace(tmp_path: Path) -> None:
    paths = resolve_workspace()
    target = tmp_path / "other-dir"
    target.mkdir(mode=0o755)
    paths.config.parent.mkdir()
    paths.config.symlink_to(target)
    with (
        pytest.raises(ConfigurationError, match="configuration directory"),
        initialize_directories(paths),
    ):
        pytest.fail("Initialized through a symlink")
    assert stat.S_IMODE(target.stat().st_mode) == 0o755
    assert not paths.state.exists()


def test_workspace_init_lock_blocks_another_init() -> None:
    paths = resolve_workspace()
    with (
        initialize_directories(paths),
        pytest.raises(ConfigurationError, match="Another APIMAP init"),
        initialize_directories(paths),
    ):
        pytest.fail("Acquired the same workspace lock twice")


def test_settings_precedence_for_database_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = resolve_workspace()
    paths.config.mkdir(mode=0o700, parents=True)
    paths.config_file.write_text("APIMAP_DB_MODE=external\nAPIMAP_DB_POOL_SIZE=2\n")
    (tmp_path / ".env").write_text("APIMAP_DB_POOL_SIZE=3\n")
    monkeypatch.setenv("APIMAP_DB_POOL_SIZE", "4")
    actual = load_workspace_settings(
        paths, overrides={"db_pool_size": 6, "db_mode": DatabaseMode.MANAGED}
    )
    assert actual.database_mode == DatabaseMode.MANAGED
    assert actual.db_pool_size == 6
    monkeypatch.delenv("APIMAP_DB_POOL_SIZE")
    assert load_workspace_settings(paths).db_pool_size == 3


def test_url_is_masked_and_driver_and_tls_are_explicit(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "sensitive_example"
    monkeypatch.setenv("APIMAP_DB_URL", f"postgresql://app:{secret}@db.example.test:5432/apimap")
    paths = resolve_workspace()
    settings = load_workspace_settings(paths)
    target = configured_database(paths, settings)
    assert target.mode == DatabaseMode.EXTERNAL
    assert target.options.url.drivername == "postgresql+psycopg"
    assert target.options.url.query["sslmode"] == "verify-full"
    for value in (settings, settings.db_url, target, target.options.url):
        assert secret not in repr(value)


@pytest.mark.parametrize(
    "url",
    [
        "mysql://app:secret@localhost/apimap",
        "postgresql://app:secret@localhost:100000/apimap",
        "postgresql://app:secret@db.example.test/apimap?sslmode=prefer",
        "postgresql://app:secret@localhost/apimap?host=elsewhere",
        "postgresql://app:secret@localhost/apimap?sslmode=require&sslmode=verify-full",
    ],
)
def test_malformed_or_insecure_url_rejected_without_echoing_value(url: str) -> None:
    with pytest.raises(ConfigurationError) as error:
        parse_database_url(url)
    assert "secret" not in str(error.value)


def test_url_file_requires_private_permissions(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_text("APIMAP_DB_URL=postgresql://app:sample@localhost/apimap\n")
    path.chmod(0o644)
    with pytest.raises(ConfigurationError, match="chmod 600"):
        load_workspace_settings(resolve_workspace())
    path.chmod(0o600)
    assert load_workspace_settings(resolve_workspace()).database_mode == DatabaseMode.EXTERNAL


def test_database_authentication_error_is_redacted() -> None:
    failure = OperationalError("query", {}, InvalidPassword("private-test-value"))
    error = translate_database_error(failure)
    assert error.exit_code == ExitCode.DATABASE_ERROR
    assert "authentication failed" in str(error)
    assert "private-test-value" not in str(error)


def test_managed_file_and_compose_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    paths = resolve_workspace()
    with initialize_directories(paths):
        managed = prepare_managed(paths, 15432)
    assert load_managed(paths) == managed
    assert stat.S_IMODE(paths.managed_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(paths.config.stat().st_mode) == 0o700
    assert managed.password not in repr(managed)

    runner = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
    check = Mock()
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(Compose, "check", check)
    monkeypatch.setattr(subprocess, "run", runner)
    monkeypatch.setenv("DOCKER_HOST", "tcp://other.example.test:2375")
    monkeypatch.setenv("APIMAP_MANAGED_PORT", "9999")
    compose = Compose()
    compose.start(paths, managed, 30)
    compose.stop(paths, managed)

    start, stop = runner.call_args_list
    assert start.args[0][-6:] == ["up", "--detach", "--wait", "--wait-timeout", "30", "postgres"]
    assert stop.args[0][-4:] == ["stop", "--timeout", "15", "postgres"]
    for call in (start, stop):
        args = call.args[0]
        assert args[2].startswith("unix://")
        assert managed.project in args
        assert str(paths.managed_file) in args
        assert managed.password not in " ".join(args)
        assert "APIMAP_MANAGED_PORT" not in call.kwargs["env"]
        assert "DOCKER_HOST" not in call.kwargs["env"]
    assert check.call_count == 2


def test_compose_dependency_and_failure_are_actionable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda _: None)
    with pytest.raises(DependencyError, match="Install Docker"):
        Compose()
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(Compose, "check", lambda _: None)
    monkeypatch.setattr(
        Compose,
        "_run",
        lambda *_args, **_kw: subprocess.CompletedProcess(
            [], 1, "", "private-test-value port is already allocated"
        ),
    )
    paths = resolve_workspace()
    with initialize_directories(paths):
        managed = prepare_managed(paths, None)
    with pytest.raises(DatabaseError, match="port is in use") as failure:
        Compose().start(paths, managed, 5)
    assert "private-test-value" not in str(failure.value)


def test_external_mode_refuses_to_use_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APIMAP_DB_URL", "postgresql://app:example@localhost/apimap")
    docker = Mock(side_effect=AssertionError("Docker should not be called"))
    monkeypatch.setattr("apimap.application.database.Compose", docker)
    for action in ("start", "stop"):
        result = CliRunner().invoke(create_app(), ["db", action])
        assert result.exit_code == ExitCode.INVALID_INPUT
        assert "external service controls" in result.stderr
    docker.assert_not_called()


def test_managed_doctor_only_probes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = resolve_workspace()
    with initialize_directories(paths):
        prepare_managed(paths, None)
        paths.config_file.write_text("APIMAP_DB_MODE=managed\n")
        paths.config_file.chmod(0o600)
    snapshot = {path: path.stat().st_mtime_ns for path in tmp_path.rglob("*")}
    compose = Mock()
    monkeypatch.setattr(doctor, "Compose", Mock(return_value=compose))
    monkeypatch.setattr(
        doctor, "inspect_target", Mock(side_effect=DatabaseError("Connection denied."))
    )
    report = doctor.run_doctor()
    assert report.exit_code == ExitCode.DATABASE_ERROR
    compose.check.assert_called_once_with()
    compose.start.assert_not_called()
    compose.stop.assert_not_called()
    assert {path: path.stat().st_mtime_ns for path in tmp_path.rglob("*")} == snapshot
    assert not (paths.data / "evidence").exists()
    assert not (paths.data / "reports").exists()


def test_doctor_rejects_loose_workspace_permissions() -> None:
    paths = resolve_workspace()
    paths.state.mkdir(parents=True, mode=0o755)
    os.chmod(paths.state, 0o755)
    checks = doctor.run_doctor()
    assert checks.exit_code == ExitCode.INVALID_INPUT
    assert stat.S_IMODE(paths.state.stat().st_mode) == 0o755


def test_managed_init_recovers_without_regenerating_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compose = Mock()
    compose.start.side_effect = DatabaseError("Simulated Docker start failure.")
    monkeypatch.setattr("apimap.application.initialize.Compose", Mock(return_value=compose))
    monkeypatch.setattr(
        "apimap.application.initialize.inspect_target",
        Mock(return_value=DatabaseStatus("18.6", MigrationState((), ("0001_workspace",)))),
    )
    probe = AsyncMock(return_value=False)
    monkeypatch.setattr("apimap.application.initialize.encrypted_credentials_exist", probe)
    cli = CliRunner()
    command = ["init", "--mode", "managed", "--non-interactive"]
    failure = cli.invoke(create_app(), command)
    assert failure.exit_code == ExitCode.DATABASE_ERROR
    paths = resolve_workspace()
    first = load_managed(paths)
    assert first is not None
    original = paths.managed_file.stat()
    compose.start.side_effect = None

    retry = cli.invoke(create_app(), command)
    assert retry.exit_code == 0, retry.stderr
    assert load_managed(paths) == first
    assert paths.managed_file.stat().st_ino == original.st_ino
    assert first.password not in failure.output + retry.output
    assert compose.start.call_count == 2
    probe.assert_awaited_once()
    assert paths.credential_key_file.is_file()

    paths.managed_file.unlink()
    missing = cli.invoke(create_app(), command)
    assert missing.exit_code == ExitCode.INVALID_INPUT
    assert "Restore the original file" in missing.stderr
    assert not paths.managed_file.exists()
