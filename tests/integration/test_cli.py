"""Exercise the console script from an isolated directory."""

import os
import subprocess
import sysconfig
from importlib.metadata import version
from pathlib import Path

import pytest


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    script = Path(sysconfig.get_path("scripts")) / "apimap"
    return subprocess.run([str(script), *args], capture_output=True, text=True, timeout=10)


def test_help() -> None:
    result = run_cli("--help")
    assert result.returncode == 0, result.stderr
    assert "API Discovery & Security Assessment Framework" in result.stdout
    assert "doctor" in result.stdout
    assert "--no-color" in result.stdout
    assert "--verbose" in result.stdout
    assert "--quiet" in result.stdout
    assert result.stderr == ""


@pytest.mark.parametrize("argument", ["--version", "-V", "version"])
def test_version_uses_installed_metadata(argument: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APIMAP_LOG_LEVEL", "invalid")
    result = run_cli(argument)
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"APIMAP {version('apimap')}\n"
    assert result.stderr == ""


def test_doctor_on_an_unconfigured_installation_is_read_only(tmp_path: Path) -> None:
    before = set(tmp_path.rglob("*"))
    result = run_cli("doctor")
    assert result.returncode == 0, result.stderr
    assert "APIMAP Doctor" in result.stdout
    assert "Python" in result.stdout
    assert "Configuration directory" in result.stdout
    assert "Optional directory is absent." in result.stdout
    assert "Settings" in result.stdout
    assert result.stderr == ""
    assert set(tmp_path.rglob("*")) == before


def test_doctor_reads_existing_configuration_without_modifying_it(tmp_path: Path) -> None:
    config_dir = tmp_path / "config" / "apimap"
    config_dir.mkdir(parents=True)
    user_file = config_dir / "config.env"
    local_file = tmp_path / ".env"
    user_file.write_text("APIMAP_LOG_LEVEL=invalid\n", encoding="utf-8")
    local_file.write_text("APIMAP_LOG_LEVEL=DEBUG\n", encoding="utf-8")
    snapshots = {
        file: (file.read_bytes(), file.stat().st_mtime_ns) for file in (user_file, local_file)
    }

    result = run_cli("doctor")

    assert result.returncode == 0, result.stderr
    assert "Directory is readable and searchable." in result.stdout
    assert result.stdout.count("File is readable.") == 2
    assert result.stderr == "DEBUG apimap doctor.finished\n"
    assert {file: (file.read_bytes(), file.stat().st_mtime_ns) for file in snapshots} == snapshots


@pytest.mark.parametrize("options", [(), ("--verbose",), ("--quiet",)])
def test_doctor_reports_invalid_settings_without_echoing_values(
    options: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = "private-test-value"
    monkeypatch.setenv("APIMAP_LOG_LEVEL", sample)
    result = run_cli(*options, "doctor")
    assert result.returncode == 2
    assert result.stdout == ""
    assert "APIMAP_LOG_LEVEL" in result.stderr
    assert "WARNING" in result.stderr
    assert "Traceback" not in result.stderr
    assert sample not in result.stderr


def test_doctor_rejects_a_fifo_without_opening_it(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / ".env")
    result = run_cli("doctor")
    assert result.returncode == 2
    assert "Expected a readable regular file" in result.stderr


def test_doctor_rejects_a_file_in_place_of_its_config_directory(tmp_path: Path) -> None:
    config_home = tmp_path / "config"
    config_home.mkdir()
    (config_home / "apimap").touch()
    result = run_cli("--quiet", "doctor")
    assert result.returncode == 2
    assert "Expected a readable, searchable directory" in result.stderr


def test_quiet_and_verbose_output() -> None:
    quiet = run_cli("--quiet", "doctor")
    assert (quiet.returncode, quiet.stdout, quiet.stderr) == (0, "", "")

    verbose = run_cli("--verbose", "doctor")
    assert verbose.returncode == 0
    assert "APIMAP Doctor" in verbose.stdout
    assert verbose.stderr == "DEBUG apimap doctor.finished\n"


def test_no_color_overrides_forced_color(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    colored = run_cli("doctor")
    assert colored.returncode == 0
    assert "\x1b[" in colored.stdout
    for args in (("doctor",), ("--help",), ("doctor", "--help")):
        uncolored = run_cli("--no-color", *args)
        assert uncolored.returncode == 0
        assert "\x1b[" not in uncolored.stdout + uncolored.stderr


def test_conflicting_output_flags_are_invalid() -> None:
    result = run_cli("--verbose", "--quiet", "doctor")
    assert result.returncode == 2
    assert "Choose either --verbose or --quiet" in result.stderr


def test_database_url_supplied_as_a_cli_argument_is_not_echoed() -> None:
    fake_url = "postgresql+psycopg://example:private-test-value@localhost/apimap"
    result = run_cli("init", fake_url)
    assert result.returncode == 2
    assert "hidden init prompt" in result.stderr
    assert "private-test-value" not in result.stdout + result.stderr
