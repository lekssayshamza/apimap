"""Validate local paths, defaults, and settings precedence."""

from pathlib import Path

import pytest

from apimap.infrastructure.configuration import LogLevel, configuration_directory, load_settings
from apimap.shared.exceptions import ConfigurationError, ExitCode


def test_defaults(tmp_path: Path) -> None:
    assert configuration_directory() == tmp_path / "config" / "apimap"
    assert load_settings().log_level == LogLevel.WARNING


@pytest.mark.parametrize("xdg_home", [None, "", "relative"])
def test_configuration_directory_uses_home_fallback(
    xdg_home: str | None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if xdg_home is None:
        monkeypatch.delenv("XDG_CONFIG_HOME")
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", xdg_home)
    assert configuration_directory() == tmp_path / "home" / ".config" / "apimap"


def test_settings_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    user_file = tmp_path / "config.env"
    local_file = tmp_path / ".env"
    user_file.write_text("APIMAP_LOG_LEVEL=debug\n", encoding="utf-8")
    local_file.write_text("APIMAP_LOG_LEVEL=error\n", encoding="utf-8")
    assert load_settings((user_file,)).log_level == LogLevel.DEBUG
    assert load_settings((user_file, local_file)).log_level == LogLevel.ERROR

    monkeypatch.setenv("APIMAP_LOG_LEVEL", " info ")
    assert load_settings((user_file, local_file)).log_level == LogLevel.INFO


def test_unrelated_dotenv_keys_are_ignored(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("LOG_LEVEL=DEBUG\nUNRELATED=1\n", encoding="utf-8")
    assert load_settings((env_file,)).log_level == LogLevel.WARNING


def test_invalid_dotenv_setting_is_sanitized(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("APIMAP_LOG_LEVEL=a-private-test-value\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Set APIMAP_LOG_LEVEL") as raised:
        load_settings((env_file,))
    assert raised.value.exit_code == ExitCode.INVALID_INPUT
    assert "private-test-value" not in str(raised.value)
    assert raised.value.__suppress_context__


def test_bad_encoding_has_an_actionable_error(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_bytes(b"APIMAP_LOG_LEVEL=\xff\n")
    with pytest.raises(ConfigurationError, match="readable UTF-8"):
        load_settings((env_file,))


def test_bad_dotenv_syntax_has_an_actionable_error(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nAPIMAP_LOG_LEVEL='private-test-value\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2 in \.env") as raised:
        load_settings((env_file,))
    assert "private-test-value" not in str(raised.value)
