"""Keep tests independent of the caller's local APIMAP configuration."""

import os
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_configuration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("COLUMNS", "120")
    for key in os.environ.copy():
        if key.upper().startswith("APIMAP_") or key in {"NO_COLOR", "FORCE_COLOR"}:
            monkeypatch.delenv(key)
