"""Keep tests independent of the caller's local APIMAP configuration."""

import os
from dataclasses import dataclass
from pathlib import Path

import pytest

from apimap.domain.assessment.modules import Mode, ModuleDeclaration, Option, Risk, TaskKind
from apimap.domain.assessment.scans import ExecutionContext


@pytest.fixture(autouse=True)
def isolated_configuration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("COLUMNS", "120")
    for key in os.environ.copy():
        if key.upper().startswith("APIMAP_") or key in {"NO_COLOR", "FORCE_COLOR"}:
            monkeypatch.delenv(key)


@dataclass(frozen=True)
class DeclarationOnlyModule:
    declaration: ModuleDeclaration

    async def execute(self, context: ExecutionContext) -> None:
        raise AssertionError("Assessment foundation tests must never execute modules.")


@pytest.fixture
def assessment_module() -> DeclarationOnlyModule:
    return DeclarationOnlyModule(
        ModuleDeclaration(
            module_id="example-module",
            version="1.2.3",
            name="Example",
            description="A declaration used for persistence and validation tests.",
            modes=(Mode.PASSIVE,),
            risk=Risk.LOW,
            task_kinds=(TaskKind.ENDPOINT, TaskKind.TARGET),
            options=(
                Option(key="enabled", default=True),
                Option(key="limit", default=3, minimum=1, maximum=5),
            ),
            checks=("example-check", "secondary-check"),
        )
    )
