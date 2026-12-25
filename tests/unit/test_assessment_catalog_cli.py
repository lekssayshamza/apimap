"""Offline catalog presentation, profile definition intake and revision handling."""

import json
import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from conftest import DeclarationOnlyModule
from pydantic import ValidationError
from typer.testing import CliRunner

from apimap.cli.app import create_app
from apimap.cli.commands.modules import create_module_cli
from apimap.cli.commands.profile_definition import MAX_PROFILE_FILE_BYTES, read_profile_definition
from apimap.cli.commands.profiles import _parse_revision, _revision
from apimap.domain.assessment.modules import BUILTIN_REGISTRY, Mode, ModuleRegistry, Risk, Setting
from apimap.domain.assessment.profiles import (
    CustomProfile,
    ModuleSelection,
    builtin_profile,
    copy_builtin,
)
from apimap.shared.exceptions import ExitCode, InputError

runner = CliRunner()


def test_offline_module_catalog_is_ordered_and_public() -> None:
    app = create_app()
    args = ["module", "list", "--format", "json"]
    first, second = runner.invoke(app, args), runner.invoke(app, args)
    assert first.exit_code == second.exit_code == 0
    assert first.stdout == second.stdout
    catalog = json.loads(first.stdout)
    assert catalog["schema_version"] == 1
    ids = [entry["module_id"] for entry in catalog["modules"]]
    assert ids == ["authentication-access-comparison", "http-methods-security-headers"]
    expected_fields = {
        "module_id",
        "name",
        "version",
        "description",
        "modes",
        "risk",
        "capabilities",
        "available",
        "diagnostic",
    }
    assert all(
        entry.keys() == expected_fields and entry["available"] for entry in catalog["modules"]
    )

    for module_id in ids:
        result = runner.invoke(app, ["module", "show", module_id, "--format", "json"])
        assert result.exit_code == 0
        record = json.loads(result.stdout)
        contract = BUILTIN_REGISTRY.execution_contract(module_id)
        details = record["module"]
        assert record["schema_version"] == 1
        assert details.keys() == expected_fields | {
            "contract_version",
            "contract_fingerprint",
            "checks",
            "options",
            "task_kinds",
            "authentication_required",
            "max_authentication_profiles",
        }
        assert details["checks"] == list(contract.checks)
        assert details["contract_version"] == 1
        assert details["contract_fingerprint"] == contract.fingerprint()
        assert details["authentication_required"] == contract.requires_authentication
        assert details["max_authentication_profiles"] == contract.max_authentication_profiles
        assert details["task_kinds"] == ["endpoint"]
        assert details["options"] == [
            {
                "key": "endpoints",
                "type": "endpoint-uuids",
                "default": [],
                "minimum": None,
                "maximum": None,
                "endpoint_selection": {
                    "version": 1,
                    "max_items": 128,
                    "unique": True,
                    "eligible": "approved GET endpoints selected for the scan",
                    "empty": "all eligible endpoints",
                },
            }
        ]
        assert ".py" not in result.stdout

    table = runner.invoke(app, ["--quiet", "module", "show", ids[0]])
    assert table.exit_code == 0
    assert ids[0] in table.stdout and "Declared options" in table.stdout
    missing = runner.invoke(app, ["module", "show", "no-such-module"])
    assert missing.exit_code == ExitCode.INVALID_INPUT
    assert "Unknown assessment module ID" in missing.stderr


def test_catalog_marks_contract_drift_unavailable(assessment_module: DeclarationOnlyModule) -> None:
    registry = ModuleRegistry((assessment_module,))
    module_id = assessment_module.declaration.module_id
    app = create_module_cli(registry)
    baseline = runner.invoke(app, ["show", module_id, "--format", "json"])
    options = json.loads(baseline.stdout)["module"]["options"]
    assert options == [
        {
            "key": "enabled",
            "type": "boolean",
            "default": True,
            "minimum": None,
            "maximum": None,
            "endpoint_selection": None,
        },
        {
            "key": "limit",
            "type": "integer",
            "default": 3,
            "minimum": 1,
            "maximum": 5,
            "endpoint_selection": None,
        },
    ]
    object.__setattr__(
        assessment_module,
        "declaration",
        assessment_module.declaration.model_copy(update={"checks": ("other-check",)}),
    )
    listing = runner.invoke(app, ["list", "--format", "json"])
    detail = runner.invoke(app, ["show", module_id, "--format", "json"])
    for item in (json.loads(listing.stdout)["modules"][0], json.loads(detail.stdout)["module"]):
        assert item["available"] is False
        assert "could not be verified" in item["diagnostic"]
        assert "contract_fingerprint" not in item
    table = runner.invoke(app, ["show", module_id])
    assert "Unavailable" in table.stdout
    with pytest.raises(ValueError, match="execution contracts differ"):
        settings = builtin_profile("safe").settings.model_copy(
            update={"modules": (ModuleSelection(module_id=module_id),)}
        )
        settings.resolved(registry, check_contracts=True)


def test_presets_are_offline_readable_immutable_and_independent() -> None:
    app = create_app()
    listing = runner.invoke(app, ["profile", "list", "--kind", "builtin", "--format", "json"])
    profiles = json.loads(listing.stdout)["profiles"]
    assert [entry["id"] for entry in profiles] == ["safe", "standard", "thorough"]
    assert all(entry["kind"] == "builtin" and not entry["module_ids"] for entry in profiles)
    result = runner.invoke(app, ["--quiet", "profile", "show", "safe"])
    assert result.exit_code == 0 and "No modules selected" in result.stdout
    result = runner.invoke(app, ["profile", "show", "safe", "--format", "json"])
    envelope = json.loads(result.stdout)
    preset = builtin_profile("safe")
    assert envelope["schema_version"] == 1
    assert envelope["profile"]["definition"] == preset.model_dump(mode="json")
    with pytest.raises(ValidationError, match="frozen"):
        preset.settings.limits.__setattr__("max_concurrency", 2)
    copied = copy_builtin("safe", "Independent")
    assert copied.settings == preset.settings
    assert copied.settings is not preset.settings
    assert copied.name != preset.name


def _definition() -> dict[str, Any]:
    return copy_builtin("safe", "Local definition").model_dump(mode="json")


@pytest.mark.parametrize("value", [True, False, 1.0, 2e0, "1", 3, None, float("nan"), float("inf")])
def test_file_rejects_non_integer_or_invalid_risk(tmp_path: Path, value: object) -> None:
    data = _definition()
    data["settings"]["max_risk"] = value
    path = tmp_path / "risk.json"
    path.write_text(json.dumps(data))
    with pytest.raises(InputError):
        read_profile_definition(path)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"name":"private-value","name":"other"}',
        b'{"name":"private-value","settings":{"max_risk":1,"max_risk":2}}',
        b'{"settings":{"modules":[{"configuration":[{"key":"x","value":1,"value":2}]}]}}',
        b'{"name":"private-value",',
        b'{"name":"\xff"}',
        b"[" * 1500 + b"]" * 1500,
    ],
)
def test_rejects_malformed_or_duplicate_json_without_echo(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "broken.json"
    path.write_bytes(raw)
    with pytest.raises(InputError) as raised:
        read_profile_definition(path)
    assert "private-value" not in str(raised.value)


@pytest.mark.parametrize(
    "invalid", ["unknown", "duplicate-module", "duplicate-option", "bool-limit"]
)
def test_strict_file_schema(tmp_path: Path, invalid: str) -> None:
    data = _definition()
    settings = data["settings"]
    selection = {"module_id": "http-methods-security-headers", "configuration": []}
    if invalid == "unknown":
        data["authorization"] = "secret-operator-input"
    elif invalid == "duplicate-module":
        settings["modules"] = [selection, selection]
    elif invalid == "duplicate-option":
        settings["modules"] = [
            {**selection, "configuration": [{"key": "endpoints", "value": []}] * 2}
        ]
    else:
        settings["limits"]["request_budget"] = True
    path = tmp_path / "schema.json"
    path.write_text(json.dumps(data))
    with pytest.raises(InputError, match="does not match") as raised:
        read_profile_definition(path)
    assert "secret-operator-input" not in str(raised.value)


def test_file_is_bounded_and_requires_a_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "bounded.json"
    data = json.dumps(_definition()).encode()
    path.write_bytes(data.ljust(MAX_PROFILE_FILE_BYTES))
    assert read_profile_definition(path).name == "Local definition"
    path.write_bytes(data.ljust(MAX_PROFILE_FILE_BYTES + 1))
    with pytest.raises(InputError, match="256 KiB"):
        read_profile_definition(path)
    with pytest.raises(InputError, match="Could not read"):
        read_profile_definition(tmp_path / "missing")
    fifo = tmp_path / "not-a-file"
    os.mkfifo(fifo)
    with pytest.raises(InputError, match="regular local file"):
        read_profile_definition(fifo)


def test_checked_profile_compatibility_mode_risk_options_and_defaults(
    assessment_module: DeclarationOnlyModule,
) -> None:
    settings = builtin_profile("safe").settings
    auth = ModuleSelection(module_id="authentication-access-comparison")
    with pytest.raises(ValueError, match="mode or risk"):
        settings.model_copy(update={"modules": (auth,)}).resolved(
            BUILTIN_REGISTRY, check_contracts=True
        )
    active = settings.model_copy(update={"modules": (auth,), "mode": Mode.ACTIVE})
    assert active.resolved(BUILTIN_REGISTRY, check_contracts=True).modules[0].configuration == (
        Setting(key="endpoints", value=()),
    )
    object.__setattr__(
        assessment_module,
        "declaration",
        assessment_module.declaration.model_copy(update={"risk": Risk.MODERATE}),
    )
    registry = ModuleRegistry((assessment_module,))
    selection = ModuleSelection(module_id=assessment_module.declaration.module_id)
    with pytest.raises(ValueError, match="mode or risk"):
        settings.model_copy(update={"modules": (selection,)}).resolved(
            registry, check_contracts=True
        )
    id_ = uuid4()
    for option in (Setting(key="unknown", value=True), Setting(key="endpoints", value=(id_, id_))):
        invalid = auth.model_copy(update={"configuration": (option,)})
        with pytest.raises(ValueError, match="option"):
            active.model_copy(update={"modules": (invalid,)}).resolved(
                BUILTIN_REGISTRY, check_contracts=True
            )


def test_revision_is_utc_and_microsecond_precise() -> None:
    instant = datetime(2026, 2, 3, 4, 5, 6, 71, tzinfo=UTC)
    profile = CustomProfile(
        name="Revision fixture",
        settings=builtin_profile("safe").settings,
        id=uuid4(),
        project_id=uuid4(),
        created_at=instant,
        updated_at=instant,
    )
    assert _revision(profile) == "2026-02-03T04:05:06.000071Z"
    local_time = instant.astimezone(timezone(timedelta(hours=1)))
    assert _revision(profile.model_copy(update={"updated_at": local_time})) == _revision(profile)
    assert _parse_revision(_revision(profile)) == instant
    assert _parse_revision("2026-02-03T05:05:06.000071+01:00") == instant
    for invalid in ("2026-02-03T04:05:06.0000719Z", "2026-02-03T04:05:06", "1770000000"):
        with pytest.raises(InputError, match="full timezone-aware revision"):
            _parse_revision(invalid)
