"""Wire-format and contract tests using fixed historical declarations and snapshots."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from conftest import DeclarationOnlyModule
from pydantic import TypeAdapter, ValidationError

from apimap.domain.assessment.legacy_contracts import legacy_contract
from apimap.domain.assessment.modules import (
    BUILTIN_REGISTRY,
    ExecutionContract,
    ModuleDeclaration,
    ModuleRegistry,
    Option,
    OptionContract,
)
from apimap.domain.assessment.scans import (
    AuthenticationReferencePin,
    ExecutionContext,
    ResolvedPlan,
    ScanSnapshot,
)
from apimap.domain.authentication import AuthMethod
from apimap.domain.endpoints import EndpointKey, Method

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "assessment"
M9A = "http-methods-security-headers"
M9B = "authentication-access-comparison"


@pytest.mark.parametrize(
    ("milestone", "required", "maximum"),
    [("m9a", None, None), ("m9b", True, 1)],
)
def test_historical_snapshot_round_trip(
    milestone: str, required: bool | None, maximum: int | None
) -> None:
    raw = (FIXTURES / f"{milestone}-v1.json").read_bytes()
    snapshot = ScanSnapshot.model_validate_json(raw)
    assert snapshot.format_version is None
    assert snapshot.modules[0].requires_authentication is required
    assert snapshot.modules[0].max_authentication_profiles == maximum
    assert len(snapshot.authentication_ids) == 1
    assert snapshot.model_dump(mode="json") == json.loads(raw)


@pytest.mark.parametrize("count", [0, 2])
def test_v1_still_enforces_pinned_authentication_maximum(count: int) -> None:
    data = json.loads((FIXTURES / "m9b-v1.json").read_bytes())
    # The maximum remains binding independently of the historical prerequisite pin.
    del data["modules"][0]["requires_authentication"]
    data["authentication_ids"] = [str(UUID(int=index + 1)) for index in range(count)]
    with pytest.raises(ValidationError, match="exactly one"):
        ScanSnapshot.model_validate_json(json.dumps(data))


@pytest.mark.parametrize(
    ("milestone", "module_id", "commit", "source", "digest"),
    [
        (
            "m9a",
            M9A,
            "a0d1ccad3aabca3f0357df716ef3c3d157e8fa93",
            "http_security.py",
            "5bcc656e9602c8b7115c3bcbb5aff1a4ecafa868424349a9af467396caa3bf8f",
        ),
        (
            "m9b",
            M9B,
            "f5f9afad2689440cd1d3fe8cc931e5fdd9734f4c",
            "authentication_access.py",
            "ef83e4af1c30d1bf474d7a11af5fa51ea24e9a4ff7d3c8792f244d7fc010e766",
        ),
    ],
)
def test_frozen_contract_vector(
    milestone: str, module_id: str, commit: str, source: str, digest: str
) -> None:
    descriptor = legacy_contract(module_id, "1.0.0")
    assert descriptor is not None
    assert descriptor.commit == commit
    assert descriptor.source_path == f"src/apimap/assessment/{source}"
    expected = (FIXTURES / f"{milestone}-contract.json").read_bytes().removesuffix(b"\n")
    assert descriptor.contract.canonical_bytes() == expected
    assert descriptor.contract.fingerprint() == digest
    assert ExecutionContract.model_validate_json(expected).canonical_bytes() == expected


def test_unknown_legacy_contract() -> None:
    assert legacy_contract(M9A, "1.0.1") is None
    assert legacy_contract("unknown-module", "1.0.0") is None


def test_declaration_field_classification() -> None:
    declaration = BUILTIN_REGISTRY.get(M9A)
    contract_fields = set(ExecutionContract.model_fields) - {
        "contract_version",
        "requires_authentication",
    }
    descriptive = {"name", "description"}
    assert contract_fields.isdisjoint(descriptive)
    assert set(type(declaration).model_fields) == contract_fields | descriptive
    assert declaration.execution_contract().canonical_bytes() == (
        FIXTURES / "m9a-contract.json"
    ).read_bytes().removesuffix(b"\n")


def _assert_option_fields_classified(option_type: type[Option]) -> None:
    execution_fields = {"key", "default", "minimum", "maximum", "endpoint_selection"}
    descriptive_fields: set[str] = set()
    assert execution_fields.isdisjoint(descriptive_fields)
    assert set(option_type.model_fields) == execution_fields | descriptive_fields


def test_option_field_classification() -> None:
    _assert_option_fields_classified(Option)

    class ExtendedOption(Option):
        future_constraint: int = 1

    with pytest.raises(AssertionError):
        _assert_option_fields_classified(ExtendedOption)


def test_option_projection_covers_every_execution_field() -> None:
    for option in (
        Option(key="enabled", default=True),
        Option(key="limit", default=3, minimum=1, maximum=5),
        Option(key="endpoints", default=(UUID(int=1),), endpoint_selection=True),
    ):
        pin = OptionContract.capture(option)
        assert pin.key == option.key
        assert pin.default == option.default
        assert pin.minimum == option.minimum
        assert pin.maximum == option.maximum
        assert (pin.endpoint_selection is not None) == option.endpoint_selection
        assert pin.accepts(option.default)
    assert pin.endpoint_selection is not None
    assert pin.endpoint_selection.version == 1
    assert pin.endpoint_selection.max_items == 128
    assert pin.endpoint_selection.unique


def test_frozen_option_semantics_are_independent_of_live_option(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unavailable(*args: object, **kwargs: object) -> None:
        raise AssertionError("A frozen option contract must not use live Option validation.")

    monkeypatch.setattr(Option, "__init__", unavailable)
    monkeypatch.setattr(Option, "accepts", unavailable)
    for milestone in ("m9a", "m9b"):
        expected = (FIXTURES / f"{milestone}-contract.json").read_bytes().removesuffix(b"\n")
        contract = ExecutionContract.model_validate_json(expected)
        assert contract.canonical_bytes() == expected
        selector = contract.options[0]
        assert selector.accepts(tuple(UUID(int=index) for index in range(128)))
        assert not selector.accepts(tuple(UUID(int=index) for index in range(129)))
        assert not selector.accepts((UUID(int=1), UUID(int=1)))


def test_canonical_contract_order_and_types(assessment_module: DeclarationOnlyModule) -> None:
    data = assessment_module.declaration.model_dump(mode="json")
    endpoint_ids = [str(UUID(int=2)), str(UUID(int=1))]
    data["options"].append(
        {"key": "endpoints", "default": endpoint_ids, "endpoint_selection": True}
    )
    data["modes"] = ["passive", "active"]
    data["capabilities"] = ["safe-http", "approved-endpoints"]
    declaration_type = type(assessment_module.declaration)

    def project() -> ExecutionContract:
        return declaration_type.model_validate_json(json.dumps(data)).execution_contract()

    original = project()
    data["name"] = "Edited"
    data["description"] = "Metadata only"
    for key in ("modes", "capabilities", "options"):
        data[key].reverse()
    assert project().canonical_bytes() == original.canonical_bytes()
    assert b'"default":true' in original.canonical_bytes()
    assert b'"default":3' in original.canonical_bytes()
    assert json.loads(original.canonical_bytes())["options"][1]["default"] == endpoint_ids
    for key in ("checks", "task_kinds"):
        data[key].reverse()
        assert project().fingerprint() != original.fingerprint()
        data[key].reverse()
    data["options"][1]["maximum"] += 1
    assert project().fingerprint() != original.fingerprint()
    data["options"][1]["maximum"] -= 1
    data["options"][0]["default"].reverse()
    assert project().canonical_bytes() != original.canonical_bytes()


def test_registry_checks_contract_agreement(assessment_module: DeclarationOnlyModule) -> None:
    @dataclass
    class MutableModule:
        declaration: ModuleDeclaration

        async def execute(self, context: ExecutionContext) -> None:
            await assessment_module.execute(context)

    # Use a mutable declaration holder while retaining the declaration-only test behavior.
    module = MutableModule(assessment_module.declaration)
    registry = ModuleRegistry((module,))
    original = registry.execution_contract(module.declaration.module_id)
    module.declaration = module.declaration.model_copy(update={"description": "New description"})
    assert registry.execution_contract(original.module_id) == original
    module.declaration = module.declaration.model_copy(update={"checks": original.checks[::-1]})
    with pytest.raises(ValueError, match="execution contracts differ"):
        registry.execution_contract(original.module_id)


@pytest.fixture
def v2() -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / "m9b-v1.json").read_bytes())
    contract = json.loads((FIXTURES / "m9b-contract.json").read_bytes())
    data["format_version"] = 2
    data["ceilings"] = {
        "policy_version": 1,
        **data["settings"]["limits"],
        "authorization_seconds": 86400,
        "http": {
            "max_hops": 4,
            "max_redirects": 3,
            "connect_timeout_ms": 5000,
            "exchange_timeout_ms": 15000,
            "min_host_interval_ms": 250,
            "max_response_bytes": 1048576,
            "max_header_bytes": 4096,
            "max_headers": 64,
        },
    }
    data["modules"][0]["contract"] = {
        key: contract[key]
        for key in ("contract_version", "modes", "risk", "capabilities", "options")
    }
    data["references"] = {
        "target_status": "active",
        "source": {
            "kind": "custom",
            "definition_digest": "0" * 64,
            "revision": "2026-12-23T01:00:00+01:00",
        },
        "endpoints": [
            {"id": data["endpoint_ids"][0], "method": "GET", "path": "/api", "approval": "approved"}
        ],
        "authentication": [
            {
                "id": data["authentication_ids"][0],
                "method": "bearer",
                "revision": "2026-12-23T00:00:00.123456Z",
            }
        ],
    }
    return data


def test_v2_round_trip_and_v1_capture(v2: dict[str, Any]) -> None:
    snapshot = ScanSnapshot.model_validate_json(json.dumps(v2))
    data = snapshot.model_dump(mode="json")
    assert data["references"]["source"]["revision"] == "2026-12-23T00:00:00.000000Z"
    assert data["references"]["authentication"][0]["revision"] == "2026-12-23T00:00:00.123456Z"
    assert ScanSnapshot.model_validate_json(snapshot.model_dump_json()) == snapshot
    frozen = legacy_contract(M9B, "1.0.0")
    assert frozen is not None
    assert snapshot.modules[0].execution_contract().canonical_bytes() == (
        frozen.contract.canonical_bytes()
    )
    legacy = ScanSnapshot.capture(
        snapshot.profile_name,
        snapshot.custom_profile_id,
        snapshot.settings,
        BUILTIN_REGISTRY,
        snapshot.endpoint_ids,
        snapshot.authentication_ids,
    )
    assert legacy.model_dump(mode="json") == json.loads((FIXTURES / "m9b-v1.json").read_bytes())


def _empty_v2(v2: dict[str, Any]) -> None:
    v2.update(custom_profile_id=None, modules=[], endpoint_ids=[], authentication_ids=[])
    v2["settings"]["modules"] = []
    v2["references"].update(
        source={"kind": "builtin", "definition_digest": "1" * 64, "revision": None},
        endpoints=[],
        authentication=[],
    )


def test_v2_requires_explicit_empty_collections(v2: dict[str, Any]) -> None:
    _empty_v2(v2)
    snapshot = ScanSnapshot.model_validate_json(json.dumps(v2))
    assert snapshot.model_dump(mode="json") == v2


def test_v2_preserves_explicit_false_authentication_pin(v2: dict[str, Any]) -> None:
    data = json.loads((FIXTURES / "m9a-v1.json").read_bytes())
    contract = json.loads((FIXTURES / "m9a-contract.json").read_bytes())
    data["format_version"] = 2
    data["references"] = v2["references"]
    data["ceilings"] = v2["ceilings"] | data["settings"]["limits"]
    data["modules"][0]["requires_authentication"] = False
    data["modules"][0]["contract"] = {
        key: contract[key]
        for key in ("contract_version", "modes", "risk", "capabilities", "options")
    }
    snapshot = ScanSnapshot.model_validate_json(json.dumps(data))
    assert snapshot.modules[0].requires_authentication is False
    assert snapshot.model_dump(mode="json")["modules"][0]["requires_authentication"] is False


@pytest.mark.parametrize("version", [1, 3, None, True, False, "2", 2.0])
def test_invalid_snapshot_format_never_falls_back(v2: dict[str, Any], version: object) -> None:
    v2["format_version"] = version
    with pytest.raises(ValidationError, match="Unsupported assessment snapshot format"):
        ScanSnapshot.model_validate_json(json.dumps(v2))


@pytest.mark.parametrize("field", ["references", "contract", "null-references", "null-contract"])
def test_v1_rejects_modern_fields(v2: dict[str, Any], field: str) -> None:
    del v2["format_version"]
    del v2["ceilings"]
    if field.endswith("references"):
        del v2["modules"][0]["contract"]
        if field.startswith("null"):
            v2["references"] = None
    else:
        del v2["references"]
        if field.startswith("null"):
            v2["modules"][0]["contract"] = None
    with pytest.raises(ValidationError):
        ScanSnapshot.model_validate_json(json.dumps(v2))


@pytest.mark.parametrize("null", [False, True])
@pytest.mark.parametrize(
    "path",
    [
        ("ceilings",),
        ("ceilings", "max_concurrency"),
        ("references",),
        ("references", "target_status"),
        ("references", "source"),
        ("references", "source", "definition_digest"),
        ("references", "source", "revision"),
        ("references", "endpoints"),
        ("references", "endpoints", 0, "approval"),
        ("references", "authentication"),
        ("references", "authentication", 0, "revision"),
        ("modules", 0, "contract"),
        ("modules", 0, "contract", "capabilities"),
        ("modules", 0, "contract", "contract_version"),
        ("modules", 0, "contract", "options", 0, "kind"),
        ("modules", 0, "requires_authentication"),
    ],
)
def test_incomplete_v2_is_rejected(
    v2: dict[str, Any], path: tuple[str | int, ...], null: bool
) -> None:
    parent: Any = v2
    for segment in path[:-1]:
        parent = parent[segment]
    if null:
        parent[path[-1]] = None
    else:
        del parent[path[-1]]
    with pytest.raises(ValidationError):
        ScanSnapshot.model_validate_json(json.dumps(v2))


@pytest.mark.parametrize(
    ("path", "value", "error"),
    [
        (("custom_profile_id",), None, "source kind"),
        (("endpoint_ids",), [], "Endpoint pins"),
        (("references", "authentication", 0, "id"), str(UUID(int=7)), "Authentication pins"),
        (("references", "endpoints", 0, "path"), "/api?query=value", "endpoint path"),
        (("modules", 0, "contract", "contract_version"), 2, "less than or equal to 1"),
        (("modules", 0, "contract", "risk"), 2, "incompatible"),
        (("modules", 0, "contract", "risk"), True, "integer risk classification"),
        (("modules", 0, "contract", "risk"), 1.0, "integer risk classification"),
        (
            ("modules", 0, "contract", "capabilities"),
            ["safe-http"],
            "match the pinned capabilities",
        ),
        (("modules", 0, "contract", "options", 0, "kind"), "boolean", "kind does not match"),
        (("modules", 0, "contract", "options", 0, "endpoint_selection", "version"), 2, "1"),
        (
            ("references", "authentication", 0, "revision"),
            "0001-01-01T00:00:00+01:00",
            "outside the UTC datetime range",
        ),
        (("settings", "modules", 0, "configuration"), [], "pinned option keys"),
        (
            ("settings", "modules", 0, "configuration", 0, "value"),
            [str(UUID(int=7))],
            "pinned GET endpoints",
        ),
        (
            ("settings", "modules", 0, "configuration", 0, "value"),
            [str(UUID(int=7))] * 2,
            "pinned option schema",
        ),
    ],
)
def test_invalid_v2_relationships(
    v2: dict[str, Any], path: tuple[str | int, ...], value: object, error: str
) -> None:
    parent: Any = v2
    for segment in path[:-1]:
        parent = parent[segment]
    parent[path[-1]] = value
    with pytest.raises(ValidationError, match=error):
        ScanSnapshot.model_validate_json(json.dumps(v2))


@pytest.mark.parametrize("duplicate", ["endpoint_ids", "endpoints", "authentication", "modules"])
def test_v2_rejects_duplicates(v2: dict[str, Any], duplicate: str) -> None:
    parent = v2["references"] if duplicate in {"endpoints", "authentication"} else v2
    parent[duplicate] *= 2
    with pytest.raises(ValidationError):
        ScanSnapshot.model_validate_json(json.dumps(v2))


def test_snapshot_size_limits(v2: dict[str, Any]) -> None:
    endpoints = [
        {
            "id": str(UUID(int=index + 1)),
            "method": "GET",
            "path": "/" + "a" * 1900 + str(index),
            "approval": "approved",
        }
        for index in range(220)
    ]
    v2["references"]["endpoints"] = endpoints[:160]
    v2["endpoint_ids"] = [endpoint["id"] for endpoint in endpoints[:160]]
    ScanSnapshot.model_validate_json(json.dumps(v2))
    v2["references"]["endpoints"] = endpoints
    v2["endpoint_ids"] = [endpoint["id"] for endpoint in endpoints]
    with pytest.raises(ValidationError, match="configuration snapshot exceeds"):
        ScanSnapshot.model_validate_json(json.dumps(v2))


@pytest.mark.parametrize("field", ["modules", "task_request_budget", "configuration"])
def test_v2_rejects_missing_resolved_settings(v2: dict[str, Any], field: str) -> None:
    if field == "modules":
        _empty_v2(v2)
        del v2["settings"]["modules"]
    elif field == "configuration":
        v2["modules"][0]["contract"]["options"] = []
        v2["settings"]["modules"][0]["configuration"] = []
        ScanSnapshot.model_validate_json(json.dumps(v2))
        del v2["settings"]["modules"][0]["configuration"]
    else:
        del v2["settings"]["limits"][field]
    with pytest.raises(ValidationError, match="explicit resolved profile settings"):
        ScanSnapshot.model_validate_json(json.dumps(v2))


def test_v1_preserves_defaults_and_risk_decoding() -> None:
    data = json.loads((FIXTURES / "m9a-v1.json").read_bytes())
    del data["settings"]["limits"]["task_request_budget"]
    data["settings"]["max_risk"] = True
    parsed = ScanSnapshot.model_validate_json(json.dumps(data))
    assert parsed.settings.limits.task_request_budget == 25
    assert parsed.settings.max_risk == 1
    assert ScanSnapshot.model_validate(parsed).model_dump(mode="json") == json.loads(
        (FIXTURES / "m9a-v1.json").read_bytes()
    )


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("format_version",), 3),
        (("format_version",), None),
        (("settings", "max_risk"), True),
        (("settings", "max_risk"), 1.0),
        (("settings", "max_risk"), 2.0),
        (("settings", "max_risk"), "1"),
        (("settings", "max_risk"), 3),
        (("settings", "limits", "task_request_budget"), True),
        (("settings", "limits", "task_request_budget"), 4.0),
        (("settings", "limits", "task_request_budget"), 0),
        (("settings", "limits", "task_request_budget"), 99_999),
        (("settings", "limits", "request_budget"), 10_001),
        (("settings", "limits", "max_concurrency"), 33),
        (("settings", "modules", 0, "configuration", 0, "value"), 5),
        (("modules", 0, "contract", "options", 0, "endpoint_selection", "version"), 2),
        (("references", "source", "definition_digest"), "invalid-digest"),
        (("references", "endpoints", 0, "path"), "/api?query=value"),
        (("references", "authentication", 0, "method"), "invalid-method"),
    ],
)
def test_invalid_snapshot_fields_fail_in_all_input_forms(
    v2: dict[str, Any], path: tuple[str | int, ...], value: object
) -> None:
    def updated(data: Any, keys: tuple[str | int, ...]) -> Any:
        key, *tail = keys
        if isinstance(data, tuple | list):
            entries = list(data)
            assert isinstance(key, int)
            entries[key] = updated(entries[key], tuple(tail)) if tail else value
            return tuple(entries) if isinstance(data, tuple) else entries
        assert isinstance(key, str)
        if isinstance(data, dict):
            return data | {key: updated(data[key], tuple(tail)) if tail else value}
        return data.model_copy(
            update={key: updated(getattr(data, key), tuple(tail)) if tail else value}
        )

    snapshot = ScanSnapshot.model_validate_json(json.dumps(v2))
    original = snapshot.model_dump_json()
    with pytest.raises(ValidationError):
        ScanSnapshot.model_validate_json(json.dumps(updated(v2, path)))
    with pytest.raises(ValidationError):
        ScanSnapshot.model_validate(updated(snapshot.model_dump(), path))
    unchecked = updated(snapshot, path)
    with pytest.raises(ValidationError):
        ScanSnapshot.model_validate(unchecked)
    with pytest.raises(ValidationError):
        ScanSnapshot(**dict(unchecked))
    assert snapshot.model_dump_json() == original


def test_unchecked_v1_format_marker_is_rejected() -> None:
    snapshot = ScanSnapshot.model_validate_json((FIXTURES / "m9a-v1.json").read_bytes())
    with pytest.raises(ValidationError, match="Unsupported assessment snapshot format"):
        ScanSnapshot.model_validate(snapshot.model_copy(update={"format_version": 3}))


def test_revalidation_checks_modern_field_presence_and_reference_bounds(v2: dict[str, Any]) -> None:
    _empty_v2(v2)
    snapshot = ScanSnapshot.model_validate_json(json.dumps(v2))
    settings = snapshot.settings
    with pytest.raises(ValidationError, match="explicit resolved profile settings"):
        ScanSnapshot.model_validate(
            snapshot.model_copy(
                update={
                    "settings": type(settings).model_validate(
                        settings.model_dump(exclude={"modules"})
                    )
                }
            )
        )

    # Add pins without a module-specific maximum so the global bound must reject them.
    ids = tuple(UUID(int=index + 1) for index in range(17))
    pins = tuple(
        AuthenticationReferencePin(
            id=profile, method=AuthMethod.BEARER, revision=datetime(2026, 12, 23, tzinfo=UTC)
        )
        for profile in ids
    )
    assert snapshot.references is not None
    unchecked = snapshot.model_copy(
        update={
            "authentication_ids": ids,
            "references": snapshot.references.model_copy(update={"authentication": pins}),
        }
    )
    for candidate in (unchecked, unchecked.model_dump()):
        with pytest.raises(ValidationError, match="at most 16"):
            ScanSnapshot.model_validate(candidate)
    with pytest.raises(ValidationError, match="at most 16"):
        ScanSnapshot.model_validate_json(unchecked.model_dump_json())


def test_unchecked_modern_instance_cannot_bypass_serialized_size(v2: dict[str, Any]) -> None:
    snapshot = ScanSnapshot.model_validate_json(json.dumps(v2))
    assert snapshot.references is not None
    endpoint = snapshot.references.endpoints[0]
    ids = tuple(UUID(int=index + 1) for index in range(220))
    pins = tuple(
        endpoint.model_copy(update={"id": endpoint_id, "path": f"/{'a' * 1900}{index}"})
        for index, endpoint_id in enumerate(ids)
    )
    unchecked = snapshot.model_copy(
        update={
            "endpoint_ids": ids,
            "references": snapshot.references.model_copy(update={"endpoints": pins}),
        }
    )
    with pytest.raises(ValidationError, match="configuration snapshot exceeds"):
        ScanSnapshot.model_validate(unchecked)


@pytest.mark.parametrize(
    ("same_id", "method", "path", "error"),
    [
        (True, "GET", "/other", "references must be unique"),
        (False, "GET", "/api", "method and path pairs must be unique"),
        (False, "GET", "/a%70i", "paths must be normalized"),
        (False, "POST", "/api", None),
        (False, "GET", "/other", None),
    ],
)
def test_v2_endpoint_identity(
    v2: dict[str, Any], same_id: bool, method: str, path: str, error: str | None
) -> None:
    if path == "/a%70i":
        assert EndpointKey.normalize(method, path) == EndpointKey(Method.GET, "/api")
    extra_id = v2["endpoint_ids"][0] if same_id else str(UUID(int=7))
    v2["endpoint_ids"].append(extra_id)
    v2["references"]["endpoints"].append(
        {"id": extra_id, "method": method, "path": path, "approval": "approved"}
    )
    if error is None:
        assert len(ScanSnapshot.model_validate_json(json.dumps(v2)).endpoint_ids) == 2
    else:
        with pytest.raises(ValidationError, match=error):
            ScanSnapshot.model_validate_json(json.dumps(v2))


@pytest.mark.parametrize(
    ("original", "duplicate"),
    [
        ('"format_version": 2', '"format_version": 3, "format_version": 2'),
        (
            '"requires_authentication": true',
            '"requires_authentication": false, "\\u0072equires_authentication": true',
        ),
        (
            '"limits": {"request_budget": 4, "task_request_budget": 4',
            '"limits": {"request_budget": 4, "task_request_budget": 25, "task_request_budget": 4',
        ),
        ('"path": "/api"', '"path": "/private-marker", "path": "/api"'),
    ],
)
def test_raw_snapshot_rejects_duplicate_keys_without_echoing_input(
    v2: dict[str, Any], original: str, duplicate: str
) -> None:
    raw = json.dumps(v2)
    assert raw.count(original) == 1
    raw = raw.replace(original, duplicate)
    for input_data in (raw, raw.encode(), bytearray(raw.encode())):
        with pytest.raises(ValidationError, match="duplicate object keys") as error:
            ScanSnapshot.model_validate_json(input_data)
        assert "private-marker" not in str(error.value)
        assert error.value.errors()[0]["input"] is None


def test_v2_raw_json_requires_duplicate_aware_ingress(v2: dict[str, Any]) -> None:
    raw = json.dumps(v2)
    duplicate = raw.replace('"format_version": 2', '"format_version": 3, "format_version": 2')
    with pytest.raises(ValidationError, match=r"ScanSnapshot\.model_validate_json"):
        TypeAdapter(ScanSnapshot).validate_json(duplicate)
    assert ScanSnapshot.model_validate_json(raw).format_version == 2
    v1 = (FIXTURES / "m9a-v1.json").read_bytes()
    assert TypeAdapter(ScanSnapshot).validate_json(v1).format_version is None


def test_v2_cannot_opt_out_of_strict_settings_validation(v2: dict[str, Any]) -> None:
    snapshot = ScanSnapshot.model_validate_json(json.dumps(v2))
    copied = snapshot.settings.limits.model_copy(update={"task_request_budget": True})
    copied_settings = snapshot.settings.model_copy(update={"limits": copied})
    malformed = snapshot.model_copy(update={"settings": copied_settings})
    for candidate in (malformed, malformed.model_dump()):
        with pytest.raises(ValidationError, match="valid integer"):
            ScanSnapshot.model_validate(candidate, strict=False, extra="ignore")
    v2["settings"]["limits"]["task_request_budget"] = True
    with pytest.raises(ValidationError, match="valid integer"):
        ScanSnapshot.model_validate_json(json.dumps(v2), strict=False, extra="ignore")


@pytest.mark.parametrize("digits", range(7))
def test_revision_precision_normalizes_equivalent_offsets(v2: dict[str, Any], digits: int) -> None:
    fraction = "123456"[:digits]
    suffix = f".{fraction}" if fraction else ""
    v2["references"]["source"]["revision"] = f"2026-12-23T01:00:00{suffix}+01:00"
    v2["references"]["authentication"][0]["revision"] = f"2026-12-23T00:00:00{suffix}Z"
    snapshot = ScanSnapshot.model_validate_json(json.dumps(v2))
    pins = snapshot.model_dump(mode="json")["references"]
    assert pins["source"]["revision"] == pins["authentication"][0]["revision"]
    assert pins["source"]["revision"] == f"2026-12-23T00:00:00.{fraction.ljust(6, '0')}Z"


@pytest.mark.parametrize(
    ("revision", "error"),
    [
        ("2026-12-23T00:00:00.1234561Z", "at most six"),
        ("2026-12-23T00:00:00.1234569Z", "at most six"),
        ("2026-12-23T00:00:00.12345678-05:30", "at most six"),
        ("2026-12-23T00:00:00,1234567Z", "at most six"),
        ("2026-12-23T00:00:00", "timezone"),
        ("2026-02-30T00:00:00Z", "datetime"),
        ("not-a-timestamp", "datetime"),
    ],
)
def test_invalid_revision_timestamps(v2: dict[str, Any], revision: str, error: str) -> None:
    v2["references"]["authentication"][0]["revision"] = revision
    with pytest.raises(ValidationError, match=error):
        ScanSnapshot.model_validate_json(json.dumps(v2))


def _plan_payload(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "project_id": str(UUID(int=17)),
        "target_id": str(UUID(int=34)),
        "scope": {
            "root": "https://example.test/",
            "include_subdomains": False,
            "allow_private_networks": False,
            "allow_loopback": False,
            "rules": [],
        },
        "configuration": snapshot,
    }


def test_plan_canonical_vector_and_wire_round_trip(v2: dict[str, Any]) -> None:
    plan = ResolvedPlan.model_validate_json(json.dumps(_plan_payload(v2)))
    expected = (FIXTURES / "m10a-plan-canonical.json").read_bytes().removesuffix(b"\n")
    assert plan.canonical_bytes() == expected
    assert plan.digest() == "d64bec4959796a5e17b014ead2bcdc2dfd5be64fb097506f5a5163ec1bb51f29"
    assert ResolvedPlan.model_validate_json(plan.model_dump_json()) == plan
    v2["profile_name"] = "Renamed display label"
    v2["references"]["authentication"][0]["revision"] = "2026-12-22T23:00:00.123456-01:00"
    v2["modules"][0]["contract"]["capabilities"].reverse()
    equivalent = ResolvedPlan.model_validate_json(json.dumps(_plan_payload(v2)))
    assert equivalent.canonical_bytes() == expected


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("project_id",), str(UUID(int=42))),
        (("target_id",), str(UUID(int=42))),
        (("scope", "root"), "https://other.example.test/"),
        (("scope", "allow_private_networks"), True),
        (("configuration", "settings", "limits", "task_request_budget"), 3),
        (("configuration", "settings", "limits", "request_budget"), 5),
        (("configuration", "references", "source", "definition_digest"), "1" * 64),
        (("configuration", "references", "source", "revision"), "2026-12-24T00:00:00Z"),
        (("configuration", "references", "authentication", 0, "revision"), "2026-12-24T00:00:00Z"),
        (("configuration", "references", "authentication", 0, "method"), "basic"),
        (("configuration", "references", "endpoints", 0, "path"), "/new"),
        (("configuration", "modules", 0, "version"), "1.0.1"),
        (("configuration", "modules", 0, "checks"), ["another-check"]),
        (("configuration", "modules", 0, "contract", "modes"), ["active", "passive"]),
        (
            ("configuration", "modules", 0, "contract", "options", 0, "default"),
            [
                "00000000-0000-4000-8000-000000000002",
            ],
        ),
        (
            ("configuration", "settings", "modules", 0, "configuration", 0, "value"),
            [
                "00000000-0000-4000-8000-000000000002",
            ],
        ),
    ],
)
def test_plan_digest_changes_for_semantic_edits(
    v2: dict[str, Any], path: tuple[str | int, ...], value: object
) -> None:
    data = _plan_payload(v2)
    original = ResolvedPlan.model_validate_json(json.dumps(data))
    parent: Any = data
    for segment in path[:-1]:
        parent = parent[segment]
    parent[path[-1]] = value
    if path[:-1] == ("configuration", "settings", "limits"):
        v2["ceilings"][path[-1]] = value
    assert ResolvedPlan.model_validate_json(json.dumps(data)).digest() != original.digest()


def test_plan_endpoint_and_authentication_set_order_and_concurrency(v2: dict[str, Any]) -> None:
    _empty_v2(v2)
    for index in (3, 4):
        id_ = str(UUID(int=index))
        v2["endpoint_ids"].append(id_)
        v2["authentication_ids"].append(id_)
        v2["references"]["endpoints"].append(
            {"id": id_, "method": "GET", "path": f"/{index}", "approval": "approved"}
        )
        v2["references"]["authentication"].append(
            {"id": id_, "method": "bearer", "revision": "2026-12-23T00:00:00Z"}
        )
    data = _plan_payload(v2)
    original = ResolvedPlan.model_validate_json(json.dumps(data))
    for values in (
        v2["endpoint_ids"],
        v2["authentication_ids"],
        v2["references"]["endpoints"],
        v2["references"]["authentication"],
    ):
        values.reverse()
    assert ResolvedPlan.model_validate_json(json.dumps(data)) == original

    v2["ceilings"]["max_concurrency"] = 2
    with pytest.raises(ValidationError, match="effective execution ceilings"):
        ResolvedPlan.model_validate_json(json.dumps(data))
    v2["settings"]["limits"]["max_concurrency"] = 2
    assert ResolvedPlan.model_validate_json(json.dumps(data)).digest() != original.digest()


@pytest.mark.parametrize(
    ("current", "invalid"),
    [
        ('"format_version": 2', '"format_version": 1, "format_version": 2'),
        (
            '"requires_authentication": true',
            '"requires_authentication": false, "requires_authentication": true',
        ),
        ('"max_risk": 1', '"max_risk": 1.0'),
    ],
)
def test_plan_wire_rejects_duplicate_keys_and_risk_coercion(
    v2: dict[str, Any], current: str, invalid: str
) -> None:
    valid = json.dumps(_plan_payload(v2))
    assert current in valid
    with pytest.raises(ValidationError):
        ResolvedPlan.model_validate_json(valid.replace(current, invalid))
