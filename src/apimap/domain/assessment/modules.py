"""Assessment declarations and the capability interface for trusted built-ins."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from apimap.domain.endpoints import EndpointKey, Method

type Identifier = Annotated[
    str, StringConstraints(max_length=63, pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*\z")
]
type Version = Annotated[
    str, StringConstraints(pattern=r"^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}\z")
]
type SettingValue = (
    bool
    | Annotated[int, Field(ge=0, le=100_000)]
    | Annotated[tuple[UUID, ...], Field(max_length=128)]
)


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, hide_input_in_errors=True)


class Mode(StrEnum):
    PASSIVE = "passive"
    ACTIVE = "active"


class Risk(IntEnum):
    LOW = 1
    MODERATE = 2


class TaskKind(StrEnum):
    ENDPOINT = "endpoint"
    TARGET = "target"


class Capability(StrEnum):
    APPROVED_ENDPOINTS = "approved-endpoints"
    SAFE_HTTP = "safe-http"
    SELECTED_AUTHENTICATION = "selected-authentication"


class Setting(Record):
    key: Identifier
    value: SettingValue


class Option(Record):
    """The supported configuration types are switches and bounded integers."""

    key: Identifier
    endpoint_selection: bool = False
    default: SettingValue
    minimum: Annotated[int, Field(ge=0, le=100_000)] | None = None
    maximum: Annotated[int, Field(ge=0, le=100_000)] | None = None

    @model_validator(mode="after")
    def validate_bounds(self) -> "Option":
        if self.endpoint_selection:
            if (
                not isinstance(self.default, tuple)
                or self.minimum is not None
                or self.maximum is not None
            ):
                raise ValueError(
                    "Endpoint options require a bounded UUID tuple without integer bounds."
                )
            if len(set(self.default)) != len(self.default):
                raise ValueError("Endpoint option defaults must be unique.")
        elif isinstance(self.default, tuple):
            raise ValueError("UUID tuples require an endpoint-selection option.")
        elif type(self.default) is bool:
            if self.minimum is not None or self.maximum is not None:
                raise ValueError("Boolean options cannot declare numeric bounds.")
        elif (
            self.minimum is None
            or self.maximum is None
            or not self.minimum <= self.default <= self.maximum
        ):
            raise ValueError("Integer options require bounds that include the default.")
        return self

    def accepts(self, value: object) -> bool:
        if self.endpoint_selection:
            return (
                isinstance(value, tuple)
                and len(value) <= 128
                and all(isinstance(entry, UUID) for entry in value)
                and len(set(value)) == len(value)
            )
        return type(value) is type(self.default) and (
            type(value) is bool
            or (
                self.minimum is not None
                and self.maximum is not None
                and isinstance(value, int)
                and self.minimum <= value <= self.maximum
            )
        )


class ModuleDeclaration(Record):
    module_id: Identifier
    version: Version
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    description: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)
    ]
    modes: Annotated[tuple[Mode, ...], Field(min_length=1, max_length=2)]
    risk: Risk
    task_kinds: Annotated[tuple[TaskKind, ...], Field(min_length=1, max_length=2)]
    capabilities: Annotated[tuple[Capability, ...], Field(max_length=3)] = ()
    max_authentication_profiles: Annotated[int, Field(ge=1, le=16)] | None = None
    options: Annotated[tuple[Option, ...], Field(max_length=32)] = ()
    checks: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=64)]

    @model_validator(mode="after")
    def validate_declaration(self) -> "ModuleDeclaration":
        for values in (
            self.modes,
            self.task_kinds,
            self.capabilities,
            tuple(option.key for option in self.options),
            self.checks,
        ):
            if len(set(values)) != len(values):
                raise ValueError("Module declaration entries must be unique.")
        if sum(option.endpoint_selection for option in self.options) > 1:
            raise ValueError("A module can declare at most one endpoint-selection option.")
        if (
            Capability.SELECTED_AUTHENTICATION in self.capabilities
            and Capability.SAFE_HTTP not in self.capabilities
        ):
            raise ValueError("Selected authentication requires the safe HTTP capability.")
        if (
            self.max_authentication_profiles is not None
            and Capability.SELECTED_AUTHENTICATION not in self.capabilities
        ):
            raise ValueError("An authentication-selection limit requires selected authentication.")
        return self

    @property
    def requires_authentication(self) -> bool:
        return Capability.SELECTED_AUTHENTICATION in self.capabilities

    def validate_authentication_selection(self, ids: tuple[UUID, ...]) -> None:
        limit = self.max_authentication_profiles
        if limit is not None and not 1 <= len(ids) <= limit:
            requirement = "exactly one" if limit == 1 else f"between 1 and {limit}"
            noun = "profile" if limit == 1 else "profiles"
            raise ValueError(
                f"Module '{self.module_id}' requires {requirement} selected authentication {noun}."
            )
        if self.requires_authentication and not ids:
            raise ValueError("A selected assessment module requires an authentication profile.")


class ModuleRegistry:
    """An explicit set of trusted modules, indexed independently of persistence."""

    def __init__(self, modules: Iterable["AssessmentModule"] = ()) -> None:
        entries: dict[str, ModuleDeclaration] = {}
        implementations: dict[str, AssessmentModule] = {}
        for module in modules:
            declaration = ModuleDeclaration.model_validate_json(
                module.declaration.model_dump_json()
            )
            if declaration.module_id in entries:
                raise ValueError("Duplicate assessment module ID.")
            entries[declaration.module_id] = declaration
            implementations[declaration.module_id] = module
        self._entries = MappingProxyType(entries)
        self._implementations = MappingProxyType(implementations)

    def get(self, module_id: str) -> ModuleDeclaration:
        try:
            return self._entries[module_id]
        except KeyError:
            raise ValueError("Unknown assessment module ID.") from None

    def list(self) -> tuple[ModuleDeclaration, ...]:
        return tuple(self._entries[key] for key in sorted(self._entries))

    def implementation(self, module_id: str) -> "AssessmentModule":
        declaration = self.get(module_id)
        return self._implementations[declaration.module_id]

    def configuration(self, module_id: str, values: Mapping[str, object]) -> tuple[Setting, ...]:
        options = {option.key: option for option in self.get(module_id).options}
        if len(values) > len(options) or any(key not in options for key in values):
            raise ValueError("Configuration contains an unknown assessment option.")
        settings = []
        for key, option in sorted(options.items()):
            value = values.get(key, option.default)
            if not option.accepts(value):
                raise ValueError("Assessment option has an invalid type or value.")
            settings.append(Setting.model_validate({"key": key, "value": value}))
        return tuple(settings)

    def selected_endpoints(
        self,
        module_id: str,
        configuration: tuple[Setting, ...],
        endpoints: tuple["ApprovedEndpoint", ...],
    ) -> tuple[UUID, ...]:
        option = next(
            (option for option in self.get(module_id).options if option.endpoint_selection), None
        )
        if option is None:
            return tuple(endpoint.id for endpoint in endpoints)
        settings = dict((setting.key, setting.value) for setting in configuration)
        values = dict(
            (setting.key, setting.value) for setting in self.configuration(module_id, settings)
        )
        selected = values[option.key]
        if not isinstance(selected, tuple):
            raise ValueError("Endpoint selection must be a tuple of UUIDs.")
        eligible = tuple(
            endpoint.id for endpoint in endpoints if endpoint.route.method == Method.GET
        )
        if any(endpoint not in eligible for endpoint in selected):
            raise ValueError(
                "Configured endpoints must be approved GET endpoints in the scan snapshot."
            )
        return tuple(sorted(selected)) if selected else eligible


@dataclass(frozen=True, slots=True)
class ApprovedEndpoint:
    id: UUID
    route: EndpointKey


@dataclass(frozen=True, slots=True)
class ResponseMetadata:
    status: int
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    content_type: str | None = None
    https: bool = False
    hsts_host: bool = True
    redirected: bool = False


class SafeHTTP(Protocol):
    async def get(
        self, endpoint_id: UUID, *, authentication_id: UUID | None = None
    ) -> ResponseMetadata:
        """Get a concrete approved endpoint with a selected target-bound auth reference."""
        ...

    async def options(
        self, endpoint_id: UUID, *, authentication_id: UUID | None = None
    ) -> ResponseMetadata:
        """Inspect OPTIONS on the same approved GET endpoint identity."""
        ...


class RequestBudget(Protocol):
    @property
    def remaining(self) -> int:
        """Available requests. The HTTP port is responsible for metering."""
        ...


class Cancellation(Protocol):
    def is_set(self) -> bool: ...


class AssessmentModule(Protocol):
    @property
    def declaration(self) -> ModuleDeclaration: ...

    async def execute(self, context: "ExecutionContext") -> None: ...


def _builtin_registry() -> ModuleRegistry:
    # Registration happens after the contract is initialized.
    from apimap.assessment.authentication_access import AuthenticationAccessComparisonModule
    from apimap.assessment.http_security import HTTPSecurityModule

    return ModuleRegistry((AuthenticationAccessComparisonModule(), HTTPSecurityModule()))


BUILTIN_REGISTRY = _builtin_registry()


if TYPE_CHECKING:
    from apimap.domain.assessment.scans import ExecutionContext
