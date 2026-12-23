"""Assessment declarations and the capability interface for trusted built-ins."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from apimap.domain.endpoints import EndpointKey

type Identifier = Annotated[
    str, StringConstraints(max_length=63, pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*\z")
]
type Version = Annotated[
    str, StringConstraints(pattern=r"^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}\z")
]
type SettingValue = bool | Annotated[int, Field(ge=0, le=100_000)]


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
    default: SettingValue
    minimum: Annotated[int, Field(ge=0, le=100_000)] | None = None
    maximum: Annotated[int, Field(ge=0, le=100_000)] | None = None

    @model_validator(mode="after")
    def validate_bounds(self) -> "Option":
        if type(self.default) is bool:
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
        if (
            Capability.SELECTED_AUTHENTICATION in self.capabilities
            and Capability.SAFE_HTTP not in self.capabilities
        ):
            raise ValueError("Selected authentication requires the safe HTTP capability.")
        return self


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


@dataclass(frozen=True, slots=True)
class ApprovedEndpoint:
    id: UUID
    route: EndpointKey


@dataclass(frozen=True, slots=True)
class ResponseMetadata:
    status: int


class SafeHTTP(Protocol):
    async def get(
        self, endpoint_id: UUID, *, authentication_id: UUID | None = None
    ) -> ResponseMetadata:
        """Get a concrete approved endpoint with a selected target-bound auth reference."""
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


BUILTIN_REGISTRY = ModuleRegistry()


if TYPE_CHECKING:
    from apimap.domain.assessment.scans import ExecutionContext
