"""Project-owned assessment profiles and immutable code-defined presets."""

from types import MappingProxyType
from typing import Annotated
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator, model_validator

from apimap.domain.assessment.modules import (
    Identifier,
    Mode,
    ModuleRegistry,
    Record,
    Risk,
    Setting,
    SnapshotRecord,
)
from apimap.domain.catalog import validate_description, validate_name


class ModuleSelection(SnapshotRecord):
    module_id: Identifier
    configuration: Annotated[tuple[Setting, ...], Field(max_length=32)] = ()

    @model_validator(mode="after")
    def validate_settings(self) -> "ModuleSelection":
        if len({entry.key for entry in self.configuration}) != len(self.configuration):
            raise ValueError("Assessment configuration keys must be unique.")
        return self

    def resolved(self, registry: ModuleRegistry) -> "ModuleSelection":
        return ModuleSelection(
            module_id=self.module_id,
            configuration=registry.configuration(
                self.module_id, {setting.key: setting.value for setting in self.configuration}
            ),
        )


class ExecutionLimits(SnapshotRecord):
    task_request_budget: Annotated[int, Field(ge=1, le=10_000)] = 25
    request_budget: Annotated[int, Field(ge=1, le=10_000)]
    max_concurrency: Annotated[int, Field(ge=1, le=32)]

    @model_validator(mode="after")
    def validate_budget(self) -> "ExecutionLimits":
        if self.max_concurrency > self.request_budget:
            raise ValueError("Concurrency cannot exceed the request budget.")
        return self


class ProfileSettings(SnapshotRecord):
    modules: Annotated[tuple[ModuleSelection, ...], Field(max_length=32)] = ()
    mode: Mode
    max_risk: Risk
    limits: ExecutionLimits

    @model_validator(mode="after")
    def validate_selections(self) -> "ProfileSettings":
        if len({module.module_id for module in self.modules}) != len(self.modules):
            raise ValueError("An assessment profile cannot select a module twice.")
        return self

    def resolved(
        self, registry: ModuleRegistry, *, check_contracts: bool = False
    ) -> "ProfileSettings":
        for selection in self.modules:
            declaration = (
                registry.execution_contract(selection.module_id)
                if check_contracts
                else registry.get(selection.module_id)
            )
            if self.mode not in declaration.modes or declaration.risk > self.max_risk:
                raise ValueError("A selected module is incompatible with the profile mode or risk.")
        return ProfileSettings(
            modules=tuple(selection.resolved(registry) for selection in self.modules),
            mode=self.mode,
            max_risk=self.max_risk,
            limits=self.limits,
        )


class ProfileDefinition(Record):
    name: str
    description: str | None = None
    settings: ProfileSettings

    _validate_name = field_validator("name")(validate_name)
    _validate_description = field_validator("description")(validate_description)


class CustomProfile(ProfileDefinition):
    id: UUID
    project_id: UUID
    created_at: AwareDatetime
    updated_at: AwareDatetime

    @model_validator(mode="after")
    def validate_timestamps(self) -> "CustomProfile":
        if self.updated_at < self.created_at:
            raise ValueError("Assessment profile update precedes creation.")
        return self


BUILTIN_PROFILES = MappingProxyType(
    {
        profile.name: profile
        for profile in (
            ProfileDefinition(
                name="safe",
                description="Passive assessment with a small request budget.",
                settings=ProfileSettings(
                    mode=Mode.PASSIVE,
                    max_risk=Risk.LOW,
                    limits=ExecutionLimits(request_budget=25, max_concurrency=1),
                ),
            ),
            ProfileDefinition(
                name="standard",
                description="Passive assessment with a larger request budget.",
                settings=ProfileSettings(
                    mode=Mode.PASSIVE,
                    max_risk=Risk.LOW,
                    limits=ExecutionLimits(request_budget=100, max_concurrency=4),
                ),
            ),
            ProfileDefinition(
                name="thorough",
                description="Active assessment settings for explicitly authorized use.",
                settings=ProfileSettings(
                    mode=Mode.ACTIVE,
                    max_risk=Risk.MODERATE,
                    limits=ExecutionLimits(request_budget=500, max_concurrency=8),
                ),
            ),
        )
    }
)


def builtin_profile(name: str) -> ProfileDefinition:
    try:
        return BUILTIN_PROFILES[name]
    except KeyError:
        raise ValueError("Unknown built-in assessment profile.") from None


def copy_builtin(name: str, custom_name: str) -> ProfileDefinition:
    source = builtin_profile(name)
    return ProfileDefinition.model_validate_json(
        ProfileDefinition(
            name=custom_name, description=source.description, settings=source.settings
        ).model_dump_json()
    )
