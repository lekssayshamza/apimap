"""Historical assessment snapshots, task identity, and outcome validation."""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Literal, Protocol, Self
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BeforeValidator,
    Field,
    PlainSerializer,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic.config import ExtraValues

from apimap.domain.assessment.authentication_details import AuthenticationDetail
from apimap.domain.assessment.header_details import HeaderDetail, HeaderRemediation
from apimap.domain.assessment.modules import (
    ApprovedEndpoint,
    Cancellation,
    Capability,
    ContractDetails,
    ExecutionContract,
    Identifier,
    Mode,
    ModuleRegistry,
    Record,
    RequestBudget,
    SafeHTTP,
    Setting,
    SnapshotRecord,
    TaskKind,
    Version,
)
from apimap.domain.assessment.profiles import ProfileSettings
from apimap.domain.authentication import AuthMethod
from apimap.domain.catalog import TargetContext, validate_name
from apimap.domain.endpoints import MAX_PATH, Method, normalize_endpoint_path
from apimap.domain.scope import Category, Effect, TargetScope, normalize_pattern
from apimap.domain.urls import parse_url

MAX_ENDPOINTS = 4096
MAX_AUTH_PROFILES = 16
MAX_SCOPE_RULES = 128
MAX_TASK_ATTEMPTS = 16


class PinnedModule(SnapshotRecord):
    module_id: Identifier
    version: Version
    checks: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=64)]
    task_kinds: Annotated[tuple[TaskKind, ...], Field(min_length=1, max_length=2)]
    max_authentication_profiles: Annotated[int, Field(ge=1, le=16)] | None = Field(
        default=None, exclude_if=lambda limit: limit is None
    )
    # None preserves historical plans whose declarations did not pin this prerequisite.
    requires_authentication: bool | None = Field(
        default=None, exclude_if=lambda required: required is None
    )
    contract: ContractDetails | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def validate_identity(self) -> "PinnedModule":
        if len(set(self.checks)) != len(self.checks) or len(set(self.task_kinds)) != len(
            self.task_kinds
        ):
            raise ValueError("Pinned checks and task kinds must be unique.")
        if self.requires_authentication is False and self.max_authentication_profiles is not None:
            raise ValueError("A pinned authentication limit requires authentication.")
        if "contract" in self.model_fields_set:
            self.execution_contract()
        return self

    def execution_contract(self) -> ExecutionContract:
        details = self.contract
        if details is None or self.requires_authentication is None:
            raise ValueError(
                "A complete module contract requires explicit authentication metadata."
            )
        return ExecutionContract(
            contract_version=details.contract_version,
            module_id=self.module_id,
            version=self.version,
            modes=details.modes,
            risk=details.risk,
            task_kinds=self.task_kinds,
            capabilities=details.capabilities,
            max_authentication_profiles=self.max_authentication_profiles,
            requires_authentication=self.requires_authentication,
            options=details.options,
            checks=self.checks,
        )


_SUBMICROSECOND_PRECISION = re.compile(r"[.,][0-9]{7}")
_AWARE_DATETIME = TypeAdapter(AwareDatetime)


def _parse_revision(value: object, info: ValidationInfo) -> object:
    if isinstance(value, str):
        if _SUBMICROSECOND_PRECISION.search(value):
            raise ValueError("Revision timestamps allow at most six fractional-second digits.")
        if info.mode == "json":
            # A before-validator hands Python values to the underlying datetime schema.
            return _AWARE_DATETIME.validate_json(json.dumps(value), strict=True)
    return value


def _utc_revision(value: datetime) -> datetime:
    try:
        return value.astimezone(UTC)
    except OverflowError:
        raise ValueError("Revision timestamp is outside the UTC datetime range.") from None


type RevisionTimestamp = Annotated[
    AwareDatetime,
    BeforeValidator(_parse_revision),
    AfterValidator(_utc_revision),
    PlainSerializer(
        lambda value: value.isoformat(timespec="microseconds").removesuffix("+00:00") + "Z",
        return_type=str,
        when_used="json",
    ),
]


class ProfileSourcePin(SnapshotRecord):
    kind: Literal["builtin", "custom"]
    definition_digest: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}\z")]
    revision: RevisionTimestamp | None

    @model_validator(mode="after")
    def validate_revision(self) -> "ProfileSourcePin":
        if (self.kind == "custom") != (self.revision is not None):
            raise ValueError("Only custom profile sources require a revision.")
        return self


class EndpointIdentityPin(SnapshotRecord):
    id: UUID
    method: Method
    path: Annotated[str, Field(min_length=1, max_length=MAX_PATH)]

    @field_validator("path")
    @classmethod
    def normalized_path(cls, path: str) -> str:
        if normalize_endpoint_path(path) != path:
            raise ValueError("Pinned endpoint paths must be normalized.")
        return path


class AuthenticationReferencePin(SnapshotRecord):
    id: UUID
    method: AuthMethod
    revision: RevisionTimestamp


class SnapshotReferences(SnapshotRecord):
    source: ProfileSourcePin
    endpoints: Annotated[tuple[EndpointIdentityPin, ...], Field(max_length=MAX_ENDPOINTS)]
    authentication: Annotated[
        tuple[AuthenticationReferencePin, ...], Field(max_length=MAX_AUTH_PROFILES)
    ]

    @field_validator("endpoints")
    @classmethod
    def order_endpoints(
        cls, pins: tuple[EndpointIdentityPin, ...]
    ) -> tuple[EndpointIdentityPin, ...]:
        return tuple(sorted(pins, key=lambda pin: pin.id))

    @field_validator("authentication")
    @classmethod
    def order_authentication(
        cls, pins: tuple[AuthenticationReferencePin, ...]
    ) -> tuple[AuthenticationReferencePin, ...]:
        return tuple(sorted(pins, key=lambda pin: pin.id))


class _DuplicateSnapshotKey(ValueError):
    pass


def _unique_snapshot_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise _DuplicateSnapshotKey
    return fields


_CHECKED_SNAPSHOT_JSON = object()


def _is_v2(version: object) -> bool:
    return type(version) is int and version == 2


class ScanSnapshot(SnapshotRecord):
    profile_name: str
    custom_profile_id: UUID | None
    settings: ProfileSettings
    modules: Annotated[tuple[PinnedModule, ...], Field(max_length=32)]
    endpoint_ids: Annotated[tuple[UUID, ...], Field(max_length=MAX_ENDPOINTS)]
    authentication_ids: Annotated[tuple[UUID, ...], Field(max_length=MAX_AUTH_PROFILES)]
    format_version: Literal[2] | None = Field(
        default=None, exclude_if=lambda version: version is None
    )
    references: SnapshotReferences | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    _validate_name = field_validator("profile_name")(validate_name)

    @classmethod
    def model_validate(
        cls,
        obj: object,
        *,
        strict: bool | None = None,
        extra: ExtraValues | None = None,
        from_attributes: bool | None = None,
        context: object = None,
        by_alias: bool | None = None,
        by_name: bool | None = None,
    ) -> Self:
        if isinstance(obj, (Mapping, ScanSnapshot)):
            version = obj.get("format_version") if isinstance(obj, Mapping) else obj.format_version
            if _is_v2(version):
                strict = True
                extra = "forbid"
        return super().model_validate(
            obj,
            strict=strict,
            extra=extra,
            from_attributes=from_attributes,
            context=context,
            by_alias=by_alias,
            by_name=by_name,
        )

    @classmethod
    def model_validate_json(
        cls,
        json_data: str | bytes | bytearray,
        *,
        strict: bool | None = None,
        extra: ExtraValues | None = None,
        context: object = None,
        by_alias: bool | None = None,
        by_name: bool | None = None,
    ) -> Self:
        # Check the original object pairs before Pydantic collapses duplicate keys.
        # Use the original JSON for Pydantic's strict JSON-mode validation.
        try:
            data = json.loads(json_data, object_pairs_hook=_unique_snapshot_object)
        except _DuplicateSnapshotKey:
            error = "Assessment snapshot JSON contains duplicate object keys."
        except (ValueError, RecursionError):
            error = "Invalid assessment snapshot JSON."
        else:
            # Risk is an IntEnum. The JSON decoder accepts bools/floats as enum
            # values even in strict mode, so check before that coercion.
            if isinstance(data, dict) and _is_v2(data.get("format_version")):
                settings = data.get("settings")
                if (
                    isinstance(settings, dict)
                    and "max_risk" in settings
                    and type(settings["max_risk"]) is not int
                ):
                    raise ValidationError.from_exception_data(
                        cls.__name__,
                        [
                            {
                                "type": "value_error",
                                "loc": ("settings", "max_risk"),
                                "input": None,
                                "ctx": {
                                    "error": "Snapshot format 2 requires an integer risk ceiling."
                                },
                            }
                        ],
                        hide_input=True,
                    )
                strict = True
                extra = "forbid"
                context = _CHECKED_SNAPSHOT_JSON
            return super().model_validate_json(
                json_data,
                strict=strict,
                extra=extra,
                context=context,
                by_alias=by_alias,
                by_name=by_name,
            )
        raise ValidationError.from_exception_data(
            cls.__name__,
            [{"type": "value_error", "input": None, "ctx": {"error": error}}],
            hide_input=True,
        ) from None

    @field_validator("format_version", mode="before")
    @classmethod
    def explicit_format_version(cls, version: object) -> object:
        # Instance revalidation sees the default None. Presence is checked below.
        if version is not None and not _is_v2(version):
            raise ValueError("Unsupported assessment snapshot format version.")
        return version

    @field_validator("endpoint_ids", "authentication_ids")
    @classmethod
    def order_references(cls, references: tuple[UUID, ...]) -> tuple[UUID, ...]:
        return tuple(sorted(references))

    @model_validator(mode="after")
    def validate_snapshot(self, info: ValidationInfo) -> "ScanSnapshot":
        if self.format_version is None and "format_version" in self.model_fields_set:
            raise ValueError("Unsupported assessment snapshot format version.")
        if tuple(module.module_id for module in self.modules) != tuple(
            selection.module_id for selection in self.settings.modules
        ):
            raise ValueError("Scan modules must match the profile selections.")
        if len(set(self.endpoint_ids)) != len(self.endpoint_ids) or len(
            set(self.authentication_ids)
        ) != len(self.authentication_ids):
            raise ValueError("Scan endpoint and authentication references must be unique.")
        for module in self.modules:
            limit = module.max_authentication_profiles
            if limit is not None and not 1 <= len(self.authentication_ids) <= limit:
                requirement = "exactly one" if limit == 1 else f"between 1 and {limit}"
                noun = "profile" if limit == 1 else "profiles"
                raise ValueError(
                    f"Module '{module.module_id}' requires {requirement} selected "
                    f"authentication {noun}."
                )
            if module.requires_authentication and not self.authentication_ids:
                raise ValueError(
                    f"Module '{module.module_id}' requires at least one selected "
                    "authentication profile."
                )
        if self.format_version == 2:
            if info.mode == "json" and info.context is not _CHECKED_SNAPSHOT_JSON:
                raise ValueError("Read format 2 JSON with ScanSnapshot.model_validate_json().")
            self._validate_modern_snapshot()
        elif "references" in self.model_fields_set or any(
            "contract" in module.model_fields_set for module in self.modules
        ):
            raise ValueError("Execution contracts and references require snapshot format 2.")
        if len(self.model_dump_json().encode()) > 384 * 1024:
            raise ValueError("The scan configuration snapshot exceeds its storage limit.")
        return self

    def _validate_modern_snapshot(self) -> None:
        if (
            "modules" not in self.settings.model_fields_set
            or "task_request_budget" not in self.settings.limits.model_fields_set
            or any(
                "configuration" not in selection.model_fields_set
                for selection in self.settings.modules
            )
        ):
            raise ValueError("Snapshot format 2 requires explicit resolved profile settings.")
        references = self.references
        if references is None:
            raise ValueError("Snapshot format 2 requires complete reference metadata.")
        if (references.source.kind == "custom") != (self.custom_profile_id is not None):
            raise ValueError("The source kind must match the historical profile reference.")
        if tuple(pin.id for pin in references.endpoints) != self.endpoint_ids:
            raise ValueError("Endpoint pins must match the selected endpoint UUIDs.")
        if tuple(pin.id for pin in references.authentication) != self.authentication_ids:
            raise ValueError("Authentication pins must match the selected authentication UUIDs.")
        # Paths have already passed the inventory's normalization rules.
        if len({(pin.method, pin.path) for pin in references.endpoints}) != len(
            references.endpoints
        ):
            raise ValueError("Pinned endpoint method and path pairs must be unique.")

        get_ids = {pin.id for pin in references.endpoints if pin.method == Method.GET}
        for module, selection in zip(self.modules, self.settings.modules, strict=True):
            contract = module.execution_contract()
            if self.settings.mode not in contract.modes or contract.risk > self.settings.max_risk:
                raise ValueError("The execution contract is incompatible with the profile.")
            if Capability.APPROVED_ENDPOINTS in contract.capabilities and not self.endpoint_ids:
                raise ValueError("A selected assessment module requires approved endpoints.")
            options = {option.key: option for option in contract.options}
            if options.keys() != {setting.key for setting in selection.configuration}:
                raise ValueError("Resolved configuration must match the pinned option keys.")
            for setting in selection.configuration:
                option = options[setting.key]
                if not option.accepts(setting.value):
                    raise ValueError("Resolved configuration violates the pinned option schema.")
                if isinstance(setting.value, tuple) and not get_ids.issuperset(setting.value):
                    raise ValueError("Configured endpoints must be pinned GET endpoints.")

    @classmethod
    def capture(
        cls,
        profile_name: str,
        custom_profile_id: UUID | None,
        settings: ProfileSettings,
        registry: ModuleRegistry,
        endpoint_ids: tuple[UUID, ...],
        authentication_ids: tuple[UUID, ...],
    ) -> "ScanSnapshot":
        settings = settings.resolved(registry)
        pinned = []
        for selection in settings.modules:
            declaration = registry.get(selection.module_id)
            if Capability.APPROVED_ENDPOINTS in declaration.capabilities and not endpoint_ids:
                raise ValueError("A selected assessment module requires approved endpoints.")
            declaration.validate_authentication_selection(authentication_ids)
            pinned.append(
                PinnedModule(
                    module_id=declaration.module_id,
                    version=declaration.version,
                    checks=declaration.checks,
                    task_kinds=declaration.task_kinds,
                    max_authentication_profiles=declaration.max_authentication_profiles,
                    requires_authentication=declaration.requires_authentication,
                )
            )
        return cls(
            profile_name=profile_name,
            custom_profile_id=custom_profile_id,
            settings=settings,
            modules=tuple(pinned),
            endpoint_ids=endpoint_ids,
            authentication_ids=authentication_ids,
        )

    def module(self, module_id: str) -> PinnedModule:
        for module in self.modules:
            if module.module_id == module_id:
                return module
        raise ValueError("The module is absent from the scan snapshot.")


class ScopeEntry(Record):
    id: UUID
    category: Category
    effect: Effect
    pattern: Annotated[str, StringConstraints(min_length=1, max_length=1024)]

    @model_validator(mode="after")
    def validate_pattern(self) -> "ScopeEntry":
        if normalize_pattern(self.category, self.pattern) != self.pattern:
            raise ValueError("Snapshot scope rules must be normalized.")
        return self


class ScopeSnapshot(Record):
    root: Annotated[str, StringConstraints(min_length=1, max_length=2048)]
    include_subdomains: bool
    allow_private_networks: bool
    allow_loopback: bool
    rules: Annotated[tuple[ScopeEntry, ...], Field(max_length=MAX_SCOPE_RULES)]

    @field_validator("root")
    @classmethod
    def normalized_root(cls, root: str) -> str:
        if parse_url(root, target_root=True).text != root:
            raise ValueError("The snapshot root URL must be normalized.")
        return root

    @classmethod
    def capture(cls, scope: TargetScope) -> "ScopeSnapshot":
        target = scope.target
        if any(
            rule.project_id != target.project_id or rule.target_id != target.id
            for rule in scope.rules
        ):
            raise ValueError("A scope rule belongs to a different target.")
        return cls(
            root=target.root.text,
            include_subdomains=target.include_subdomains,
            allow_private_networks=target.allow_private_networks,
            allow_loopback=target.allow_loopback,
            rules=tuple(
                ScopeEntry(
                    id=rule.id, effect=rule.effect, category=rule.category, pattern=rule.pattern
                )
                for rule in scope.rules
                if rule.enabled
            ),
        )


class AuthorizationSnapshot(Record):
    scope: ScopeSnapshot
    actor_uid: Annotated[int, Field(ge=0, le=2**32 - 1)]
    active_acknowledged_at: AwareDatetime | None

    @model_validator(mode="after")
    def validate_size(self) -> "AuthorizationSnapshot":
        if len(self.model_dump_json().encode()) > 192 * 1024:
            raise ValueError("The authorization snapshot exceeds its storage limit.")
        return self


class ScanStatus(StrEnum):
    CREATED = "created"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"


_SCAN_TRANSITIONS = {
    ScanStatus.CREATED: frozenset({ScanStatus.QUEUED, ScanStatus.FAILED, ScanStatus.CANCELLED}),
    ScanStatus.QUEUED: frozenset(
        {
            ScanStatus.RUNNING,
            ScanStatus.FAILED,
            ScanStatus.CANCELLED,
            ScanStatus.INTERRUPTED,
        }
    ),
    ScanStatus.RUNNING: frozenset(
        {
            ScanStatus.COMPLETED,
            ScanStatus.FAILED,
            ScanStatus.CANCELLED,
            ScanStatus.INTERRUPTED,
        }
    ),
}


class TaskStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


_TASK_TRANSITIONS = {
    TaskStatus.PENDING: frozenset({TaskStatus.RUNNING, TaskStatus.SKIPPED}),
    TaskStatus.RUNNING: frozenset({TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.SKIPPED}),
}


class ErrorCode(StrEnum):
    INTERNAL = "internal"
    POLICY = "policy"
    BUDGET = "budget"
    PREREQUISITE = "prerequisite"
    TRANSPORT = "transport"


def _transition(now: datetime, previous: datetime, failed: bool, error: ErrorCode | None) -> None:
    if now.utcoffset() is None or now < previous:
        raise ValueError("Transition timestamps must be timezone-aware and chronological.")
    if error is not None and (not failed or not isinstance(error, ErrorCode)):
        raise ValueError("Only failure transitions accept a recognized error code.")


@dataclass(frozen=True, slots=True)
class Scan:
    id: UUID
    owner: TargetContext
    assessment_profile_id: UUID | None
    configuration: ScanSnapshot
    authorization: AuthorizationSnapshot
    created_at: datetime
    status: ScanStatus = ScanStatus.CREATED
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_code: ErrorCode | None = None

    def __post_init__(self) -> None:
        if (
            self.assessment_profile_id is not None
            and self.assessment_profile_id != self.configuration.custom_profile_id
        ):
            raise ValueError("The live profile reference differs from the scan snapshot.")
        if (self.mode == Mode.ACTIVE) != (self.authorization.active_acknowledged_at is not None):
            raise ValueError("Active assessment plans require an authorization acknowledgment.")

    @property
    def mode(self) -> Mode:
        return self.configuration.settings.mode

    def resume(self, now: datetime) -> "Scan":
        if self.status != ScanStatus.INTERRUPTED:
            raise ValueError("Only interrupted scans can resume.")
        _transition(now, self.completed_at or self.created_at, False, None)
        return replace(
            self,
            status=ScanStatus.RUNNING,
            started_at=self.started_at or now,
            completed_at=None,
            error_code=None,
        )

    def transition(
        self, status: ScanStatus, now: datetime, error: ErrorCode | None = None
    ) -> "Scan":
        if not isinstance(status, ScanStatus) or status not in _SCAN_TRANSITIONS.get(
            self.status, ()
        ):
            raise ValueError("Invalid scan status transition.")
        _transition(now, self.started_at or self.created_at, status == ScanStatus.FAILED, error)
        return replace(
            self,
            status=status,
            error_code=error,
            started_at=now if status == ScanStatus.RUNNING else self.started_at,
            completed_at=None if status in _SCAN_TRANSITIONS else now,
        )


def task_key(module: PinnedModule, endpoint_id: UUID | None) -> str:
    subject = f"endpoint:{endpoint_id}" if endpoint_id is not None else "target"
    return f"{module.module_id}@{module.version}:{subject}"


@dataclass(frozen=True, slots=True)
class ScanTask:
    id: UUID
    owner: TargetContext
    scan_id: UUID
    module: PinnedModule
    endpoint_id: UUID | None
    status: TaskStatus = TaskStatus.PENDING
    attempt_count: int = 0
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_code: ErrorCode | None = None

    @property
    def kind(self) -> TaskKind:
        return TaskKind.TARGET if self.endpoint_id is None else TaskKind.ENDPOINT

    @property
    def key(self) -> str:
        return task_key(self.module, self.endpoint_id)

    def validate_scan(self, scan: Scan) -> None:
        if self.owner != scan.owner or self.scan_id != scan.id:
            raise ValueError("The task and scan have different ownership.")
        if self.module != scan.configuration.module(self.module.module_id):
            raise ValueError("The task module differs from the scan snapshot.")
        if self.kind not in self.module.task_kinds or (
            self.endpoint_id is not None and self.endpoint_id not in scan.configuration.endpoint_ids
        ):
            raise ValueError("The task subject is unavailable for this scan module.")

    def stop(self, now: datetime) -> "ScanTask":
        if self.status not in (TaskStatus.PENDING, TaskStatus.RUNNING):
            raise ValueError("Only unfinished tasks can be stopped.")
        _transition(now, self.started_at or now, False, None)
        return replace(self, status=TaskStatus.SKIPPED, completed_at=now, error_code=None)

    def recover(self, scan: Scan, now: datetime) -> "ScanTask":
        self.validate_scan(scan)
        if self.status != TaskStatus.RUNNING or scan.status != ScanStatus.INTERRUPTED:
            raise ValueError("Recovery requires an interrupted scan and running task.")
        _transition(now, self.started_at or scan.created_at, False, None)
        if self.attempt_count >= MAX_TASK_ATTEMPTS:
            return replace(
                self, status=TaskStatus.FAILED, completed_at=now, error_code=ErrorCode.INTERNAL
            )
        return replace(self, status=TaskStatus.PENDING, completed_at=None, error_code=None)

    def transition(
        self, scan: Scan, status: TaskStatus, now: datetime, error: ErrorCode | None = None
    ) -> "ScanTask":
        self.validate_scan(scan)
        if (
            scan.status != ScanStatus.RUNNING
            or scan.started_at is None
            or not isinstance(status, TaskStatus)
            or status not in _TASK_TRANSITIONS.get(self.status, ())
        ):
            raise ValueError("Invalid assessment task status transition.")
        if status == TaskStatus.RUNNING and self.attempt_count >= MAX_TASK_ATTEMPTS:
            raise ValueError(f"An assessment task cannot exceed {MAX_TASK_ATTEMPTS} attempts.")
        _transition(now, self.started_at or scan.started_at, status == TaskStatus.FAILED, error)
        return replace(
            self,
            status=status,
            error_code=error,
            attempt_count=self.attempt_count + int(status == TaskStatus.RUNNING),
            started_at=(self.started_at or now)
            if status == TaskStatus.RUNNING
            else self.started_at,
            completed_at=None if status == TaskStatus.RUNNING else now,
        )


class Outcome(StrEnum):
    PASSED = "passed"
    FINDING = "finding"
    INCONCLUSIVE = "inconclusive"
    SKIPPED = "skipped"
    ERROR = "error"


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ResultReason(StrEnum):
    EXPECTATION_MET = "expectation-met"
    EXPECTATION_UNMET = "expectation-unmet"
    INSUFFICIENT_DATA = "insufficient-data"
    PREREQUISITE_UNMET = "prerequisite-unmet"
    POLICY_DENIED = "policy-denied"
    BUDGET_EXHAUSTED = "budget-exhausted"
    TRANSPORT_ERROR = "transport-error"
    INTERNAL_ERROR = "internal-error"


_OUTCOME_REASONS = {
    Outcome.PASSED: (ResultReason.EXPECTATION_MET,),
    Outcome.FINDING: (ResultReason.EXPECTATION_UNMET,),
    Outcome.INCONCLUSIVE: (ResultReason.INSUFFICIENT_DATA,),
    Outcome.SKIPPED: (
        ResultReason.PREREQUISITE_UNMET,
        ResultReason.POLICY_DENIED,
        ResultReason.BUDGET_EXHAUSTED,
    ),
    Outcome.ERROR: (ResultReason.TRANSPORT_ERROR, ResultReason.INTERNAL_ERROR),
}


class CheckResult(Record):
    reason: ResultReason
    severity: Severity | None = None
    confidence: Confidence | None = None
    http_status: Annotated[int, Field(ge=100, le=599)] | None = None
    authenticated_http_status: Annotated[int, Field(ge=100, le=599)] | None = Field(
        default=None, exclude_if=lambda status: status is None
    )
    detail: HeaderDetail | AuthenticationDetail | None = None
    remediation: HeaderRemediation | None = None
    advertised_methods: Annotated[tuple[Method, ...], Field(max_length=9)] = ()

    @model_validator(mode="after")
    def unique_methods(self) -> "CheckResult":
        if len(set(self.advertised_methods)) != len(self.advertised_methods):
            raise ValueError("Advertised method evidence must be unique.")
        return self


class CheckObservation(Record):
    check_key: Identifier
    status: Outcome
    result: CheckResult
    started_at: AwareDatetime
    completed_at: AwareDatetime

    @model_validator(mode="after")
    def validate_outcome(self) -> "CheckObservation":
        if self.completed_at < self.started_at:
            raise ValueError("Check completion precedes its start.")
        if self.result.reason not in _OUTCOME_REASONS[self.status]:
            raise ValueError(
                f"Check reason '{self.result.reason}' is invalid for outcome '{self.status}'."
            )
        ratings = (self.result.severity, self.result.confidence)
        if self.status == Outcome.FINDING:
            if None in ratings:
                raise ValueError("A finding requires severity and confidence.")
        elif ratings != (None, None):
            raise ValueError("Only findings accept severity and confidence.")
        return self


@dataclass(frozen=True, slots=True)
class CheckExecution:
    id: UUID
    owner: TargetContext
    scan_id: UUID
    task_id: UUID
    module: PinnedModule
    observation: CheckObservation

    def validate_task(self, task: ScanTask) -> None:
        if (
            self.owner != task.owner
            or self.scan_id != task.scan_id
            or self.task_id != task.id
            or self.module != task.module
        ):
            raise ValueError("The check and task have different ownership or module identity.")
        if self.observation.check_key not in task.module.checks:
            raise ValueError("The check is absent from the pinned module version.")
        if (
            task.started_at is None
            or self.observation.started_at < task.started_at
            or (task.completed_at is not None and self.observation.completed_at > task.completed_at)
        ):
            raise ValueError("The check timestamps fall outside its task execution.")


class ResultCollector(Protocol):
    def add(self, observation: CheckObservation) -> None: ...


@dataclass(frozen=True, slots=True)
class ExecutionContext:
    target: TargetContext
    scope: ScopeSnapshot
    approved_endpoints: tuple[ApprovedEndpoint, ...]
    task_endpoint: ApprovedEndpoint | None
    configuration: tuple[Setting, ...]
    authentication_ids: tuple[UUID, ...]
    http: SafeHTTP
    budget: RequestBudget
    cancellation: Cancellation
    results: ResultCollector
    completed_check_keys: tuple[str, ...] = ()
