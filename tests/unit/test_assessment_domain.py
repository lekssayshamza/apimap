"""Validation and state transitions for the assessment domain."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from conftest import DeclarationOnlyModule
from pydantic import ValidationError

from apimap.domain.assessment.modules import Capability, ModuleDeclaration, ModuleRegistry, Option
from apimap.domain.assessment.profiles import (
    BUILTIN_PROFILES,
    ExecutionLimits,
    ModuleSelection,
    ProfileDefinition,
    ProfileSettings,
    builtin_profile,
    copy_builtin,
)
from apimap.domain.assessment.scans import (
    AuthorizationSnapshot,
    CheckExecution,
    CheckObservation,
    CheckResult,
    Confidence,
    ErrorCode,
    Outcome,
    ResultReason,
    Scan,
    ScanSnapshot,
    ScanStatus,
    ScanTask,
    ScopeSnapshot,
    Severity,
    TaskStatus,
    task_key,
)
from apimap.domain.catalog import TargetContext


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("module_id", "Example"),
        ("module_id", "a" * 64),
        ("module_id", "module\n"),
        ("module_id", "package.module"),
        ("version", "1.0"),
        ("version", "01.0.1"),
        ("version", "1234567.0.0"),
        ("version", "1.0.0\n"),
        ("checks", ("same", "same")),
        ("checks", ("UPPER",)),
        ("capabilities", ("filesystem",)),
        ("capabilities", (Capability.SELECTED_AUTHENTICATION,)),
        ("description", " "),
    ],
)
def test_invalid_declaration(
    assessment_module: DeclarationOnlyModule, field: str, value: object
) -> None:
    data = assessment_module.declaration.model_dump()
    data[field] = value
    with pytest.raises(ValidationError):
        ModuleDeclaration.model_validate(data)


def test_registry_validates_configuration_and_orders_modules(
    assessment_module: DeclarationOnlyModule,
) -> None:
    other = replace(
        assessment_module,
        declaration=assessment_module.declaration.model_copy(update={"module_id": "another"}),
    )
    registry = ModuleRegistry((assessment_module, other))
    assert registry.list() == (other.declaration, assessment_module.declaration)
    assert registry.get("example-module").checks == ("example-check", "secondary-check")
    assert registry.implementation("example-module") is assessment_module
    with pytest.raises(ValueError, match="Duplicate"):
        ModuleRegistry((assessment_module, assessment_module))
    with pytest.raises(ValueError, match="Unknown"):
        registry.get("missing")
    settings = registry.configuration("example-module", {"limit": 5})
    assert tuple((setting.key, setting.value) for setting in settings) == (
        ("enabled", True),
        ("limit", 5),
    )
    invalid_values: tuple[object, ...] = (True, 0, 6, "5", 1.5, [], {"a": 1})
    for value in invalid_values:
        with pytest.raises(ValueError, match="invalid type or value"):
            registry.configuration("example-module", {"limit": value})
    with pytest.raises(ValueError, match="unknown"):
        registry.configuration("example-module", {"token": "fixture"})
    with pytest.raises(ValidationError, match="bounds"):
        Option(key="bad", default=3, minimum=4, maximum=5)


def test_immutable_presets_and_custom_profile_validation(
    assessment_module: DeclarationOnlyModule,
) -> None:
    assert set(BUILTIN_PROFILES) == {"safe", "standard", "thorough"}
    safe = builtin_profile("safe")
    assert all(not profile.settings.modules for profile in BUILTIN_PROFILES.values())
    with pytest.raises(ValidationError, match="frozen"):
        field = "request_budget"
        setattr(safe.settings.limits, field, 2)
    clone = copy_builtin("safe", "  Example  ")
    assert clone.name == "Example"
    assert clone.settings == safe.settings and clone.settings is not safe.settings
    with pytest.raises(ValidationError, match="control characters"):
        copy_builtin("safe", "name\n")
    with pytest.raises(ValidationError):
        ProfileDefinition(name="ok", description="x" * 2001, settings=safe.settings)
    with pytest.raises(ValidationError):
        ExecutionLimits(request_budget=2, max_concurrency=3)
    selection = ModuleSelection(module_id="example-module")
    registry = ModuleRegistry((assessment_module,))
    data = safe.settings.model_dump()
    data["modules"] = (selection, selection)
    with pytest.raises(ValidationError, match="twice"):
        ProfileSettings.model_validate(data)
    data["modules"] = (selection,)
    assert ProfileSettings.model_validate(data).resolved(registry).modules[0].configuration
    active = builtin_profile("thorough").settings.model_copy(update={"modules": (selection,)})
    with pytest.raises(ValueError, match="incompatible"):
        active.resolved(registry)


@pytest.fixture
def scan(assessment_module: DeclarationOnlyModule) -> Scan:
    registry = ModuleRegistry((assessment_module,))
    settings = builtin_profile("safe").settings.model_copy(
        update={
            "modules": (ModuleSelection(module_id="example-module"),),
        }
    )
    snapshot = ScanSnapshot.capture("test", None, settings, registry, (uuid4(),), ())
    scope = ScopeSnapshot(
        root="https://example.test/",
        include_subdomains=False,
        allow_private_networks=False,
        allow_loopback=False,
        rules=(),
    )
    return Scan(
        uuid4(),
        TargetContext(uuid4(), uuid4()),
        None,
        snapshot,
        AuthorizationSnapshot(scope=scope, actor_uid=1, active_acknowledged_at=None),
        datetime.now(UTC),
    )


def test_scan_transitions_are_chronological_and_terminal(scan: Scan) -> None:
    now = scan.created_at
    with pytest.raises(ValueError, match="status"):
        scan.transition(ScanStatus.RUNNING, now)
    queued = scan.transition(ScanStatus.QUEUED, now)
    with pytest.raises(ValueError, match="chronological"):
        queued.transition(ScanStatus.RUNNING, now - timedelta(seconds=1))
    running = queued.transition(ScanStatus.RUNNING, now)
    completed = running.transition(ScanStatus.COMPLETED, now + timedelta(seconds=1))
    assert completed.started_at == now
    assert completed.completed_at == now + timedelta(seconds=1)
    assert completed.configuration is scan.configuration
    assert scan.status == ScanStatus.CREATED
    for end in (
        completed,
        running.transition(ScanStatus.INTERRUPTED, now),
        queued.transition(ScanStatus.CANCELLED, now),
        scan.transition(ScanStatus.FAILED, now, ErrorCode.POLICY),
    ):
        with pytest.raises(ValueError, match="status"):
            end.transition(ScanStatus.QUEUED, now)
    with pytest.raises(ValueError, match="error code"):
        running.transition(ScanStatus.COMPLETED, now, ErrorCode.INTERNAL)


def test_task_identity_transitions_and_ownership(scan: Scan) -> None:
    module = scan.configuration.modules[0]
    subject = scan.configuration.endpoint_ids[0]
    task = ScanTask(uuid4(), scan.owner, scan.id, module, subject)
    assert task.key == f"example-module@1.2.3:endpoint:{subject}"
    assert replace(task, id=uuid4()).key == task.key
    assert task_key(module, None) == "example-module@1.2.3:target"
    assert task_key(module.model_copy(update={"version": "1.2.4"}), subject) != task.key
    with pytest.raises(ValueError, match="ownership"):
        replace(task, owner=TargetContext(scan.owner.project_id, uuid4())).validate_scan(scan)
    with pytest.raises(ValueError, match="subject"):
        replace(task, endpoint_id=uuid4()).validate_scan(scan)
    now = scan.created_at
    with pytest.raises(ValueError, match="transition"):
        task.transition(scan, TaskStatus.RUNNING, now)
    running_scan = scan.transition(ScanStatus.QUEUED, now).transition(ScanStatus.RUNNING, now)
    with pytest.raises(ValueError, match="transition"):
        task.transition(running_scan, TaskStatus.COMPLETED, now)
    skipped = task.transition(running_scan, TaskStatus.SKIPPED, now)
    assert skipped.attempt_count == 0 and skipped.started_at is None
    running = task.transition(running_scan, TaskStatus.RUNNING, now)
    failed = running.transition(running_scan, TaskStatus.FAILED, now, ErrorCode.TRANSPORT)
    assert failed.attempt_count == 1 and failed.completed_at == now
    with pytest.raises(ValueError, match="transition"):
        failed.transition(running_scan, TaskStatus.RUNNING, now)


def test_task_attempt_limit_preserves_the_original_task(scan: Scan) -> None:
    now = scan.created_at
    running_scan = scan.transition(ScanStatus.QUEUED, now).transition(ScanStatus.RUNNING, now)
    # Exercise the counter boundary without introducing retry transitions.
    pending = ScanTask(
        uuid4(), scan.owner, scan.id, scan.configuration.modules[0], None, attempt_count=15
    )
    started = pending.transition(running_scan, TaskStatus.RUNNING, now)
    assert started.attempt_count == 16 and started.status == TaskStatus.RUNNING
    assert pending.status == TaskStatus.PENDING and pending.attempt_count == 15
    assert pending.started_at is None

    exhausted = replace(pending, attempt_count=16)
    with pytest.raises(ValueError, match="cannot exceed 16 attempts"):
        exhausted.transition(running_scan, TaskStatus.RUNNING, now)
    assert exhausted == replace(pending, attempt_count=16)


@pytest.mark.parametrize("status", list(Outcome))
@pytest.mark.parametrize("reason", list(ResultReason))
def test_check_outcome_requires_a_matching_reason(status: Outcome, reason: ResultReason) -> None:
    allowed = {
        Outcome.PASSED: {ResultReason.EXPECTATION_MET},
        Outcome.FINDING: {ResultReason.EXPECTATION_UNMET},
        Outcome.INCONCLUSIVE: {ResultReason.INSUFFICIENT_DATA},
        Outcome.SKIPPED: {
            ResultReason.PREREQUISITE_UNMET,
            ResultReason.POLICY_DENIED,
            ResultReason.BUDGET_EXHAUSTED,
        },
        Outcome.ERROR: {ResultReason.TRANSPORT_ERROR, ResultReason.INTERNAL_ERROR},
    }
    now = datetime.now(UTC)
    data = {
        "check_key": "example-check",
        "status": status,
        "result": CheckResult(
            reason=reason,
            severity=Severity.LOW if status == Outcome.FINDING else None,
            confidence=Confidence.HIGH if status == Outcome.FINDING else None,
        ),
        "started_at": now,
        "completed_at": now,
    }
    if reason in allowed[status]:
        assert CheckObservation.model_validate(data).result.reason == reason
    else:
        with pytest.raises(ValidationError, match=f"'{reason}' is invalid for outcome '{status}'"):
            CheckObservation.model_validate(data)


@pytest.mark.parametrize(
    ("status", "reason", "severity", "confidence", "message"),
    [
        (Outcome.FINDING, ResultReason.EXPECTATION_UNMET, Severity.LOW, None, "requires"),
        (Outcome.FINDING, ResultReason.EXPECTATION_UNMET, None, Confidence.HIGH, "requires"),
        (Outcome.PASSED, ResultReason.EXPECTATION_MET, Severity.LOW, None, "Only findings"),
        (Outcome.PASSED, ResultReason.EXPECTATION_MET, None, Confidence.HIGH, "Only findings"),
    ],
)
def test_check_outcome_requires_ratings_only_for_findings(
    status: Outcome,
    reason: ResultReason,
    severity: Severity | None,
    confidence: Confidence | None,
    message: str,
) -> None:
    now = datetime.now(UTC)
    with pytest.raises(ValidationError, match=message):
        CheckObservation(
            check_key="example-check",
            status=status,
            result=CheckResult(reason=reason, severity=severity, confidence=confidence),
            started_at=now,
            completed_at=now,
        )


def test_check_identity_and_closed_result_schema(scan: Scan) -> None:
    module = scan.configuration.modules[0]
    now = scan.created_at
    task = ScanTask(
        uuid4(),
        scan.owner,
        scan.id,
        module,
        None,
        status=TaskStatus.RUNNING,
        attempt_count=1,
        started_at=now,
    )
    result = CheckResult(reason=ResultReason.EXPECTATION_MET, http_status=200)
    observation = CheckObservation(
        check_key="example-check",
        status=Outcome.PASSED,
        result=result,
        started_at=now,
        completed_at=now,
    )
    check = CheckExecution(uuid4(), scan.owner, scan.id, task.id, module, observation)
    check.validate_task(task)
    with pytest.raises(ValueError, match="ownership"):
        replace(check, scan_id=uuid4()).validate_task(task)
    with pytest.raises(ValueError, match="absent"):
        replace(
            check, observation=observation.model_copy(update={"check_key": "undeclared"})
        ).validate_task(task)
    with pytest.raises(ValueError, match="timestamps"):
        check.validate_task(replace(task, started_at=now + timedelta(seconds=1)))
    with pytest.raises(ValidationError, match="severity and confidence"):
        CheckObservation(
            check_key="example-check",
            status=Outcome.FINDING,
            result=CheckResult(reason=ResultReason.EXPECTATION_UNMET),
            started_at=now,
            completed_at=now,
        )
    with pytest.raises(ValidationError, match="Extra"):
        CheckResult.model_validate({"reason": ResultReason.EXPECTATION_MET, "body": "secret"})
