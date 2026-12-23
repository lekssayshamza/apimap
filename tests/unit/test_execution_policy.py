"""Explicit recovery and execution configuration validation."""

from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import pytest
from test_assessment_domain import scan as scan

from apimap.domain.assessment.execution import ExecutionOptions
from apimap.domain.assessment.scans import Scan, ScanStatus, ScanTask, TaskStatus


@pytest.mark.parametrize(
    ("seconds", "heartbeat", "concurrency"),
    [
        (0, 0.1, 1),
        (float("nan"), 0.1, 1),
        (3, 2, 1),
        (3, 0.1, 33),
    ],
)
def test_invalid_execution_options(seconds: float, heartbeat: float, concurrency: int) -> None:
    with pytest.raises(ValueError):
        ExecutionOptions(seconds, heartbeat, concurrency)


def test_recovery_preserves_attempts_and_exhaustion(scan: Scan) -> None:
    now = scan.created_at
    running = scan.transition(ScanStatus.QUEUED, now).transition(ScanStatus.RUNNING, now)
    task = ScanTask(uuid4(), scan.owner, scan.id, scan.configuration.modules[0], None)
    task = task.transition(running, TaskStatus.RUNNING, now)
    interrupted = running.transition(ScanStatus.INTERRUPTED, now + timedelta(seconds=1))
    pending = task.recover(interrupted, now + timedelta(seconds=1))
    resumed = interrupted.resume(now + timedelta(seconds=2))
    restarted = pending.transition(resumed, TaskStatus.RUNNING, now + timedelta(seconds=2))
    assert pending.attempt_count == 1 and restarted.attempt_count == 2
    assert restarted.started_at == task.started_at
    assert task.status == TaskStatus.RUNNING and interrupted.status == ScanStatus.INTERRUPTED
    exhausted = replace(task, attempt_count=16).recover(interrupted, now + timedelta(seconds=1))
    assert exhausted.status == TaskStatus.FAILED and exhausted.attempt_count == 16
    with pytest.raises(ValueError):
        running.resume(now)
    with pytest.raises(ValueError):
        task.recover(running, now)


def test_collector_rejects_undeclared_and_conflicting_results(scan: Scan) -> None:
    from apimap.application.assessment_execution import _Collector
    from apimap.domain.assessment.scans import CheckObservation, CheckResult, Outcome, ResultReason

    task = ScanTask(uuid4(), scan.owner, scan.id, scan.configuration.modules[0], None)
    collector = _Collector(task, ("secondary-check",))
    now = scan.created_at
    observation = CheckObservation(
        check_key="example-check",
        status=Outcome.PASSED,
        result=CheckResult(reason=ResultReason.EXPECTATION_MET),
        started_at=now,
        completed_at=now,
    )
    collector.add(observation)
    collector.add(observation)
    assert len(collector.pending) == 1
    with pytest.raises(ValueError, match="conflicting"):
        collector.add(observation.model_copy(update={"completed_at": now + timedelta(seconds=1)}))
    with pytest.raises(ValueError, match="undeclared"):
        collector.add(observation.model_copy(update={"check_key": "undeclared"}))
    collector.add(observation.model_copy(update={"check_key": "secondary-check"}))
    assert set(collector.pending) == {"example-check"}


@pytest.mark.parametrize("failed", [False, True])
def test_normal_heartbeat_shutdown_does_not_create_a_stop_cause(
    scan: Scan, monkeypatch: pytest.MonkeyPatch, failed: bool
) -> None:
    import asyncio

    from sqlalchemy.engine import make_url

    from apimap.application.assessment_execution import AssessmentExecutor, _ExecutionStop
    from apimap.domain.assessment.execution import ExecutionCancelled
    from apimap.infrastructure.database.session import DatabaseOptions
    from apimap.infrastructure.workspace import resolve_workspace

    async def exercise() -> None:
        sleeping = asyncio.Event()
        hold_timer = asyncio.Event()

        async def wait_for_shutdown(seconds: float) -> None:
            sleeping.set()
            await hold_timer.wait()

        monkeypatch.setattr(asyncio, "sleep", wait_for_shutdown)
        service = AssessmentExecutor(
            resolve_workspace(),
            DatabaseOptions(make_url("postgresql+psycopg://localhost/unused"), 5, 1, 0),
        )
        stopped = _ExecutionStop()
        failure = ExecutionCancelled("Persisted cancellation.")
        if failed:
            stopped.fail(failure)
        heartbeat = asyncio.create_task(
            service._heartbeat(scan, uuid4(), stopped, ExecutionOptions())
        )
        await sleeping.wait()
        heartbeat.cancel()
        with pytest.raises(asyncio.CancelledError):
            await heartbeat
        if failed:
            with pytest.raises(ExecutionCancelled) as raised:
                stopped.check()
            assert raised.value is failure
        else:
            assert not stopped.is_set()
            stopped.check()
            stopped.shutdown()
            with pytest.raises(asyncio.CancelledError):
                stopped.check()

    asyncio.run(exercise())
