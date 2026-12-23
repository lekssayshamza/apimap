"""Compare two explicitly authorized GET exchanges without receiving credentials."""

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from apimap.domain.assessment.scans import ExecutionContext


class AuthenticationAccessComparisonModule:
    def __init__(self) -> None:
        from apimap.domain.assessment.modules import (
            Capability,
            Mode,
            ModuleDeclaration,
            Option,
            Risk,
            TaskKind,
        )

        self.declaration = ModuleDeclaration(
            module_id="authentication-access-comparison",
            version="1.0.0",
            name="Authentication Access Comparison",
            description="Compare anonymous and explicitly authenticated GET response statuses.",
            modes=(Mode.ACTIVE,),
            risk=Risk.LOW,
            task_kinds=(TaskKind.ENDPOINT,),
            capabilities=(
                Capability.APPROVED_ENDPOINTS,
                Capability.SAFE_HTTP,
                Capability.SELECTED_AUTHENTICATION,
            ),
            max_authentication_profiles=1,
            options=(Option(key="endpoints", default=(), endpoint_selection=True),),
            checks=("authentication-access-comparison",),
        )

    async def execute(self, context: "ExecutionContext") -> None:
        from apimap.domain.assessment.authentication_details import AuthenticationDetail
        from apimap.domain.assessment.authentication_rules import compare_access
        from apimap.domain.assessment.execution import (
            BudgetExhausted,
            ExecutionDenied,
            HTTPExecutionError,
        )
        from apimap.domain.assessment.header_details import HeaderDetail
        from apimap.domain.assessment.modules import ModuleRegistry
        from apimap.domain.assessment.scans import (
            CheckObservation,
            CheckResult,
            Outcome,
            ResultReason,
        )
        from apimap.domain.endpoints import Method

        key = self.declaration.checks[0]
        if key in context.completed_check_keys:
            return
        selected = ModuleRegistry((self,)).selected_endpoints(
            self.declaration.module_id, context.configuration, context.approved_endpoints
        )
        endpoint = context.task_endpoint
        started = datetime.now(UTC)
        if (
            endpoint is None
            or endpoint.id not in selected
            or endpoint not in context.approved_endpoints
            or endpoint.route.method != Method.GET
            or "{" in endpoint.route.path
        ):
            outcome = Outcome.SKIPPED
            result = CheckResult(
                reason=ResultReason.PREREQUISITE_UNMET,
                detail=HeaderDetail.UNSELECTED
                if endpoint is not None and endpoint.id not in selected
                else HeaderDetail.GET_ONLY,
            )
        else:
            if len(context.authentication_ids) != 1:
                raise ExecutionDenied(
                    "This module requires exactly one selected authentication profile."
                )
            try:
                if context.cancellation.is_set():
                    raise asyncio.CancelledError
                anonymous = await context.http.get(endpoint.id)
                if context.cancellation.is_set():
                    raise asyncio.CancelledError
                authenticated = await context.http.get(
                    endpoint.id, authentication_id=context.authentication_ids[0]
                )
                if context.cancellation.is_set():
                    raise asyncio.CancelledError
                outcome, result = compare_access(
                    anonymous.status,
                    authenticated.status,
                    anonymous_redirected=anonymous.redirected,
                    authenticated_redirected=authenticated.redirected,
                )
            except (BudgetExhausted, HTTPExecutionError) as error:
                budget = isinstance(error, BudgetExhausted)
                outcome = Outcome.SKIPPED if budget else Outcome.ERROR
                result = CheckResult(
                    reason=ResultReason.BUDGET_EXHAUSTED
                    if budget
                    else ResultReason.TRANSPORT_ERROR,
                    detail=HeaderDetail.BUDGET if budget else AuthenticationDetail.TRANSPORT,
                )
        context.results.add(
            CheckObservation(
                check_key=key,
                status=outcome,
                result=result,
                started_at=started,
                completed_at=datetime.now(UTC),
            )
        )
