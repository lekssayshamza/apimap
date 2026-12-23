"""Trusted endpoint-level HTTP configuration inspection."""

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from apimap.domain.assessment.scans import ExecutionContext


class HTTPSecurityModule:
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
            module_id="http-methods-security-headers",
            version="1.0.0",
            name="HTTP Methods and Security Headers",
            description="Inspect OPTIONS advertisements and five security headers using GET.",
            modes=(Mode.PASSIVE, Mode.ACTIVE),
            risk=Risk.LOW,
            task_kinds=(TaskKind.ENDPOINT,),
            capabilities=(Capability.APPROVED_ENDPOINTS, Capability.SAFE_HTTP),
            options=(Option(key="endpoints", default=(), endpoint_selection=True),),
            checks=(
                "http-methods",
                "strict-transport-security",
                "content-security-policy",
                "x-content-type-options",
                "referrer-policy",
                "permissions-policy",
            ),
        )

    async def execute(self, context: "ExecutionContext") -> None:
        # Keep declaration registration independent of scan-model initialization.
        from apimap.domain.assessment.execution import BudgetExhausted, HTTPExecutionError
        from apimap.domain.assessment.header_details import HeaderDetail
        from apimap.domain.assessment.header_rules import assess_headers, assess_methods
        from apimap.domain.assessment.modules import ModuleRegistry
        from apimap.domain.assessment.scans import (
            CheckObservation,
            CheckResult,
            Outcome,
            ResultReason,
        )

        selected = ModuleRegistry((self,)).selected_endpoints(
            self.declaration.module_id,
            context.configuration,
            context.approved_endpoints,
        )
        endpoint = context.task_endpoint
        completed = set(context.completed_check_keys)
        if endpoint is None or endpoint.id not in selected or "{" in endpoint.route.path:
            now = datetime.now(UTC)
            detail = (
                HeaderDetail.GET_ONLY
                if endpoint is None or "{" in endpoint.route.path
                else HeaderDetail.UNSELECTED
            )
            for key in self.declaration.checks:
                if key not in completed:
                    context.results.add(
                        CheckObservation(
                            check_key=key,
                            status=Outcome.SKIPPED,
                            result=CheckResult(
                                reason=ResultReason.PREREQUISITE_UNMET, detail=detail
                            ),
                            started_at=now,
                            completed_at=now,
                        )
                    )
            return
        groups = (("http-methods",), self.declaration.checks[1:])
        for keys in groups:
            needed = tuple(key for key in keys if key not in completed)
            if not needed:
                continue
            if context.cancellation.is_set():
                raise asyncio.CancelledError
            start = datetime.now(UTC)
            try:
                if keys[0] == "http-methods":
                    response = await context.http.options(endpoint.id)
                    assessments = {"http-methods": assess_methods(response)}
                else:
                    response = await context.http.get(endpoint.id)
                    assessments = assess_headers(response)
            except (BudgetExhausted, HTTPExecutionError) as error:
                budget = isinstance(error, BudgetExhausted)
                assessments = {
                    key: (
                        Outcome.SKIPPED if budget else Outcome.ERROR,
                        CheckResult(
                            reason=ResultReason.BUDGET_EXHAUSTED
                            if budget
                            else ResultReason.TRANSPORT_ERROR,
                            detail=HeaderDetail.BUDGET if budget else HeaderDetail.TRANSPORT,
                        ),
                    )
                    for key in needed
                }
            for key in needed:
                outcome, result = assessments[key]
                context.results.add(
                    CheckObservation(
                        check_key=key,
                        status=outcome,
                        result=result,
                        started_at=start,
                        completed_at=datetime.now(UTC),
                    )
                )
