"""Persist discovery lifecycle and bridge resource inspection to the secure transport."""

import asyncio
from contextlib import suppress
from datetime import UTC, datetime
from hashlib import sha256
from uuid import UUID

from apimap.application.catalog import Catalog
from apimap.discovery.engine import discover
from apimap.domain.catalog import Status, Target, TargetContext
from apimap.domain.discovery import (
    Candidate,
    DiscoveryLimits,
    DiscoveryMethod,
    DiscoveryResult,
    Resource,
    RunStatus,
)
from apimap.domain.endpoints import (
    EndpointKey,
    Operation,
    Registration,
    SourceRecord,
    SourceType,
    endpoint_scope,
)
from apimap.domain.scope import TargetScope, evaluate_scope
from apimap.domain.urls import NormalizedURL, parse_url
from apimap.infrastructure.database.discovery_repository import discovery_transaction
from apimap.infrastructure.http_transport import HTTPTransport, TransportError, TransportLimits
from apimap.shared.exceptions import ApimapError, InputError


def _discovery_host(target: Target, url: NormalizedURL) -> bool:
    root = target.root
    return url.host == root.host or (
        target.include_subdomains and not root.is_ip and url.host.endswith("." + root.host)
    )


class Discovery(Catalog):
    async def execute(
        self, target_name: str, methods: tuple[DiscoveryMethod, ...], limits: DiscoveryLimits
    ) -> dict[str, object]:
        if not methods:
            raise InputError("Select at least one discovery method.")
        async with discovery_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            target = await self._target(repository, project, target_name, active=True)
            identifier = await repository.create_run(target, methods, limits)
        context = TargetContext(project.id, target.id)
        extended = bool(set(methods) & {DiscoveryMethod.CRAWL, DiscoveryMethod.VALIDATE})

        def allowed_host(current: Target, url: NormalizedURL) -> bool:
            if extended:
                return url.origin == current.root.origin == target.root.origin
            return _discovery_host(current, url)

        saved: dict[tuple[str, str | None], Candidate] = {}

        async def checkpoint(result: DiscoveryResult) -> None:
            changed = tuple(
                candidate
                for candidate in result.candidates
                if saved.get((candidate.url, candidate.method)) != candidate
            )
            async with discovery_transaction(self._options) as repository:
                await self._project(repository, project.id, write=True)
                row = await repository.executable_run(project.id, identifier)
                await repository.save_candidates(row, changed)
                row.details = {
                    **row.details,
                    "resources": result.resources,
                    "candidates": len(result.candidates),
                    "downloaded_bytes": result.downloaded_bytes,
                    "outcomes": {
                        method: outcome.model_dump(mode="json")
                        for method, outcome in result.outcomes.items()
                    },
                }
            saved.update(((candidate.url, candidate.method), candidate) for candidate in changed)

        try:
            async with discovery_transaction(self._options) as repository:
                row = await repository.executable_run(project.id, identifier, pending=True)
                row.status = RunStatus.RUNNING

            transport = HTTPTransport(
                self.transport_scope,
                allow_url=allowed_host,
                max_total_bytes=limits.max_total_bytes,
                limits=TransportLimits(
                    max_response_bytes=limits.max_response_bytes,
                    request_budget=limits.max_resources,
                ),
            )

            async def fetch(url: str) -> Resource | None:
                current = await self.transport_scope(context)
                if (
                    current.target.status != Status.ACTIVE
                    or current.project_status != Status.ACTIVE
                ):
                    raise InputError("The project or target is no longer active.")
                before = transport.downloaded_bytes
                response = await transport.get(context, url)
                consumed = transport.downloaded_bytes - before
                if (
                    not extended
                    and consumed == 0
                    and (
                        response.error
                        not in {
                            TransportError.BYTE_BUDGET_EXHAUSTED,
                            TransportError.RESPONSE_TOO_LARGE,
                            TransportError.BUDGET_EXHAUSTED,
                        }
                        and (response.error or response.status != 200 or response.final_url is None)
                    )
                ):
                    # A lifecycle change during redirects is detected before another resource.
                    return None
                return Resource(
                    url=response.final_url or parse_url(url).origin + parse_url(url).path,
                    status=response.status or 0,
                    downloaded_bytes=consumed,
                    error=response.error.name if response.error else None,
                    content_type=response.content_type or "",
                    body=response.body,
                )

            result = await discover(
                target.root.text,
                methods,
                limits,
                fetch,
                **({"checkpoint": checkpoint} if extended else {}),
            )
            return await self._finish(context, identifier, result)
        except asyncio.CancelledError:
            with suppress(ApimapError):
                await asyncio.shield(self._terminate(context, identifier, RunStatus.CANCELLED))
            raise
        except Exception:
            with suppress(ApimapError):
                await self._terminate(context, identifier, RunStatus.FAILED)
            raise

    async def _terminate(self, context: TargetContext, identifier: UUID, status: RunStatus) -> None:
        async with discovery_transaction(self._options) as repository:
            row = await repository.run(context.project_id, identifier)
            if row is not None and row.status in {RunStatus.PENDING, RunStatus.RUNNING}:
                row.status = status
                row.finished_at = datetime.now(UTC)
                row.details = {**row.details, "error": "Execution ended before results committed."}
                repository.audit("discovery.finished", context.project_id, context.target_id)

    async def _finish(
        self, context: TargetContext, identifier: UUID, result: DiscoveryResult
    ) -> dict[str, object]:
        async with discovery_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            target = await self._target(repository, project, context.target_id, active=True)
            row = await repository.executable_run(project.id, identifier)
            scope = TargetScope(target, project.status, await repository.rules(target))
            registrations = []
            for candidate in result.candidates:
                if candidate.method is None:
                    continue
                parsed = parse_url(candidate.url)
                key = EndpointKey.normalize(candidate.method, parsed.path)
                if (
                    parsed.host != target.root.host
                    or not evaluate_scope(scope, candidate.url).allowed
                    or not endpoint_scope(scope, key).allowed
                ):
                    continue
                registrations.append(
                    Registration(
                        Operation(key),
                        tuple(
                            SourceRecord(
                                SourceType.PASSIVE,
                                sha256(
                                    f"{source.method}|{source.resource}|{source.extraction}|{candidate.url}".encode()
                                ).hexdigest(),
                                f"{source.method}:{source.resource}",
                            )
                            for source in candidate.sources
                        ),
                    )
                )
            persisted = await repository.register(target, tuple(registrations))
            await repository.save_candidates(row, result.candidates)
            errors = sum(outcome.errors for outcome in result.outcomes.values())
            successes = sum(outcome.resources for outcome in result.outcomes.values())
            row.status = (
                RunStatus.PARTIAL
                if successes and (errors or result.limited)
                else RunStatus.FAILED
                if errors and not successes
                else RunStatus.COMPLETED
            )
            row.finished_at = datetime.now(UTC)
            known = sum(candidate.method is not None for candidate in result.candidates)
            row.details = {
                **row.details,
                "resources": result.resources,
                "downloaded_bytes": result.downloaded_bytes,
                "candidates": len(result.candidates),
                "known_methods": known,
                "unknown_methods": len(result.candidates) - known,
                "endpoints_added": persisted.created,
                "endpoints_existing": persisted.deduplicated,
                "limited": result.limited,
                "outcomes": {
                    method: outcome.model_dump(mode="json")
                    for method, outcome in result.outcomes.items()
                },
            }
            repository.audit("discovery.finished", project.id, target.id)
            return repository.run_data(row)

    async def list_runs(self) -> list[dict[str, object]]:
        async with discovery_transaction(self._options) as repository:
            project = await self._project(repository)
            return await repository.runs(project.id)

    async def show_run(self, identifier: UUID) -> dict[str, object]:
        async with discovery_transaction(self._options) as repository:
            project = await self._project(repository)
            row = await repository.run(project.id, identifier)
            if row is None:
                raise InputError("Discovery run not found in this project.")
            return repository.run_data(row)

    async def list_candidates(self, identifier: UUID) -> list[dict[str, object]]:
        await self.show_run(identifier)
        async with discovery_transaction(self._options) as repository:
            project = await self._project(repository)
            return await repository.candidates(project.id, run_id=identifier)

    async def show_candidate(self, identifier: UUID) -> dict[str, object]:
        async with discovery_transaction(self._options) as repository:
            project = await self._project(repository)
            rows = await repository.candidates(project.id, candidate_id=identifier)
            if not rows:
                raise InputError("Discovery candidate not found in this project.")
            return rows[0]
