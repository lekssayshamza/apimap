"""Bounded inspection, breadth-first crawling, and explicit GET observation."""

from collections import deque
from collections.abc import Awaitable, Callable

from apimap.discovery.inspection import Reference, inspect_resource
from apimap.domain.discovery import (
    Candidate,
    CandidateSource,
    DiscoveryLimits,
    DiscoveryMethod,
    DiscoveryResult,
    MethodOutcome,
    Resource,
    Validation,
    resolve_reference,
)
from apimap.domain.endpoints import Method
from apimap.domain.urls import parse_url

Fetch = Callable[[str], Awaitable[Resource | None]]
Checkpoint = Callable[[DiscoveryResult], Awaitable[None]]


class _Discovery:
    def __init__(
        self,
        root: str,
        methods: tuple[DiscoveryMethod, ...],
        limits: DiscoveryLimits,
        fetch: Fetch,
        checkpoint: Checkpoint | None,
    ) -> None:
        self.root = root
        self.origin = parse_url(root).origin
        self.methods = set(methods)
        self.limits = limits
        self.fetch = fetch
        self.checkpoint = checkpoint
        self.extended = bool(self.methods & {DiscoveryMethod.CRAWL, DiscoveryMethod.VALIDATE})
        self.candidates: dict[tuple[str, Method | None], Candidate] = {}
        self.assets: list[str] = []
        self.sitemaps = [self.origin + "/sitemap.xml"]
        self.seen: set[str] = set()
        self.pages: deque[tuple[str, int]] = deque()
        self.page_urls: set[str] = set()
        self.form_urls: set[str] = set()
        self.outcomes: dict[DiscoveryMethod, MethodOutcome] = {}
        self.resources = self.downloaded = 0
        self.limited = False
        self.byte_limited = False

    def snapshot(self) -> DiscoveryResult:
        return DiscoveryResult(
            candidates=tuple(self.candidates.values()),
            outcomes=dict(self.outcomes),
            resources=self.resources,
            downloaded_bytes=self.downloaded,
            limited=self.limited,
        )

    async def progress(self) -> None:
        if self.checkpoint is not None:
            await self.checkpoint(self.snapshot())

    def enqueue_page(self, url: str, depth: int) -> None:
        public = parse_url(url)
        identity = public.origin + public.path
        if identity in self.page_urls:
            return
        if depth > self.limits.max_depth or len(self.page_urls) >= self.limits.max_pages:
            self.limited = True
            return
        self.page_urls.add(identity)
        self.pages.append((url, depth))

    def extract(self, resource: Resource, method: DiscoveryMethod, depth: int) -> None:
        references = inspect_resource(
            method,
            resource.body,
            resource.content_type,
            self.limits.max_candidates,
            self.limits.parse_seconds,
        )
        for reference in references:
            value = reference.value or (resource.url if reference.category == "form" else "")
            resolved = resolve_reference(resource.url, value)
            if resolved is None:
                continue
            # Same origin is stricter than hostname inclusion in the target scope.
            if self.extended and resolved.origin != self.origin:
                continue
            public_url = resolved.origin + resolved.path
            if reference.category == "asset":
                if resolved.text not in self.assets:
                    if len(self.assets) < self.limits.max_assets:
                        self.assets.append(resolved.text)
                    else:
                        self.limited = True
                continue
            if reference.category == "sitemap":
                if len(self.sitemaps) < self.limits.max_resources:
                    self.sitemaps.append(resolved.text)
                continue
            if reference.category == "navigation":
                self.enqueue_page(resolved.text, depth + 1)
                continue
            if reference.category == "form":
                self.form_urls.add(public_url)
            self.add_candidate(public_url, reference, resource.url, method)

    def add_candidate(
        self,
        url: str,
        reference: Reference,
        source_url: str,
        method: DiscoveryMethod,
    ) -> None:
        identity = (url, reference.method)
        source = CandidateSource(
            method=method, resource=source_url, extraction=reference.extraction
        )
        previous = self.candidates.get(identity)
        if previous is not None:
            sources = tuple(dict.fromkeys((*previous.sources, source)))
            self.candidates[identity] = previous.model_copy(update={"sources": sources})
        elif len(self.candidates) < self.limits.max_candidates:
            self.candidates[identity] = Candidate(
                url=url,
                method=reference.method,
                category=reference.category,
                confidence="medium" if reference.method else "low",
                sources=(source,),
            )
        else:
            self.limited = True

    async def retrieve(self, url: str, *, validation: bool = False) -> Resource | None:
        parsed = parse_url(url)
        identity = parsed.origin + parsed.path if self.extended else parsed.text
        if not validation and identity in self.seen:
            return None
        if (
            self.resources >= self.limits.max_resources
            or self.byte_limited
            or self.downloaded >= self.limits.max_total_bytes
        ):
            self.limited = True
            return None
        self.seen.add(identity)
        self.resources += 1
        resource = await self.fetch(url)
        if resource is None:
            return None
        received = resource.downloaded_bytes
        if received is None:
            received = len(resource.body)
        remaining = self.limits.max_total_bytes - self.downloaded
        self.downloaded += min(received, remaining)
        if resource.error == "BYTE_BUDGET_EXHAUSTED":
            self.byte_limited = True
        if resource.error in {"BYTE_BUDGET_EXHAUSTED", "RESPONSE_TOO_LARGE", "BUDGET_EXHAUSTED"}:
            self.limited = True
        if received > remaining or len(resource.body) > self.limits.max_response_bytes:
            self.limited = True
            self.byte_limited |= received > remaining
            return resource.model_copy(
                update={
                    "body": b"",
                    "error": "BYTE_BUDGET_EXHAUSTED"
                    if received > remaining
                    else "RESPONSE_TOO_LARGE",
                }
            )
        return resource

    async def inspect(self, url: str, method: DiscoveryMethod, depth: int = 0) -> None:
        outcome = self.outcomes.get(method, MethodOutcome(status="SKIPPED"))
        parsed = parse_url(url)
        identity = parsed.origin + parsed.path if self.extended else parsed.text
        if identity in self.seen or (
            self.resources >= self.limits.max_resources
            or self.byte_limited
            or self.downloaded >= self.limits.max_total_bytes
        ):
            self.limited |= identity not in self.seen
            self.outcomes[method] = outcome.model_copy(update={"skipped": outcome.skipped + 1})
            await self.progress()
            return
        resource = await self.retrieve(url)
        succeeded = False
        if resource is not None and resource.error is None and resource.status == 200:
            try:
                self.extract(resource, method, depth)
                succeeded = True
            except (ValueError, SyntaxError):
                pass
        resources = outcome.resources + int(succeeded)
        errors = outcome.errors + int(not succeeded)
        self.outcomes[method] = MethodOutcome(
            status="PARTIAL" if errors and resources else "COMPLETED" if resources else "FAILED",
            resources=resources,
            errors=errors,
        )
        await self.progress()

    async def validate(self) -> None:
        method = DiscoveryMethod.VALIDATE
        successes = errors = skipped = limited = 0
        for identity, candidate in tuple(self.candidates.items()):
            requested = False
            if candidate.method != Method.GET or candidate.url in self.form_urls:
                skipped += 1
            else:
                reason = None
                if self.resources >= self.limits.max_resources:
                    reason = "request_budget"
                elif self.byte_limited or self.downloaded >= self.limits.max_total_bytes:
                    reason = "byte_budget"
                requested = reason is None
                resource = None if reason else await self.retrieve(candidate.url, validation=True)
                if resource is not None and resource.error in {
                    "BYTE_BUDGET_EXHAUSTED",
                    "BUDGET_EXHAUSTED",
                }:
                    reason = (
                        "byte_budget"
                        if resource.error == "BYTE_BUDGET_EXHAUSTED"
                        else "request_budget"
                    )
                if reason:
                    observation = Validation(outcome="budget_limited", reason=reason)
                    skipped += 1
                    limited += 1
                    self.limited = True
                elif resource is None or resource.error is not None:
                    observation = Validation(
                        outcome="transport_error",
                        error=resource.error if resource else "FETCH_FAILED",
                    )
                    errors += 1
                else:
                    observation = Validation(
                        outcome="http_response",
                        status=resource.status,
                        content_type=resource.content_type or None,
                    )
                    successes += 1
                self.candidates[identity] = candidate.model_copy(update={"validation": observation})
            self.outcomes[method] = MethodOutcome(
                status="PARTIAL"
                if successes and (errors or limited)
                else "FAILED"
                if errors
                else "COMPLETED"
                if successes
                else "SKIPPED",
                resources=successes,
                errors=errors,
                skipped=skipped,
            )
            if requested:
                await self.progress()
        self.outcomes.setdefault(method, MethodOutcome(status="SKIPPED"))
        await self.progress()

    async def run(self) -> DiscoveryResult:
        selected = self.methods
        if selected & {DiscoveryMethod.JAVASCRIPT, DiscoveryMethod.CRAWL, DiscoveryMethod.VALIDATE}:
            selected.add(DiscoveryMethod.ROOT)
        for method in (DiscoveryMethod.ROOT, DiscoveryMethod.ROBOTS, DiscoveryMethod.SITEMAP):
            if method not in selected:
                continue
            urls = {
                DiscoveryMethod.ROOT: [self.root],
                DiscoveryMethod.ROBOTS: [self.origin + "/robots.txt"],
                DiscoveryMethod.SITEMAP: self.sitemaps,
            }[method]
            for url in dict.fromkeys(urls):
                if method == DiscoveryMethod.ROOT and DiscoveryMethod.CRAWL in selected:
                    self.enqueue_page(url, 0)
                    first, depth = self.pages.popleft()
                    await self.inspect(first, DiscoveryMethod.CRAWL, depth)
                else:
                    await self.inspect(url, method)
        if DiscoveryMethod.CRAWL in selected:
            while self.pages:
                url, depth = self.pages.popleft()
                if parse_url(url).origin + parse_url(url).path in self.form_urls:
                    continue
                await self.inspect(url, DiscoveryMethod.CRAWL, depth)
        if DiscoveryMethod.JAVASCRIPT in selected:
            for url in self.assets:
                await self.inspect(url, DiscoveryMethod.JAVASCRIPT)
        if DiscoveryMethod.VALIDATE in selected:
            await self.validate()
        return self.snapshot()


async def discover(
    root: str,
    methods: tuple[DiscoveryMethod, ...],
    limits: DiscoveryLimits,
    fetch: Fetch,
    checkpoint: Checkpoint | None = None,
) -> DiscoveryResult:
    return await _Discovery(root, methods, limits, fetch, checkpoint).run()
