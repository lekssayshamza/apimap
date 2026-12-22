"""Coordinate independent inspectors without database or HTTP-client dependencies."""

from collections.abc import Awaitable, Callable

from apimap.discovery.inspection import inspect_resource
from apimap.domain.discovery import (
    Candidate,
    CandidateSource,
    DiscoveryLimits,
    DiscoveryMethod,
    DiscoveryResult,
    MethodOutcome,
    Resource,
    resolve_reference,
)
from apimap.domain.urls import InvalidURL, parse_url

Fetch = Callable[[str], Awaitable[Resource | None]]


async def discover(
    root: str, methods: tuple[DiscoveryMethod, ...], limits: DiscoveryLimits, fetch: Fetch
) -> DiscoveryResult:
    origin = parse_url(root).origin
    candidates: dict[tuple[str, str | None], Candidate] = {}
    assets: list[str] = []
    sitemaps = [origin + "/sitemap.xml"]
    seen: set[str] = set()
    outcomes: dict[DiscoveryMethod, MethodOutcome] = {}
    resources = downloaded = 0
    limited = False
    # Dependency order is fixed. Selecting JavaScript alone inspects root for asset references.
    selected = set(methods)
    if DiscoveryMethod.JAVASCRIPT in selected:
        selected.add(DiscoveryMethod.ROOT)
    for method in DiscoveryMethod:
        if method not in selected:
            continue
        urls = {
            DiscoveryMethod.ROOT: [root],
            DiscoveryMethod.ROBOTS: [origin + "/robots.txt"],
            DiscoveryMethod.SITEMAP: sitemaps,
            DiscoveryMethod.JAVASCRIPT: assets[: limits.max_assets],
        }[method]
        successful = errors = skipped = 0
        for url in dict.fromkeys(urls):
            if url in seen:
                skipped += 1
                continue
            if resources >= limits.max_resources or downloaded >= limits.max_total_bytes:
                limited = True
                skipped += 1
                continue
            seen.add(url)
            resources += 1
            resource = await fetch(url)
            if resource is None:
                errors += 1
                continue
            downloaded += len(resource.body)
            if downloaded > limits.max_total_bytes:
                limited = True
                errors += 1
                break
            try:
                references = inspect_resource(
                    method,
                    resource.body,
                    resource.content_type,
                    limits.max_candidates,
                    limits.parse_seconds,
                )
            except (ValueError, InvalidURL, SyntaxError):
                errors += 1
                continue
            successful += 1
            for reference in references:
                resolved = resolve_reference(resource.url, reference.value)
                if resolved is None:
                    continue
                if reference.category == "asset":
                    if len(assets) < limits.max_assets:
                        assets.append(resolved.text)
                    continue
                if reference.category == "sitemap":
                    if len(sitemaps) < limits.max_resources:
                        sitemaps.append(resolved.text)
                    continue
                public_url = resolved.origin + resolved.path
                identity = (public_url, reference.method)
                source = CandidateSource(
                    method=method, resource=resource.url, extraction=reference.extraction
                )
                previous = candidates.get(identity)
                if previous:
                    sources = tuple(dict.fromkeys((*previous.sources, source)))
                    candidates[identity] = previous.model_copy(update={"sources": sources})
                elif len(candidates) < limits.max_candidates:
                    candidates[identity] = Candidate(
                        url=public_url,
                        method=reference.method,
                        category=reference.category,
                        confidence="medium" if reference.method else "low",
                        sources=(source,),
                    )
                else:
                    limited = True
        outcomes[method] = MethodOutcome(
            status="PARTIAL"
            if errors and successful
            else "FAILED"
            if errors
            else "COMPLETED"
            if successful
            else "SKIPPED",
            resources=successful,
            errors=errors,
            skipped=skipped,
        )
    return DiscoveryResult(
        candidates=tuple(candidates.values()),
        outcomes=outcomes,
        resources=resources,
        downloaded_bytes=downloaded,
        limited=limited,
    )
