"""Pure host, origin, and path policy for registered targets."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from apimap.domain.catalog import Status, Target
from apimap.domain.urls import (
    InvalidURL,
    NormalizedURL,
    normalize_host,
    normalize_path,
    parse_url,
    path_matches,
)


class Effect(StrEnum):
    ALLOW = "allow"
    EXCLUDE = "exclude"


class Category(StrEnum):
    HOST = "host"
    PATH = "path"


@dataclass(frozen=True)
class ScopeRule:
    id: UUID
    project_id: UUID
    target_id: UUID
    effect: Effect
    category: Category
    pattern: str
    enabled: bool
    created_at: datetime
    description: str | None


@dataclass(frozen=True)
class TargetScope:
    target: Target
    project_status: Status
    rules: tuple[ScopeRule, ...]


class Policy(StrEnum):
    INVALID_URL = "invalid_url"
    INACTIVE = "inactive"
    INVALID_SCOPE = "invalid_scope"
    HOST_EXCLUSION = "host_exclusion"
    PATH_EXCLUSION = "path_exclusion"
    ORIGIN_MISMATCH = "origin_mismatch"
    HOST_NOT_ALLOWED = "host_not_allowed"
    PATH_NOT_ALLOWED = "path_not_allowed"
    ROOT_HOST = "root_host"
    ROOT_SUBDOMAIN = "root_subdomain"
    HOST_RULE = "host_rule"
    PATH_RULE = "path_rule"


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    target_id: UUID
    policy: Policy
    reason: str
    normalized: NormalizedURL | None
    rule: ScopeRule | None = None

    @property
    def normalized_url(self) -> str | None:
        return self.normalized.text if self.normalized else None


def normalize_pattern(category: Category, value: str) -> str:
    if len(value) > 1024:
        raise InvalidURL("Scope patterns must fit within 1024 characters.")
    if category == Category.HOST:
        return normalize_host(value)[0]
    prefix = normalize_path(value).rstrip("/") or "/"
    if len(prefix) > 1024:
        raise InvalidURL("Normalized scope patterns must fit within 1024 characters.")
    return prefix


def _matched_path(rules: list[ScopeRule], path: str) -> ScopeRule | None:
    return max(
        (rule for rule in rules if path_matches(path, rule.pattern)),
        key=lambda rule: (len(rule.pattern), rule.pattern, rule.id),
        default=None,
    )


def evaluate_scope(scope: TargetScope, url: str) -> ScopeDecision:
    """Evaluate local configuration against a URL without performing I/O."""
    target = scope.target
    try:
        candidate = parse_url(url)
    except InvalidURL as error:
        return ScopeDecision(False, target.id, Policy.INVALID_URL, str(error), None)

    def decision(
        allowed: bool, policy: Policy, reason: str, rule: ScopeRule | None = None
    ) -> ScopeDecision:
        return ScopeDecision(allowed, target.id, policy, reason, candidate, rule)

    if scope.project_status != Status.ACTIVE or target.status != Status.ACTIVE:
        return decision(False, Policy.INACTIVE, "The project or target is archived.")
    if any(
        rule.project_id != target.project_id or rule.target_id != target.id for rule in scope.rules
    ):
        return decision(False, Policy.INVALID_SCOPE, "A scope rule belongs to a different target.")

    active = sorted((rule for rule in scope.rules if rule.enabled), key=lambda rule: rule.id)
    hosts = [
        rule for rule in active if rule.category == Category.HOST and rule.pattern == candidate.host
    ]
    paths = [rule for rule in active if rule.category == Category.PATH]
    excluded_host = next((rule for rule in hosts if rule.effect == Effect.EXCLUDE), None)
    if excluded_host:
        return decision(
            False, Policy.HOST_EXCLUSION, "The host is explicitly excluded.", excluded_host
        )
    excluded_path = _matched_path(
        [rule for rule in paths if rule.effect == Effect.EXCLUDE], candidate.path
    )
    if excluded_path:
        return decision(
            False, Policy.PATH_EXCLUSION, "The path matches an exclusion.", excluded_path
        )
    if (candidate.scheme, candidate.port) != (target.root.scheme, target.root.port):
        return decision(
            False, Policy.ORIGIN_MISMATCH, "The scheme or port differs from the target root."
        )

    allowed_host = next((rule for rule in hosts if rule.effect == Effect.ALLOW), None)
    if allowed_host:
        host_policy = Policy.HOST_RULE
        host_reason = "The host is explicitly allowed."
    elif candidate.host == target.root.host:
        host_policy = Policy.ROOT_HOST
        host_reason = "The hostname matches the target root."
    elif (
        target.include_subdomains
        and not target.root.is_ip
        and not candidate.is_ip
        and candidate.host.endswith("." + target.root.host)
    ):
        host_policy = Policy.ROOT_SUBDOMAIN
        host_reason = "The hostname is a subdomain of the target root."
    else:
        return decision(
            False, Policy.HOST_NOT_ALLOWED, "The hostname is outside the allowed hosts."
        )

    path_allows = [rule for rule in paths if rule.effect == Effect.ALLOW]
    if path_allows:
        allowed_path = _matched_path(path_allows, candidate.path)
        if allowed_path is None:
            return decision(
                False, Policy.PATH_NOT_ALLOWED, "The path matches no enabled path allow rule."
            )
        return decision(
            True,
            Policy.PATH_RULE,
            "The host is in scope and the path matches an allow rule.",
            allowed_path,
        )
    if not path_matches(candidate.path, target.root.path):
        return decision(False, Policy.PATH_NOT_ALLOWED, "The path is outside the target root path.")
    return decision(True, host_policy, host_reason, allowed_host)
