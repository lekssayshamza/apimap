"""Endpoint identity, bounded metadata, and offline review policy."""

import re
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from typing import Annotated
from unicodedata import category
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from apimap.domain.scope import Category, Effect, Policy, ScopeDecision, TargetScope, evaluate_scope
from apimap.domain.urls import InvalidURL, normalize_path

MAX_PATH = 2048
_TEMPLATE = re.compile(r"\{([A-Za-z0-9_][A-Za-z0-9_.-]{0,119})\}")
_PRIVATE_LABEL = re.compile(
    r"://|\b(?:bearer|basic)\s+[A-Za-z0-9_./+=-]{6,}|"
    r"\b(?:authorization|cookie|password|secret|api[-_ ]?key|(?:access[-_ ]?)?token)\s*[:=]|"
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|"
    r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)",
    re.IGNORECASE,
)


class Method(StrEnum):
    GET = "GET"
    HEAD = "HEAD"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    CONNECT = "CONNECT"
    OPTIONS = "OPTIONS"
    TRACE = "TRACE"
    PATCH = "PATCH"


class ReviewStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class SourceType(StrEnum):
    OPENAPI = "openapi"
    MANUAL = "manual"
    PASSIVE = "passive"


class ParameterLocation(StrEnum):
    PATH = "path"
    QUERY = "query"
    HEADER = "header"
    COOKIE = "cookie"


def public_label(value: str | None, *, limit: int) -> str | None:
    """Accept bounded public text and reject credential-like assignments or URLs."""
    if value is None:
        return None
    if (
        len(value) > limit
        or any(category(char) in {"Cc", "Cf", "Cs"} for char in value)
        or _PRIVATE_LABEL.search(value)
    ):
        raise ValueError(
            "Use short public metadata without URLs, credentials or control characters."
        )
    return value.strip() or None


def normalize_method(value: str) -> Method:
    if not value.isascii() or not value.isalpha():
        raise ValueError("Use a standard HTTP method such as GET or POST.")
    try:
        return Method(value.upper())
    except ValueError:
        raise ValueError("Unsupported HTTP method. Use a standard HTTP method.") from None


def _normalize_segment(segment: str) -> str:
    literals = _TEMPLATE.split(segment)
    if len(literals) == 1:
        return normalize_path("/" + segment)[1:]
    # Keep template boundaries while normalizing literal text with the existing path rules.
    result = []
    for index, part in enumerate(literals):
        if index % 2:
            result.append("{" + part + "}")
        else:
            result.append(normalize_path("/x" + part + "x")[2:-1])
    return "".join(result)


def normalize_endpoint_path(value: str) -> str:
    if (
        not value.startswith("/")
        or len(value) > MAX_PATH
        or "//" in value
        or any(char in value for char in "?#\\")
    ):
        raise InvalidURL("Use an absolute endpoint path without an authority, query or fragment.")
    try:
        result = "/".join(_normalize_segment(segment) for segment in value.split("/"))
    except InvalidURL:
        raise InvalidURL(
            "Invalid endpoint path or template. Use safe path segments and named braces."
        ) from None
    if len(result) > MAX_PATH:
        raise InvalidURL("The normalized endpoint path exceeds 2048 characters.")
    return result


@dataclass(frozen=True)
class EndpointKey:
    method: Method
    path: str

    @property
    def is_concrete_get(self) -> bool:
        return self.method == Method.GET and "{" not in self.path

    @classmethod
    def normalize(cls, method: str, path: str) -> "EndpointKey":
        return cls(normalize_method(method), normalize_endpoint_path(path))


SchemaRef = Annotated[str, Field(pattern=r"^#/components/schemas/[A-Za-z0-9_.-]+$", max_length=240)]
ParameterName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.$~\[\]-]+$", max_length=120)]
MediaName = Annotated[
    str, Field(pattern=r"^[A-Za-z0-9!#$&^_.+*-]+/[A-Za-z0-9!#$&^_.+*-]+$", max_length=120)
]
ResponseCode = Annotated[str, Field(pattern=r"^(?:[1-5](?:[0-9]{2}|XX)|default)$")]
TagName = Annotated[str, Field(min_length=1, max_length=120)]


class _Metadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class Parameter(_Metadata):
    name: ParameterName
    location: ParameterLocation
    required: bool = False
    schema_ref: SchemaRef | None = None


class Media(_Metadata):
    content_type: MediaName
    schema_ref: SchemaRef | None = None


class RequestBody(_Metadata):
    required: bool = False
    content: Annotated[tuple[Media, ...], Field(max_length=32)] = ()


class Response(_Metadata):
    status: ResponseCode
    content: Annotated[tuple[Media, ...], Field(max_length=32)] = ()


class OperationMetadata(_Metadata):
    parameters: Annotated[tuple[Parameter, ...], Field(max_length=128)] = ()
    request_body: RequestBody | None = None
    responses: Annotated[tuple[Response, ...], Field(max_length=64)] = ()
    tags: Annotated[tuple[TagName, ...], Field(max_length=32)] = ()
    deprecated: bool = False


@dataclass(frozen=True)
class Operation:
    key: EndpointKey
    summary: str | None = None
    operation_id: str | None = None
    metadata: OperationMetadata | None = None


@dataclass(frozen=True)
class SourceRecord:
    kind: SourceType
    identifier: str
    location: str | None = None
    document_hash: str | None = None
    document_title: str | None = None
    document_version: str | None = None


@dataclass(frozen=True)
class Registration:
    operation: Operation
    sources: tuple[SourceRecord, ...]


@dataclass(frozen=True)
class Endpoint:
    id: UUID
    project_id: UUID
    target_id: UUID
    operation: Operation
    review_status: ReviewStatus
    review_note: str | None
    reviewed_at: datetime | None
    reviewed_by: int | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class EndpointSource:
    id: UUID
    record: SourceRecord
    first_seen_at: datetime
    last_seen_at: datetime


def endpoint_scope(scope: TargetScope, key: EndpointKey) -> ScopeDecision:
    """Require scope coverage for all expansions of a named single-segment template."""
    if "{" not in key.path:
        return evaluate_scope(scope, scope.target.root.origin + key.path)
    segments = key.path.strip("/").split("/")
    first_template = next(index for index, segment in enumerate(segments) if "{" in segment)
    fixed_prefix = "/" + "/".join(segments[:first_template])
    decision = evaluate_scope(scope, scope.target.root.origin + fixed_prefix)
    if not decision.allowed:
        return decision
    for rule in scope.rules:
        if not (rule.enabled and rule.category == Category.PATH and rule.effect == Effect.EXCLUDE):
            continue
        excluded = rule.pattern.strip("/").split("/")
        if len(excluded) <= len(segments) and all(
            "{" in route or route == denied
            for route, denied in zip(segments, excluded, strict=False)
        ):
            return replace(
                decision,
                allowed=False,
                rule=rule,
                policy=Policy.PATH_EXCLUSION,
                reason="A possible expansion of this route overlaps an excluded path.",
            )
    return decision
