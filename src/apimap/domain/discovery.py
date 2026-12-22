"""Bounded discovery records and configuration without I/O dependencies."""

from enum import StrEnum
from urllib.parse import urljoin

from pydantic import BaseModel, ConfigDict, Field, field_validator

from apimap.domain.endpoints import Method
from apimap.domain.urls import NormalizedURL, parse_url, unsafe_text


class DiscoveryMethod(StrEnum):
    ROOT = "root"
    ROBOTS = "robots"
    SITEMAP = "sitemap"
    JAVASCRIPT = "javascript"


class RunStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class DiscoveryLimits(Record):
    max_resources: int = Field(default=15, ge=1, le=50)
    max_candidates: int = Field(default=500, ge=1, le=2000)
    max_assets: int = Field(default=5, ge=0, le=20)
    max_response_bytes: int = Field(default=262144, ge=1024, le=1048576)
    max_total_bytes: int = Field(default=2097152, ge=1024, le=8388608)
    parse_seconds: float = Field(default=1, ge=0.01, le=3, allow_inf_nan=False)


def _public_url(value: str) -> str:
    parsed = parse_url(value.partition("#")[0])
    return parsed.origin + parsed.path


class CandidateSource(Record):
    method: DiscoveryMethod
    resource: str
    extraction: str

    _redact_resource = field_validator("resource")(_public_url)


class Candidate(Record):
    url: str
    method: Method | None = None
    category: str
    confidence: str
    sources: tuple[CandidateSource, ...]

    _redact_url = field_validator("url")(_public_url)


class Resource(Record):
    url: str
    content_type: str
    body: bytes = Field(repr=False)


class MethodOutcome(Record):
    status: str
    resources: int = 0
    errors: int = 0
    skipped: int = 0


class DiscoveryResult(Record):
    candidates: tuple[Candidate, ...]
    outcomes: dict[DiscoveryMethod, MethodOutcome]
    resources: int
    downloaded_bytes: int
    limited: bool


def resolve_reference(base: str, value: str) -> NormalizedURL | None:
    if not value or unsafe_text(value) or "\\" in value:
        return None
    location = value.partition("#")[0]
    if not location:
        return None
    try:
        parsed = parse_url(urljoin(base, location))
        return parsed if len(parsed.origin + parsed.path) <= 2048 else None
    except ValueError:
        return None
