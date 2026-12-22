"""Domain records and validation for projects and targets."""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from unicodedata import category, normalize
from uuid import UUID

from apimap.domain.urls import NormalizedURL


class Status(StrEnum):
    ACTIVE = "active"
    ARCHIVED = "archived"


@dataclass(frozen=True)
class Project:
    id: UUID
    slug: str
    name: str
    description: str | None
    status: Status
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None


@dataclass(frozen=True)
class Target:
    id: UUID
    project_id: UUID
    name: str
    root: NormalizedURL
    description: str | None
    status: Status
    include_subdomains: bool
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None
    allow_private_networks: bool = False
    allow_loopback: bool = False


@dataclass(frozen=True)
class TargetContext:
    project_id: UUID
    target_id: UUID


def identifier_uuid(value: str) -> UUID | None:
    try:
        return UUID(value)
    except ValueError:
        return None


def validate_name(value: str, *, target: bool = False) -> str:
    name = normalize("NFC", value.strip())
    if not 1 <= len(name) <= 120 or any(category(char) in {"Cc", "Cf", "Cs"} for char in value):
        raise ValueError("Names must contain 1 to 120 characters without control characters.")
    if target and identifier_uuid(name) is not None:
        raise ValueError("Choose a target name distinct from a UUID.")
    return name


def validate_description(value: str | None) -> str | None:
    if value is None:
        return None
    if len(value) > 2000 or any(category(char) in {"Cc", "Cf", "Cs"} for char in value):
        raise ValueError("Descriptions accept up to 2000 characters without control characters.")
    return value.strip() or None


def project_slug(name: str, explicit: str | None = None) -> str:
    if explicit is None:
        ascii_name = normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
        explicit = re.sub(r"[^a-z0-9]+", "-", ascii_name.lower()).strip("-")[:63].rstrip("-")
    if (
        len(explicit) > 63
        or re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", explicit) is None
        or identifier_uuid(explicit) is not None
    ):
        raise ValueError(
            "Use --slug with 1 to 63 lowercase ASCII letters, digits and internal hyphens. "
            "The slug must be distinct from a UUID."
        )
    return explicit
