"""Authentication profile metadata and validation for credential inputs."""

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from unicodedata import category
from uuid import UUID

from apimap.domain.catalog import Status, validate_name
from apimap.domain.endpoints import public_label
from apimap.shared.exceptions import InputError

_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}")
_BEARER = re.compile(r"[A-Za-z0-9._~+/-]+=*")
_COOKIE = re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+")
_RESERVED = frozenset(
    {
        "authorization",
        "cookie",
        "host",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "transfer-encoding",
        "expect",
        "user-agent",
        "accept",
        "accept-encoding",
        "forwarded",
        "via",
        "origin",
        "referer",
        "range",
        "set-cookie",
        "http2-settings",
        "x-real-ip",
        "x-host",
        "x-original-url",
        "x-rewrite-url",
        "x-original-host",
        "x-http-method",
        "x-http-method-override",
        "x-method-override",
    }
)
_RESERVED_PREFIXES = ("proxy-", "content-", "x-forwarded-", "sec-")


class AuthMethod(StrEnum):
    BEARER = "bearer"
    API_KEY = "api-key"
    BASIC = "basic"
    HEADERS = "headers"
    COOKIE = "cookie"


@dataclass(frozen=True)
class Profile:
    id: UUID
    project_id: UUID
    target_id: UUID
    target_name: str
    name: str
    method: AuthMethod
    description: str | None
    role: str | None
    status: Status
    created_at: datetime
    updated_at: datetime


def profile_metadata(
    name: str, description: str | None, role: str | None
) -> tuple[str, str | None, str | None]:
    try:
        return (
            validate_name(name, target=True),
            public_label(description, limit=2000),
            public_label(role, limit=120),
        )
    except ValueError as error:
        raise InputError(str(error)) from None


@dataclass(frozen=True)
class Credentials:
    method: AuthMethod
    fields: tuple[tuple[str, str], ...] = field(repr=False)

    def __post_init__(self) -> None:
        expected = {
            AuthMethod.BEARER: ("token",),
            AuthMethod.BASIC: ("username", "password"),
        }.get(self.method)
        if expected is not None:
            if tuple(name for name, _ in self.fields) != expected:
                raise InputError("Supply the required fields for this authentication method.")
        elif self.method in {AuthMethod.API_KEY, AuthMethod.COOKIE}:
            if len(self.fields) != 1:
                raise InputError("Supply exactly one name and value.")
        elif self.method != AuthMethod.HEADERS or not 1 <= len(self.fields) <= 16:
            raise InputError("Supply between one and sixteen custom headers.")

        seen: set[str] = set()
        for name, value in self.fields:
            if (
                not value.strip()
                or len(value) > 2048
                or any(category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for char in value)
            ):
                raise InputError("Credential values must be nonempty and contain no controls.")
            if self.method == AuthMethod.BASIC:
                if name == "username" and ":" in value:
                    raise InputError("A Basic authentication username cannot contain a colon.")
                continue
            if not value.isascii() or not _HEADER.fullmatch(name):
                raise InputError("Use valid ASCII header or cookie names and values.")
            if self.method == AuthMethod.BEARER and not _BEARER.fullmatch(value):
                raise InputError("The Bearer token has an invalid format.")
            if self.method == AuthMethod.COOKIE and not _COOKIE.fullmatch(value):
                raise InputError("Use a cookie value without spaces or cookie delimiters.")
            if self.method in {AuthMethod.HEADERS, AuthMethod.API_KEY}:
                lowered = name.lower()
                if lowered in _RESERVED or lowered.startswith(_RESERVED_PREFIXES):
                    raise InputError("The header is reserved by the HTTP transport.")
                if lowered in seen:
                    raise InputError("Custom header names must be unique ignoring case.")
                if value != value.strip():
                    raise InputError("Header values cannot start or end with whitespace.")
                seen.add(lowered)
