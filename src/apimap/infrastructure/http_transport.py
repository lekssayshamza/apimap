"""Explicit GET requests through current target scope and a validated connector."""

import asyncio
import re
import socket
import ssl
from base64 import b64encode
from collections.abc import Awaitable, Callable, Sequence
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from enum import StrEnum
from ipaddress import IPv6Address, ip_address
from math import isfinite
from time import monotonic
from urllib.parse import urljoin, urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult
from yarl import URL

from apimap.domain.authentication import AuthMethod, Credentials
from apimap.domain.catalog import Target, TargetContext
from apimap.domain.scope import TargetScope, evaluate_scope
from apimap.domain.urls import InvalidURL, NormalizedURL, parse_url, unsafe_text
from apimap.infrastructure.destination import DestinationDenied, validate_address
from apimap.infrastructure.installation import installed_distribution
from apimap.shared.exceptions import ApimapError

ScopeLoader = Callable[[TargetContext], Awaitable[TargetScope]]
AddressLookup = Callable[[str, int], Awaitable[Sequence[str]]]
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_MEDIA_TYPE = re.compile(r"[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+")


@dataclass(frozen=True)
class TransportLimits:
    connect_timeout: float = 5.0
    total_timeout: float = 15.0
    max_response_bytes: int = 1024 * 1024
    max_redirects: int = 3
    max_concurrency: int = 4
    min_host_interval: float = 0.25
    request_budget: int = 50
    max_header_bytes: int = 4096
    max_headers: int = 64

    def __post_init__(self) -> None:
        for value, minimum, maximum in (
            (self.max_response_bytes, 1, 8 * 1024 * 1024),
            (self.max_redirects, 0, 5),
            (self.max_concurrency, 1, 16),
            (self.request_budget, 1, 1000),
            (self.max_header_bytes, 256, 8192),
            (self.max_headers, 1, 128),
        ):
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError("Transport integer limits are outside the supported ranges.")
        for seconds, lower, upper in (
            (self.connect_timeout, 0.01, 30.0),
            (self.total_timeout, 0.01, 120.0),
            (self.min_host_interval, 0.0, 10.0),
        ):
            if isinstance(seconds, bool) or not isfinite(seconds) or not lower <= seconds <= upper:
                raise ValueError("Transport timing limits are outside the supported ranges.")


class TransportError(StrEnum):
    INVALID_URL = "Invalid request URL."
    POLICY_UNAVAILABLE = "The current target policy could not be loaded."
    SCOPE_DENIED = "The URL is outside current target scope."
    DESTINATION_DENIED = "A destination address is prohibited by target policy."
    DNS_FAILED = "The destination could not be resolved."
    BUDGET_EXHAUSTED = "The transport request budget is exhausted."
    CONNECT_TIMEOUT = "The connection attempt timed out."
    TIMEOUT = "The request timed out."
    TLS_FAILED = "The TLS connection could not be verified."
    HTTP_FAILED = "The HTTP exchange failed or returned an invalid response."
    BYTE_BUDGET_EXHAUSTED = "The cumulative response-byte budget is exhausted."
    RESPONSE_TOO_LARGE = "The response exceeds the configured size limit."
    CONTENT_ENCODING = "The server returned an unsupported content encoding."
    INVALID_REDIRECT = "The response has an invalid redirect location."
    REDIRECT_LOOP = "A redirect revisited a previously requested URL."
    REDIRECT_LIMIT = "The redirect limit is exhausted."
    AUTH_REDIRECT = "Authenticated redirects must stay on the original origin."
    AUTH_TLS_REQUIRED = "Authenticated requests require HTTPS except on literal loopback."
    DOWNGRADE = "Redirecting from HTTPS to HTTP is prohibited."


@dataclass(frozen=True)
class Redirect:
    url: str
    status: int


@dataclass(frozen=True)
class TransportResponse:
    final_url: str | None
    status: int | None
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    content_type: str | None
    body: bytes = field(repr=False)
    redirects: tuple[Redirect, ...]
    duration: float
    error: TransportError | None

    @property
    def redirected(self) -> bool:
        return bool(self.redirects)


@dataclass(frozen=True)
class AuthenticationResponse:
    status: int | None
    error: TransportError | None
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    content_type: str | None = None
    final_url: str | None = None
    redirected: bool = False


def _credential_headers(credentials: Credentials) -> tuple[tuple[str, str], ...]:
    match credentials.method:
        case AuthMethod.BEARER:
            return (("Authorization", "Bearer " + credentials.fields[0][1]),)
        case AuthMethod.BASIC:
            username, password = (value for _, value in credentials.fields)
            value = b64encode(f"{username}:{password}".encode()).decode("ascii")
            return (("Authorization", "Basic " + value),)
        case AuthMethod.COOKIE:
            name, value = credentials.fields[0]
            return (("Cookie", f"{name}={value}"),)
        case _:
            return credentials.fields


def _can_send_credentials(url: NormalizedURL) -> bool:
    if url.scheme == "https":
        return True
    if not url.is_ip:
        return False
    address = ip_address(url.host)
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


class _Failure(Exception):
    def __init__(self, error: TransportError) -> None:
        super().__init__(error.value)
        self.error = error


async def _system_lookup(host: str, port: int) -> Sequence[str]:
    resolved = await asyncio.get_running_loop().getaddrinfo(
        host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
    )
    hosts = []
    for family, _, _, _, address in resolved:
        destination = address[0]
        if (
            family not in {socket.AF_INET, socket.AF_INET6}
            or not isinstance(destination, str)
            or (len(address) == 4 and address[3] != 0)
        ):
            raise DestinationDenied("Invalid or scoped destination address.")
        hosts.append(destination)
    return hosts


def _allowed_address(value: str, target: Target) -> str:
    return str(
        validate_address(
            value,
            allow_private_networks=target.allow_private_networks,
            allow_loopback=target.allow_loopback,
        )
    )


class _PolicyResolver(AbstractResolver):
    def __init__(self, target: Target, lookup: AddressLookup) -> None:
        self._target = target
        self._lookup = lookup

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        addresses = await self._lookup(host, port)
        if not addresses:
            raise _Failure(TransportError.DNS_FAILED)
        validated = dict.fromkeys(_allowed_address(value, self._target) for value in addresses)
        return [
            ResolveResult(
                hostname=host,
                host=address,
                port=port,
                family=socket.AF_INET6 if ":" in address else socket.AF_INET,
                proto=socket.IPPROTO_TCP,
                flags=socket.AI_NUMERICHOST | socket.AI_NUMERICSERV,
            )
            for address in validated
        ]

    async def close(self) -> None:
        # The system lookup uses asyncio's resolver executor, which the loop owns.
        return


def _redirect_url(previous: NormalizedURL, location: str) -> NormalizedURL:
    # urljoin strips some control characters and may reinterpret malformed authorities.
    if not location or unsafe_text(location) or "\\" in location or "#" in location:
        raise InvalidURL("Invalid redirect location.")
    try:
        parts = urlsplit(location)
    except ValueError:
        raise InvalidURL("Invalid redirect location.") from None
    if parts.scheme:
        return parse_url(location)
    if location.startswith("//"):
        if not parts.netloc:
            raise InvalidURL("Invalid redirect authority.")
        return parse_url(f"{previous.scheme}:{location}")
    if "//" in parts.path:
        raise InvalidURL("Ambiguous redirect path.")
    if location.startswith("?"):
        return parse_url(f"{previous.origin}{previous.path}{location}")
    return parse_url(urljoin(previous.text, location))


@dataclass(frozen=True)
class _Hop:
    status: int
    headers: tuple[tuple[str, str], ...] = ()
    content_type: str | None = None
    body: bytes = field(default=b"", repr=False)
    location: str | None = field(default=None, repr=False)
    error: TransportError | None = None


@dataclass
class _ByteBudget:
    remaining: int
    consumed: int = 0


async def _read_response(
    response: aiohttp.ClientResponse,
    limit: int,
    budget: _ByteBudget | None = None,
    inspect_headers: bool = False,
) -> _Hop:
    if response.status in _REDIRECTS:
        locations = response.headers.getall("Location", [])
        if len(locations) != 1:
            return _Hop(response.status, error=TransportError.INVALID_REDIRECT)
        return _Hop(response.status, location=locations[0])

    media = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
    content_type = media if _MEDIA_TYPE.fullmatch(media) else None
    length = response.content_length
    allowance = min(limit, budget.remaining) if budget is not None else limit
    size_error = (
        TransportError.BYTE_BUDGET_EXHAUSTED
        if budget is not None and budget.remaining <= limit
        else TransportError.RESPONSE_TOO_LARGE
    )
    headers: list[tuple[str, str]] = []
    if content_type:
        headers.append(("Content-Type", content_type))
    if length is not None:
        headers.append(("Content-Length", str(length)))
    if inspect_headers:
        permitted = {
            "allow",
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
        }
        remaining = 16384
        for key, value in response.headers.items():
            if key.lower() in permitted:
                size = len(key.encode()) + len(value.encode())
                if size > remaining:
                    return _Hop(response.status, error=TransportError.RESPONSE_TOO_LARGE)
                remaining -= size
                headers.append((key, value))
    error = None
    body = bytearray()
    encoding = response.headers.getall("Content-Encoding", [])
    if encoding and [value.strip().lower() for value in encoding] != ["identity"]:
        error = TransportError.CONTENT_ENCODING
    elif length is not None and length > allowance:
        error = size_error
    else:
        while not response.content.at_eof():
            remaining = allowance - len(body)
            if remaining == 0:
                error = size_error
                break
            chunk = await response.content.read(min(65536, remaining))
            if not chunk:
                break
            if budget is not None:
                budget.remaining -= len(chunk)
                budget.consumed += len(chunk)
            body.extend(chunk)
    return _Hop(
        response.status,
        tuple(headers),
        content_type,
        bytes(body) if not error else b"",
        error=error,
    )


class HTTPTransport:
    """One event-loop-local request budget with an authoritative policy loader."""

    def __init__(
        self,
        load_scope: ScopeLoader,
        *,
        limits: TransportLimits = TransportLimits(),
        lookup: AddressLookup = _system_lookup,
        allow_url: Callable[[Target, NormalizedURL], bool] | None = None,
        max_total_bytes: int | None = None,
        admit_request: Callable[[], Awaitable[None]] | None = None,
        inspect_headers: bool = False,
        propagate_scope_errors: bool = False,
    ) -> None:
        if max_total_bytes is not None and (
            type(max_total_bytes) is not int or not 1 <= max_total_bytes <= 8 * 1024 * 1024
        ):
            raise ValueError("The cumulative response-byte budget is outside its supported range.")
        self._inspect_headers = inspect_headers
        self._propagate_scope_errors = propagate_scope_errors
        self._admit_request = admit_request
        self._byte_budget = _ByteBudget(max_total_bytes) if max_total_bytes is not None else None
        self._byte_lock = asyncio.Lock()
        self._load_scope = load_scope
        self._lookup = lookup
        self._allow_url = allow_url
        self._limits = limits
        self._slots = asyncio.Semaphore(limits.max_concurrency)
        self._next_request: dict[str, float] = {}
        self._requests = 0
        self._tls = ssl.create_default_context()
        self._user_agent = f"APIMAP/{installed_distribution().version}"

    @property
    def downloaded_bytes(self) -> int:
        """Body bytes consumed by a transport configured with a cumulative allowance."""
        return self._byte_budget.consumed if self._byte_budget is not None else 0

    async def _authorize(self, context: TargetContext, url: NormalizedURL) -> Target:
        while True:
            if self._requests >= self._limits.request_budget:
                raise _Failure(TransportError.BUDGET_EXHAUSTED)
            try:
                scope = await self._load_scope(context)
            except ApimapError:
                if self._propagate_scope_errors:
                    raise
                raise _Failure(TransportError.POLICY_UNAVAILABLE) from None
            target = scope.target
            if (target.project_id, target.id) != (context.project_id, context.target_id):
                raise _Failure(TransportError.POLICY_UNAVAILABLE)
            if not evaluate_scope(scope, url.text).allowed or (
                self._allow_url is not None and not self._allow_url(target, url)
            ):
                raise _Failure(TransportError.SCOPE_DENIED)

            # No await between accounting and admission, including across concurrent callers.
            now = monotonic()
            wait = self._next_request.get(url.host, now) - now
            if wait > 0:
                await asyncio.sleep(wait)
                continue
            if self._requests >= self._limits.request_budget:
                raise _Failure(TransportError.BUDGET_EXHAUSTED)
            if self._admit_request is not None:
                await self._admit_request()
            self._requests += 1
            self._next_request[url.host] = now + self._limits.min_host_interval
            return target

    async def _exchange(
        self, url: NormalizedURL, target: Target, headers: tuple[tuple[str, str], ...]
    ) -> _Hop:
        return await self._exchange_method(url, target, headers, options=False)

    async def _exchange_method(
        self,
        url: NormalizedURL,
        target: Target,
        headers: tuple[tuple[str, str], ...],
        *,
        options: bool,
    ) -> _Hop:
        if url.is_ip:
            # aiohttp bypasses its resolver for literals. Validate this exact numeric URL.
            _allowed_address(url.host, target)
        attempted = False

        async def send_once(
            request: aiohttp.ClientRequest, handler: aiohttp.ClientHandlerType
        ) -> aiohttp.ClientResponse:
            nonlocal attempted
            # Public middleware intercepts aiohttp's internal idempotent retry, too.
            if attempted:
                raise _Failure(TransportError.HTTP_FAILED)
            attempted = True
            return await handler(request)

        limits = self._limits
        connector = aiohttp.TCPConnector(
            resolver=_PolicyResolver(target, self._lookup),
            use_dns_cache=False,
            force_close=True,
            ssl=self._tls,
        )
        timeout = aiohttp.ClientTimeout(
            total=None,
            connect=limits.connect_timeout,
            sock_connect=limits.connect_timeout,
            ceil_threshold=60,
        )
        async with (
            aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                trust_env=False,
                cookie_jar=aiohttp.DummyCookieJar(),
                auto_decompress=False,
                headers={"User-Agent": self._user_agent, "Accept-Encoding": "identity"},
                middlewares=(send_once,),
                max_line_size=limits.max_header_bytes,
                max_field_size=limits.max_header_bytes,
                max_headers=limits.max_headers,
            ) as session,
            session.request(
                "OPTIONS" if options else "GET",
                URL(url.text, encoded=True),
                allow_redirects=False,
                headers=headers,
            ) as response,
        ):
            return await _read_response(
                response, limits.max_response_bytes, self._byte_budget, self._inspect_headers
            )

    async def get(self, context: TargetContext, url: str) -> TransportResponse:
        """Fetch one explicit URL and permitted redirects, with query-free diagnostics."""
        return await self._get(context, url)

    async def get_authenticated(
        self, context: TargetContext, url: str, credentials: Credentials
    ) -> AuthenticationResponse:
        """Perform one explicitly authenticated GET and return only its status and safe error."""
        response = await self._get(context, url, credentials=credentials)
        return AuthenticationResponse(
            response.status,
            response.error,
            response.headers if self._inspect_headers else (),
            response.content_type if self._inspect_headers else None,
            response.final_url if self._inspect_headers else None,
            response.redirected,
        )

    async def options(
        self, context: TargetContext, url: str, *, credentials: Credentials | None = None
    ) -> TransportResponse:
        """Send OPTIONS through the same per-hop authorization and accounting."""
        return await self._get(context, url, credentials=credentials, options=True)

    async def _get(
        self,
        context: TargetContext,
        url: str,
        *,
        credentials: Credentials | None = None,
        options: bool = False,
    ) -> TransportResponse:
        started = monotonic()
        final_url = None
        hop = None
        redirects: list[Redirect] = []
        error = None
        try:
            candidate = parse_url(url)
            if credentials is not None and not _can_send_credentials(candidate):
                raise _Failure(TransportError.AUTH_TLS_REQUIRED)
            headers = _credential_headers(credentials) if credentials is not None else ()
            seen = {candidate.text}
            async with (
                asyncio.timeout(self._limits.total_timeout),
                self._slots,
                self._byte_lock if self._byte_budget is not None else AsyncExitStack(),
            ):
                while True:
                    final_url = candidate.origin + candidate.path
                    hop = None
                    if self._byte_budget is not None and self._byte_budget.remaining == 0:
                        raise _Failure(TransportError.BYTE_BUDGET_EXHAUSTED)
                    target = await self._authorize(context, candidate)
                    hop = (
                        await self._exchange_method(candidate, target, headers, options=True)
                        if options
                        else await self._exchange(candidate, target, headers)
                    )
                    if hop.location is None:
                        error = hop.error
                        break
                    redirects.append(Redirect(final_url, hop.status))
                    if len(redirects) > self._limits.max_redirects:
                        raise _Failure(TransportError.REDIRECT_LIMIT)
                    try:
                        next_url = _redirect_url(candidate, hop.location)
                    except InvalidURL:
                        raise _Failure(TransportError.INVALID_REDIRECT) from None
                    if candidate.scheme == "https" and next_url.scheme != "https":
                        raise _Failure(TransportError.DOWNGRADE)
                    if credentials is not None and next_url.origin != candidate.origin:
                        raise _Failure(TransportError.AUTH_REDIRECT)
                    if next_url.text in seen:
                        raise _Failure(TransportError.REDIRECT_LOOP)
                    seen.add(next_url.text)
                    candidate = next_url
        except InvalidURL:
            error = TransportError.INVALID_URL
        except _Failure as failure:
            error = failure.error
        except DestinationDenied:
            error = TransportError.DESTINATION_DENIED
        except aiohttp.ConnectionTimeoutError:
            error = TransportError.CONNECT_TIMEOUT
        except TimeoutError:
            error = TransportError.TIMEOUT
        except aiohttp.ClientConnectorDNSError:
            error = TransportError.DNS_FAILED
        except (aiohttp.ClientSSLError, ssl.SSLError):
            error = TransportError.TLS_FAILED
        except (aiohttp.ClientError, OSError):
            error = TransportError.HTTP_FAILED

        return TransportResponse(
            final_url=final_url,
            status=hop.status if hop else None,
            headers=hop.headers if hop else (),
            content_type=hop.content_type if hop else None,
            body=hop.body if hop else b"",
            redirects=tuple(redirects),
            duration=monotonic() - started,
            error=error,
        )
