"""Strict, offline normalization for URLs used by the scope evaluator."""

import re
from dataclasses import dataclass, field
from ipaddress import IPv6Address, ip_address
from string import ascii_letters, digits
from unicodedata import category, normalize
from urllib.parse import quote, unquote_to_bytes, urlsplit

import idna

_DEFAULT_PORTS = {"http": 80, "https": 443}
_AUTHORITY = re.compile(r"(?:\[(?P<ipv6>[^\[\]]+)\]|(?P<host>[^:\[\]]+))(?::(?P<port>[0-9]{1,5}))?")
_NUMERIC_LABEL = re.compile(r"(?:[0-9]+|0[xX][0-9a-fA-F]*)")
_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")
_BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_UNRESERVED = ascii_letters + digits + "-._~"
_PATH_SAFE = "/!$&'()*+,:=@"
_QUERY_SAFE = _PATH_SAFE + "?;%[]"
_MAX_URL = 8192


class InvalidURL(ValueError):
    """An unsafe or unsupported URL component, with a value-free explanation."""


@dataclass(frozen=True)
class NormalizedURL:
    scheme: str
    host: str
    port: int
    path: str
    is_ip: bool
    query: str = field(default="", repr=False)

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port == _DEFAULT_PORTS[self.scheme] else f":{self.port}"
        return f"{self.scheme}://{host}{port}"

    @property
    def text(self) -> str:
        query = f"?{self.query}" if self.query else ""
        return f"{self.origin}{self.path}{query}"


def unsafe_text(value: str) -> bool:
    return any(char.isspace() or category(char) in {"Cc", "Cf", "Cs"} for char in value)


def normalize_host(value: str) -> tuple[str, bool]:
    """Canonicalize a bare DNS hostname or IP literal without looking it up."""
    if not value or unsafe_text(value) or any(char in value for char in "%/@\\?#"):
        raise InvalidURL(
            "Enter a bare hostname or IP address without credentials, a port or a URL."
        )
    if value.startswith("[") and value.endswith("]"):
        try:
            return str(IPv6Address(value[1:-1])), True
        except ValueError:
            raise InvalidURL("Invalid bracketed IPv6 address.") from None

    try:
        return str(ip_address(value)), True
    except ValueError:
        if ":" in value:
            raise InvalidURL("Invalid IP literal or hostname with a port.") from None

    try:
        hostname = idna.encode(value, uts46=True, transitional=False, std3_rules=True).decode(
            "ascii"
        )
    except idna.IDNAError:
        raise InvalidURL("Invalid DNS hostname.") from None
    hostname = hostname.removesuffix(".")
    if _NUMERIC_LABEL.fullmatch(hostname.rsplit(".", 1)[-1]):
        # Accept dotted-decimal IPv4 and reject alternate browser numeric host forms.
        try:
            if value.removesuffix(".") == hostname:
                return str(ip_address(hostname)), True
        except ValueError:
            pass
        raise InvalidURL("Use a canonical dotted-decimal IPv4 address.")
    return hostname, False


def normalize_path(value: str) -> str:
    """Canonicalize path octets and reject ambiguous path separators and traversal."""
    if not value.startswith("/") or _BAD_ESCAPE.search(value):
        raise InvalidURL("Use an absolute path and valid percent escapes.")
    escaped_bytes = (int(escape, 16) for escape in _ESCAPE.findall(value))
    if any(byte < 128 and chr(byte) not in _UNRESERVED for byte in escaped_bytes):
        raise InvalidURL(
            "Encoded ASCII path characters must be letters, digits or unreserved signs."
        )
    try:
        decoded = unquote_to_bytes(value).decode("utf-8")
    except (UnicodeDecodeError, UnicodeEncodeError):
        raise InvalidURL("Path encoding must be valid UTF-8.") from None
    if (
        unsafe_text(decoded)
        or normalize("NFKC", decoded) != decoded
        or "//" in decoded
        or any(part in {".", ".."} for part in decoded.split("/"))
        or any(char.isascii() and char not in _UNRESERVED + _PATH_SAFE for char in decoded)
    ):
        raise InvalidURL("The path contains ambiguous characters, separators or dot segments.")
    return quote(decoded, safe=_PATH_SAFE)


def parse_url(value: str, *, target_root: bool = False) -> NormalizedURL:
    """Parse one HTTP(S) URL for scope evaluation or target registration."""
    if not value or len(value) > _MAX_URL or unsafe_text(value) or "\\" in value or "#" in value:
        raise InvalidURL("Use an absolute HTTP or HTTPS URL without whitespace or a fragment.")
    if target_root and "?" in value:
        raise InvalidURL("A target root URL must omit the query string.")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise InvalidURL("Malformed HTTP or HTTPS URL.") from None
    if parts.scheme not in _DEFAULT_PORTS or not parts.netloc:
        raise InvalidURL("Use an absolute HTTP or HTTPS URL with a hostname.")
    if "@" in parts.netloc:
        raise InvalidURL("URL credentials are forbidden.")
    authority = _AUTHORITY.fullmatch(parts.netloc)
    if authority is None:
        raise InvalidURL("Malformed authority. Enclose IPv6 addresses in brackets.")
    literal = authority["ipv6"]
    host, is_ip = normalize_host(f"[{literal}]" if literal is not None else authority["host"])
    port = int(authority["port"]) if authority["port"] else _DEFAULT_PORTS[parts.scheme]
    if not 1 <= port <= 65535:
        raise InvalidURL("Use a port between 1 and 65535.")
    if _BAD_ESCAPE.search(parts.query):
        raise InvalidURL("Invalid percent escape in the query.")
    parsed = NormalizedURL(
        parts.scheme,
        host,
        port,
        normalize_path(parts.path or "/"),
        is_ip,
        quote(parts.query, safe=_QUERY_SAFE),
    )
    if len(parsed.text) > (2048 if target_root else _MAX_URL):
        raise InvalidURL("The normalized URL exceeds the supported length.")
    return parsed


def path_matches(path: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/") or "/"
    return prefix == "/" or path == prefix or path.startswith(prefix + "/")
