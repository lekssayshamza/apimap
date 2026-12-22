"""Validate database endpoints without including their values in errors."""

from ipaddress import ip_address

from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

from apimap.shared.exceptions import ConfigurationError

_URL_ERROR = (
    "Set APIMAP_DB_URL to a PostgreSQL URL with a username, TCP host and database name. "
    "Percent-encode special characters in credentials."
)


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def parse_database_url(value: str) -> URL:
    """Accept explicit TCP URLs and normalize them to the psycopg dialect."""
    try:
        if any(char.isspace() or ord(char) < 32 for char in value) or "#" in value:
            raise ValueError
        url = make_url(value)
        if (
            url.drivername not in {"postgresql", "postgresql+psycopg"}
            or not url.username
            or not url.host
            or any(char in url.host for char in "@/\\,?%")
            or not url.database
            or "/" in url.database
            or (url.port is not None and not 1 <= url.port <= 65535)
            or any("\0" in item for item in (url.username, url.password or "", url.database))
        ):
            raise ValueError
    except (ArgumentError, ValueError):
        raise ConfigurationError(_URL_ERROR) from None

    allowed_options = {"sslmode", "sslrootcert", "sslcert", "sslkey"}
    if any(
        name not in allowed_options or not isinstance(option, str) or "\0" in option
        for name, option in url.query.items()
    ):
        raise ConfigurationError("APIMAP_DB_URL contains an unsupported or repeated URL option.")

    loopback = _is_loopback(url.host)
    sslmode = url.query.get("sslmode", "disable" if loopback else "verify-full")
    tls_modes = {"require", "verify-ca", "verify-full"}
    if sslmode not in tls_modes and not (loopback and sslmode == "disable"):
        raise ConfigurationError(
            "Set sslmode to verify-full, verify-ca or require. Only loopback supports disable."
        )
    return url.set(drivername="postgresql+psycopg", port=url.port or 5432).update_query_dict(
        {"sslmode": sslmode}
    )
