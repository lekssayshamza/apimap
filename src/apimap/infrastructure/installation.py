"""Read APIMAP's installed distribution metadata."""

from importlib.metadata import Distribution, PackageNotFoundError, distribution

from apimap.shared.exceptions import DependencyError


def installed_distribution() -> Distribution:
    """Return the package metadata used by the version and doctor commands."""
    try:
        return distribution("apimap")
    except PackageNotFoundError:
        raise DependencyError(
            "APIMAP package metadata is missing. Install APIMAP in the active environment."
        ) from None
