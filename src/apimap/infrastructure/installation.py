"""Read APIMAP's installed distribution metadata."""

import platform
from importlib.metadata import Distribution, PackageNotFoundError, distribution

from packaging.specifiers import InvalidSpecifier, SpecifierSet

from apimap.shared.exceptions import DependencyError


def installed_distribution() -> Distribution:
    """Return the package metadata used by the version and doctor commands."""
    try:
        return distribution("apimap")
    except PackageNotFoundError:
        raise DependencyError(
            "APIMAP package metadata is missing. Install APIMAP in the active environment."
        ) from None


def python_requirement(package: Distribution) -> tuple[str, str, bool]:
    runtime = platform.python_version()
    requirement = package.metadata.get("Requires-Python")
    try:
        if not isinstance(requirement, str) or not requirement:
            raise InvalidSpecifier
        return runtime, requirement, SpecifierSet(requirement).contains(runtime, prereleases=False)
    except InvalidSpecifier:
        raise DependencyError("Reinstall APIMAP to restore its supported Python range.") from None


def require_supported_python() -> None:
    runtime, requirement, supported = python_requirement(installed_distribution())
    if not supported:
        raise DependencyError(
            f"Python {runtime} is unsupported. Use a Python satisfying {requirement}."
        )
