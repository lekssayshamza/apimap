"""User-facing application errors and their process exit codes."""

from enum import IntEnum


class ExitCode(IntEnum):
    SUCCESS = 0
    ERROR = 1
    INVALID_INPUT = 2
    DATABASE_ERROR = 3
    SCOPE_DENIED = 4
    PARTIAL = 5
    CANCELLED = 6
    MISSING_DEPENDENCY = 7


class ApimapError(Exception):
    """An application error with a message safe to print to the user."""

    exit_code = ExitCode.ERROR


class ConfigurationError(ApimapError):
    """The local configuration could not be loaded or validated."""

    exit_code = ExitCode.INVALID_INPUT


class InputError(ApimapError):
    """A request contains invalid input or violates a catalog lifecycle rule."""

    exit_code = ExitCode.INVALID_INPUT


class ScopeError(ApimapError):
    """The offline scope policy denied a request."""

    exit_code = ExitCode.SCOPE_DENIED


class DependencyError(ApimapError):
    """A required runtime dependency is unavailable or incompatible."""

    exit_code = ExitCode.MISSING_DEPENDENCY


class DatabaseError(ApimapError):
    """A database or managed deployment operation failed."""

    exit_code = ExitCode.DATABASE_ERROR
