"""Execution policy and safe diagnostic categories."""

from dataclasses import dataclass
from math import isfinite

from apimap.shared.exceptions import InputError


class LeaseUnavailable(InputError):
    """Another process owns an unexpired lease."""


class LeaseLost(InputError):
    """Execution ownership is no longer valid."""


class ExecutionDenied(InputError):
    """Current authorization or policy prevents execution."""


class ExecutionCancelled(InputError):
    """A persisted cancellation request stopped execution."""


class HTTPExecutionError(InputError):
    """The centralized HTTP transport failed a request."""


class BudgetExhausted(InputError):
    """A durable request allowance has been consumed."""


@dataclass(frozen=True)
class ExecutionOptions:
    lease_seconds: float = 30
    heartbeat_seconds: float = 5
    max_concurrency: int = 4

    def __post_init__(self) -> None:
        if (
            not isfinite(self.lease_seconds)
            or not 1 <= self.lease_seconds <= 300
            or not isfinite(self.heartbeat_seconds)
            or not 0.05 <= self.heartbeat_seconds <= self.lease_seconds / 3
            or type(self.max_concurrency) is not int
            or not 1 <= self.max_concurrency <= 32
        ):
            raise ValueError("Invalid execution lease, heartbeat, or concurrency limits.")
