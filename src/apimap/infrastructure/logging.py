"""Standard-library logging for fixed, value-free application events."""

import logging
from enum import StrEnum

from apimap.infrastructure.configuration import LogLevel


class LogEvent(StrEnum):
    DOCTOR_FINISHED = "doctor.finished"


class SafeEventFilter(logging.Filter):
    """Allow known event names without attached values or exception data."""

    def filter(self, record: logging.LogRecord) -> bool:
        return (
            isinstance(record.msg, LogEvent)
            and not record.args
            and record.exc_info is None
            and record.exc_text is None
            and record.stack_info is None
        )


def create_logger(level: LogLevel) -> logging.Logger:
    """Create an invocation-local logger that writes diagnostics to stderr."""
    logger = logging.Logger("apimap", level=level)
    handler = logging.StreamHandler()
    handler.addFilter(SafeEventFilter())
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
    logger.addHandler(handler)
    return logger
