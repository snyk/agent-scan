"""Exit codes of a scan run.

The ADS installer stores the scan's exit code in its telemetry, so each failure
gets its own code. HTTP failures use ``Route + Failure``: the tens digit picks
the step that failed, the last digit the kind of failure. For example 33 is a
403 from synchronous analysis. The code does not say which credential was used;
the caller already knows. See docs/exit-codes.md.

Codes stay at or below 125: POSIX keeps only the low 8 bits, and shells use
126 and up for "not executable", "not found" and signals.
"""

import asyncio
from contextvars import ContextVar
from dataclasses import dataclass
from enum import IntEnum

import aiohttp
from pydantic import ValidationError


class ExitCode(IntEnum):
    SUCCESS = 0
    # An unhandled exception; Python exits with 1.
    UNEXPECTED_ERROR = 1
    USAGE_ERROR = 2
    # Not a push key, machine identity, SNYK_TOKEN or the Snyk CLI proxy.
    NO_AUTH = 100
    MACHINE_TOKEN_COMMAND_FAILED = 101
    # Machine mode has no synchronous analysis route.
    MACHINE_SYNC_ANALYSIS = 102


class Route(IntEnum):
    """Base code of each backend step, whatever the credential. 50 to 90 are free."""

    CONFIG = 10
    ASYNC_ANALYSIS = 20
    SYNC_ANALYSIS = 30
    DISCOVERY = 40


class Failure(IntEnum):
    """Last digit of a route's code."""

    CONNECTION = 0
    TIMEOUT = 1
    UNAUTHORIZED = 2
    FORBIDDEN = 3
    FIREWALL_BLOCK = 4
    TOO_LARGE = 5
    RATE_LIMITED = 6
    CLIENT_ERROR = 7
    SERVER_ERROR = 8
    INVALID_RESPONSE = 9


def route_code(route: Route, failure: Failure) -> int:
    return int(route) + int(failure)


def failure_for_status(status: int) -> Failure:
    """Failure for a non-success HTTP status. Firewall blocks are told apart from other 403s by the caller."""
    if status == 401:
        return Failure.UNAUTHORIZED
    if status == 403:
        return Failure.FORBIDDEN
    if status == 413:
        return Failure.TOO_LARGE
    if status == 429:
        return Failure.RATE_LIMITED
    if 400 <= status < 500:
        return Failure.CLIENT_ERROR
    if status >= 500:
        return Failure.SERVER_ERROR
    # A success or redirect status the client does not expect.
    return Failure.INVALID_RESPONSE


def failure_for_exception(error: BaseException) -> Failure:
    """Failure for a request that raised instead of returning a response."""
    if isinstance(error, TimeoutError | asyncio.TimeoutError):
        return Failure.TIMEOUT
    if isinstance(error, aiohttp.ClientResponseError):
        return failure_for_status(error.status)
    if isinstance(error, aiohttp.ClientError):
        # Before ValueError: some, like InvalidURL, are both.
        return Failure.CONNECTION
    if isinstance(error, ValidationError | ValueError | KeyError | TypeError):
        return Failure.INVALID_RESPONSE
    return Failure.CONNECTION


@dataclass
class RunOutcome:
    """The failures of one scan run that pick its exit code.

    ``fatal`` stopped the scan from reaching the backend. ``degraded`` let it
    reach the backend with less data. The first of each is kept.
    """

    fatal: tuple[int, str] | None = None
    degraded: tuple[int, str] | None = None

    def exit_code(self) -> int:
        failure = self.fatal or self.degraded
        return failure[0] if failure else ExitCode.SUCCESS

    def message(self) -> str | None:
        failure = self.fatal or self.degraded
        return failure[1] if failure else None


# A mutable holder: asyncio.run copies the context, so the caller sees what the scan records.
_outcome: ContextVar[RunOutcome | None] = ContextVar("agent_scan_run_outcome", default=None)


def start_run() -> RunOutcome:
    """Start recording a scan run's failures. Call before asyncio.run."""
    outcome = RunOutcome()
    _outcome.set(outcome)
    return outcome


def current_run() -> RunOutcome | None:
    return _outcome.get()


def record_fatal(code: int, message: str) -> None:
    outcome = _outcome.get()
    if outcome is not None and outcome.fatal is None:
        outcome.fatal = (code, message)


def record_degraded(code: int, message: str) -> None:
    outcome = _outcome.get()
    if outcome is not None and outcome.degraded is None:
        outcome.degraded = (code, message)
