"""Per-discovery timing hints for the backend. Keep the replayed JSON body unchanged."""

import ctypes
import json
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any

from agent_scan.version import version_info

TIMING_HEADER = "X-Snyk-Discovery-Diagnostics"


def _suspended_ms() -> int | None:
    """Windows interrupt time includes sleep and hibernation, unbiased time excludes them."""
    if sys.platform != "win32":
        return None
    try:
        kernel = ctypes.windll.kernel32
        elapsed, awake = ctypes.c_uint64(), ctypes.c_uint64()
        kernel.QueryInterruptTime(ctypes.byref(elapsed))
        if kernel.QueryUnbiasedInterruptTime(ctypes.byref(awake)):
            return (elapsed.value - awake.value) // 10_000
    except (AttributeError, OSError, ctypes.ArgumentError):
        pass
    return None


def _ms(seconds: float) -> int:
    return min(2_147_483_647, max(0, round(seconds * 1000)))


@dataclass
class RoundTiming:
    """Time from the preceding POST through execution of the returned operations."""

    http_started: float = field(default_factory=time.monotonic)
    suspended: int | None = field(default_factory=_suspended_ms)
    received: float = 0
    ops_seconds: float = 0
    slowest_seconds: float = 0
    slowest_kind: str | None = None

    def record(self, kind: str, seconds: float) -> None:
        self.ops_seconds += seconds
        if (self.slowest_kind is None or seconds > self.slowest_seconds) and kind in ("env", "stat", "read", "find"):
            self.slowest_seconds = seconds
            self.slowest_kind = kind

    def fields(self, ready: float) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "prev_http_ms": _ms(self.received - self.http_started),
            "work_ms": _ms(ready - self.received),
            "ops_ms": _ms(self.ops_seconds),
        }
        if self.slowest_kind is not None:
            fields.update(slowest_kind=self.slowest_kind, slowest_ms=_ms(self.slowest_seconds))
        suspended = _suspended_ms()
        if self.suspended is not None and suspended is not None:
            fields["suspend_ms"] = max(0, min(2_147_483_647, suspended - self.suspended))
        return fields


def build_timing_header(run_id: str, restarts: int, attempt: int, ready: float, previous: RoundTiming | None) -> str:
    """A new session keeps the run ID, but has no preceding round."""
    data = {
        "run_id": run_id,
        "restarts": restarts,
        "attempt": attempt,
        "retry_ms": _ms(time.monotonic() - ready) if attempt > 1 else 0,
    }
    if sys.platform in ("win32", "darwin", "linux"):
        data["client_os"] = sys.platform
    if re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,5}){2}", version_info):
        data["cli_version"] = version_info
    if previous:
        data.update(previous.fields(ready))
    return json.dumps(data, separators=(",", ":"))
