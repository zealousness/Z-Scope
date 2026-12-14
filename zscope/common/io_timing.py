"""Bounded scan-local aggregate timings, without paths, queries or credentials.

Durations are summed task seconds, so concurrent durations can exceed wall time.
Search execution excludes time spent reacquiring its low-priority I/O gate.
"""

from __future__ import annotations

from contextlib import contextmanager
import time
from typing import Any, Iterator

from .scan_profile import ScanProfile, current_profile


def record_io_timing(name: str, seconds: float, profile: ScanProfile | None = None) -> None:
    profile = profile or current_profile()
    if profile is None:
        return
    with profile.lock:
        rows = getattr(profile, "_io_timings", None)
        if rows is None:
            rows = {}
            setattr(profile, "_io_timings", rows)
        row = rows.setdefault(name, {"count": 0, "total_s": 0.0, "max_s": 0.0})
        elapsed = max(0.0, seconds)
        row["count"] += 1
        row["total_s"] += elapsed
        row["max_s"] = max(row["max_s"], elapsed)


def io_timing_snapshot(profile: ScanProfile | None = None) -> dict[str, Any]:
    """Return a detached cumulative snapshot for a scan or window comparison."""
    profile = profile or current_profile()
    if profile is None:
        return {}
    with profile.lock:
        return {k: dict(v) for k, v in getattr(profile, "_io_timings", {}).items()}


class WindowTiming:
    """Coordinator wall times and deltas of the existing scan-wide worker gauges."""

    def __init__(self, profile: ScanProfile | None, workers: int) -> None:
        self.profile = profile or current_profile()
        self.workers = workers
        self.before = io_timing_snapshot(self.profile)
        self.phases = dict.fromkeys(("prep_s", "wave1_s", "wave2_s", "commit_s", "gc_s"), 0.0)
        self.utilization: dict[str, float | None] = {}
        self.busy_start = self._busy_seconds()
        self.start = time.monotonic()

    def _busy_seconds(self) -> float:
        if self.profile is None:
            return 0.0
        with self.profile.lock:
            return self.profile.seconds.get("active_validator_workers", 0.0)

    def _ratio(self, busy: float, wall: float) -> float | None:
        if self.profile is None or wall <= 0 or self.workers <= 0:
            return None
        return round(max(0.0, min(1.0, busy / (wall * self.workers))), 5)

    def prepared(self) -> None:
        self.phases["prep_s"] = time.monotonic() - self.start

    @contextmanager
    def phase(self, name: str) -> Iterator[None]:
        busy = self._busy_seconds()
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed = time.monotonic() - start
            self.phases[name] += elapsed
            if name in ("wave1_s", "wave2_s"):
                self.utilization[name[:-2] + "_worker_utilization"] = self._ratio(
                    self._busy_seconds() - busy, elapsed
                )

    def payload(self) -> dict[str, Any]:
        wall = time.monotonic() - self.start
        io = {}
        for name, row in io_timing_snapshot(self.profile).items():
            old = self.before.get(name, {})
            count = row["count"] - old.get("count", 0)
            if count:
                io[name] = {
                    "count": count,
                    "total_s": round(row["total_s"] - old.get("total_s", 0.0), 6),
                }
        return {
            "wall_s": round(wall, 6),
            **{name: round(seconds, 6) for name, seconds in self.phases.items()},
            "other_s": round(max(0.0, wall - sum(self.phases.values())), 6),
            "worker_utilization": self._ratio(self._busy_seconds() - self.busy_start, wall),
            **self.utilization,
            "io_task_seconds": io,
        }
