"""Measured per-model concurrency for one quota on one endpoint."""

from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
import time
from collections import deque
from pathlib import Path


class ModelWindow:
    TTL_SECONDS = 24 * 3600
    OVERLOAD_COALESCE_SECONDS = 5.0

    def __init__(self, endpoint: str, model: str, quota: str, ceiling: int):
        from ..common.layout import state_home

        identifier = hashlib.sha256(json.dumps([endpoint, model, quota]).encode()).hexdigest()
        self.path = state_home() / "capacity" / (identifier + ".json")
        self.limit = min(ceiling, 2)
        try:
            saved = json.loads(self.path.read_bytes())
            if 0 <= time.time() - saved["timestamp"] <= self.TTL_SECONDS:
                self.limit = min(ceiling, max(1, int(saved["stable"])))
        except (OSError, ValueError, KeyError, TypeError):
            pass
        self.in_flight = 0
        self.slow_start = True
        self.successes = 0
        self.peak = 0
        self.latencies: deque[float] = deque(maxlen=20)
        self.high_p90 = False
        self.baseline = 0.0
        self.rate = 0.0
        self.last_saved = 0
        self._last_overload_at: float | None = None

    def _save(self, stable: int) -> None:
        if stable == self.last_saved:
            return
        try:
            self.path.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
            with tempfile.NamedTemporaryFile(
                mode="w", dir=self.path.parent, delete=False
            ) as output:
                temporary = Path(output.name)
                try:
                    json.dump({"stable": stable, "timestamp": time.time()}, output)
                    output.flush()
                    os.replace(temporary, self.path)
                finally:
                    temporary.unlink(missing_ok=True)
            self.last_saved = stable
        except OSError:
            pass  # Capacity learning is optional on a read-only home directory.

    def overload(self, ceiling: int, *, now: float | None = None) -> bool:
        timestamp = time.monotonic() if now is None else float(now)
        if (
            self._last_overload_at is not None
            and 0.0 <= (timestamp - self._last_overload_at) < self.OVERLOAD_COALESCE_SECONDS
        ):
            # Coalesce simultaneous failures from a single in-flight wave (e.g.,
            # transient gateway blip or GIL/GC stall) so one burst halves the
            # concurrency cap once instead of collapsing 16 -> 8 -> 4 -> 2 -> 1.
            self.successes = self.peak = 0
            return False
        self._last_overload_at = timestamp
        self.limit = max(1, min(ceiling, self.limit) // 2)
        self.slow_start = False
        self.successes = self.peak = 0
        self.latencies.clear()
        self.high_p90 = False
        self.last_saved = 0
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass
        return True

    def success(self, latency: float, inflight: int, ceiling: int, recovery: int) -> None:
        if latency <= 0:
            return
        self.limit = min(ceiling, self.limit)
        self.latencies.append(latency)
        p90 = sorted(self.latencies)[math.ceil(len(self.latencies) * 0.9) - 1]
        self.rate = 0.8 * self.rate + 0.2 / latency if self.rate else 1 / latency
        elevated = len(self.latencies) >= 6 and self.baseline > 0 and p90 > 2.5 * self.baseline
        if (
            self.high_p90
            and elevated
            and sum(value > 2.5 * self.baseline for value in self.latencies) >= 2
        ):
            self.overload(ceiling)
            return
        self.high_p90 = elevated
        self.baseline = 0.95 * self.baseline + 0.05 * p90 if self.baseline else p90
        self.successes += 1
        self.peak = max(self.peak, inflight)
        threshold = max(2, self.limit) if self.slow_start else recovery
        if self.successes >= threshold and self.peak >= self.limit:
            self._save(self.limit)
            self.limit = min(ceiling, self.limit * 2 if self.slow_start else self.limit + 1)
            self.peak = self.successes = 0
