"""Scan-local wall-clock attribution and external-work counters."""

from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from functools import wraps
from pathlib import Path
import threading
import time
from typing import Any, Callable, Iterator, Optional, TypeVar, cast

TOP = (
    "project_semantics_ready_s",
    "instance_input_checks_s",
    "entry_instance_orchestration_s",
    "indexing_and_clang_s",
    "svf_total_s",
    "static_candidate_pass_s",
    "hierarchical_discovery_s",
    "validation_prepare_s",
    "validation_v1_s",
    "validation_v2_s",
    "validation_v3_s",
    "validation_explainer_s",
    "report_dedup_and_persist_s",
)
DETAIL = (
    "clangd_base_s",
    "derived_rebuild_s",
    "native_indexer_s",
    "bitcode_build_s",
    "wpa_ander_s",
    "saber_s",
    "local_engines_s",
    "graph_units_s",
    "backend_signals_s",
    "leaf_functions_s",
    "feature_compose_s",
    "module_compose_s",
    "unit_timeout_wasted_s",
    "require_current_checks_s",
    "cache_io_s",
    "evidence_pack_s",
    "review_fact_store_prepare_s",
    "v0_proof_s",
)
TOOLS = (
    "clang_ast_dump",
    "clang_cfg_dump",
    "clang_preprocessor_probe",
    "zscope_clang_indexer",
    "wpa",
    "saber",
    "llvm_link",
)
GAUGES = ("active_validator_workers", "inflight_http_requests", "waiting_on_cooldown_or_backoff")
_current: ContextVar[Optional["ScanProfile"]] = ContextVar("scan_profile", default=None)


def effective_concurrency(config: Any) -> dict[str, Any]:
    c = config.concurrency
    profile = config.llms.get(config.scan.llm_profiles.validation, config.llm)
    execution = getattr(getattr(config, "user_config_v3", None), "execution", None)
    return {
        "execution.max_workers": getattr(execution, "max_workers", None),
        "entry_workers": c.entry_workers,
        "validator_workers": c.validator_workers,
        "evidence_completion_workers": c.evidence_completion_workers,
        "llm_max_inflight": c.llm_max_inflight,
        "svf_workers": c.svf_workers or c.index_workers,
        "hierarchical_workers": c.effective_hierarchical_workers,
        "base_url_max_concurrent_requests": min(
            profile.base_url_max_concurrent_requests or c.llm_max_inflight, c.llm_max_inflight
        ),
        "profile_endpoint_limits": {
            k: min(v.base_url_max_concurrent_requests or c.llm_max_inflight, c.llm_max_inflight)
            for k, v in config.llms.items()
        },
    }


class ScanProfile:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.started = self.last = time.monotonic()
        self.active: Counter[str] = Counter()
        self.seconds: dict[str, float] = defaultdict(float)
        self.peak: Counter[str] = Counter()
        self.samples = 0
        self.tools: dict[str, dict[str, Any]] = {
            k: {"calls": 0, "cache_hits": 0, "total_s": 0.0, "max_s": 0.0} for k in TOOLS
        }

    def _tick(self) -> None:
        now = time.monotonic()
        dt = now - self.last
        self.last = now
        # Nested SVF belongs to its own phase. Concurrent validation stages share
        # each wall second in proportion to the number of active workers.
        phases = {p: self.active[p] for p in TOP if self.active[p]}
        # Attribute only the coordinator's residual wall time to orchestration.
        if len(phases) > 1:
            phases.pop("entry_instance_orchestration_s", None)
        if "svf_total_s" in phases:
            phases.pop("indexing_and_clang_s", None)
        total = sum(phases.values())
        for p, count in phases.items():
            self.seconds[p] += dt * count / total
        for key in GAUGES:
            self.seconds[key] += dt * self.active[key]

    def change(self, key: str, delta: int) -> None:
        with self.lock:
            self._tick()
            self.active[key] += delta
            self.peak[key] = max(self.peak[key], self.active[key])

    @contextmanager
    def sampling(self) -> Iterator[None]:
        stop = threading.Event()

        def sample() -> None:
            while not stop.wait(1):
                with self.lock:
                    self._tick()
                    self.samples += 1

        worker = threading.Thread(target=sample, name="zscope-profile", daemon=True)
        worker.start()
        try:
            with bind_profile(self):
                yield
        finally:
            stop.set()
            worker.join()

    def tool(self, name: str, elapsed: float, hit: bool = False) -> None:
        with self.lock:
            row = self.tools[name]
            row["cache_hits" if hit else "calls"] += 1
            row["total_s"] += elapsed
            row["max_s"] = max(row["max_s"], elapsed)

    def snapshot(self, usage: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            self._tick()
            wall = self.last - self.started
            phase = {p: self.seconds[p] for p in (*TOP, *DETAIL)}
            phase["unaccounted_gap_s"] = max(0.0, wall - sum(phase[p] for p in TOP))
            concurrency = {f"avg_{k}": self.seconds[k] / max(wall, 1e-6) for k in GAUGES}
            concurrency.update({f"max_{k}": self.peak[k] for k in GAUGES})
            concurrency["effective_llm_parallelism"] = (
                usage.get("total_duration_ms", 0) / 1000 / max(wall, 1e-6)
            )
            concurrency["samples"] = self.samples
            return {
                "scan_wall_seconds": wall,
                "phase_timings_seconds": phase,
                "concurrency_profile": concurrency,
                "subprocess_profile": {k: dict(v) for k, v in self.tools.items()},
            }


@contextmanager
def bind_profile(profile: Optional[ScanProfile]) -> Iterator[None]:
    token = _current.set(profile)
    try:
        yield
    finally:
        _current.reset(token)


def current_profile() -> Optional[ScanProfile]:
    return _current.get()


@contextmanager
def measure(key: str, profile: Optional[ScanProfile] = None) -> Iterator[None]:
    profile = profile or _current.get()
    if profile is None:
        yield
        return
    if key in DETAIL:
        started = time.monotonic()
        try:
            yield
        finally:
            with profile.lock:
                profile.seconds[key] += time.monotonic() - started
    else:
        profile.change(key, 1)
        try:
            yield
        finally:
            profile.change(key, -1)


F = TypeVar("F", bound=Callable[..., Any])


def timed(key: str) -> Callable[[F], F]:
    def decorate(fn: F) -> F:
        @wraps(fn)
        def call(*args: Any, **kwargs: Any) -> Any:
            with measure(key):
                return fn(*args, **kwargs)

        return cast(F, call)

    return decorate


def command_kind(command: Any) -> str:
    if not command:
        return ""
    exe = Path(str(command[0])).name
    if exe in {"wpa", "saber"}:
        return exe
    if exe.startswith("llvm-link"):
        return "llvm_link"
    if "-ast-dump=json" in command:
        return "clang_ast_dump"
    if "-analyzer-checker=debug.DumpCFG" in command:
        return "clang_cfg_dump"
    if "-E" in command:
        return "clang_preprocessor_probe"
    if "--job" in command or "zscope-clang-indexer" in exe:
        return "zscope_clang_indexer"
    return ""


@contextmanager
def external_command(command: Any) -> Iterator[None]:
    profile = _current.get()
    name = command_kind(command) if profile else ""
    if profile is None or not name:
        yield
        return
    detail = {
        "wpa": "wpa_ander_s",
        "saber": "saber_s",
        "zscope_clang_indexer": "native_indexer_s",
    }.get(name)
    started = time.monotonic()
    try:
        with measure(detail) if detail else nullcontext():
            yield
    finally:
        profile.tool(name, time.monotonic() - started)
