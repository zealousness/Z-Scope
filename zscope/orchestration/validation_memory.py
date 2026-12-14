"""Best-effort, bounded-cost validation memory observations.

Counts describe registered containers, not the Python heap. RSS and cache
estimates have different accounting boundaries and must not be added together.
"""

from __future__ import annotations

import ctypes
import gc
import json
import logging
import os
import platform
import sys
import weakref
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Optional

from ..retrieval.indexing_runtime import resource_limits

logger = logging.getLogger(__name__)


def track_validation_objects(owner: Any, analyzer: Any) -> None:
    """Weakly register queue helpers without extending their lifetimes."""
    try:
        registry = getattr(owner, "_validation_memory_objects", None)
        if registry is None:
            registry = {}
            owner._validation_memory_objects = registry
        for name, obj in (
            ("analyzers", analyzer),
            ("runners", getattr(analyzer, "validation_runner", None)),
            ("indexes", getattr(analyzer, "code_index", None)),
            ("snapshots", getattr(analyzer, "_instance_semantics_snapshot", None)),
        ):
            if obj is not None:
                values = registry.get(name)
                if values is None:
                    values = weakref.WeakValueDictionary()
                    registry[name] = values
                try:
                    values[id(obj)] = obj
                except TypeError:
                    pass
    except Exception:
        logger.debug("Validation object registration unavailable", exc_info=True)


def _process_memory() -> dict[str, Any]:
    result: dict[str, Any] = {}
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in {"VmRSS", "RssAnon", "RssFile", "RssShmem", "VmSwap"}:
                result[key + "_bytes"] = int(value.split()[0]) * 1024
            elif key == "Threads":
                result["threads"] = int(value.strip())
        with os.scandir("/proc/self/fd") as entries:
            result["fd_count"] = sum(1 for _ in entries)
    except (OSError, ValueError):
        pass
    return result


def _container_counts(obj: Any, names: tuple[str, ...]) -> dict[str, int]:
    """Read lengths only, without copying or traversing container contents."""
    result = {}
    for name in names:
        value = getattr(obj, name, None)
        if isinstance(value, (Mapping, list, tuple, set, frozenset)):
            result[name.lstrip("_")] = len(value)
    return result


def _trim_diagnostic() -> dict[str, Any]:
    if platform.system() != "Linux" or platform.libc_ver()[0] != "glibc":
        return {"supported": False}
    libc = ctypes.CDLL(None)
    trim = libc.malloc_trim
    trim.argtypes = [ctypes.c_size_t]
    trim.restype = ctypes.c_int
    before = _process_memory()
    returned = int(trim(0))
    after = _process_memory()
    result: dict[str, Any] = {
        "supported": True,
        "return_code": returned,
    }
    for label, field in (("rss", "VmRSS_bytes"), ("rss_anon", "RssAnon_bytes")):
        previous, current = before.get(field), after.get(field)
        result[label + "_before_bytes"] = previous
        result[label + "_after_bytes"] = current
        result[label + "_change_bytes"] = (
            current - previous if previous is not None and current is not None else None
        )
    return result


def maybe_trim_allocator(
    *, force: bool = False, min_rss_bytes: int = 4 * 1024**3
) -> Optional[dict[str, Any]]:
    """Bounded Linux glibc malloc_trim(0) for memory-pressure relief.

    Stage 1 FFmpeg profiling showed 1.1–2.1 GiB immediate RssAnon reclamation
    at post-GC boundaries under Linux glibc. Disabled via
    ``ZSCOPE_DISABLE_MALLOC_TRIM=1`` and never invoked on non-glibc platforms.
    """
    if os.environ.get("ZSCOPE_DISABLE_MALLOC_TRIM") == "1":
        return None
    if platform.system() != "Linux" or platform.libc_ver()[0] != "glibc":
        return None
    if not force:
        mem = _process_memory()
        rss = mem.get("VmRSS_bytes")
        limits = resource_limits()
        avail = limits.get("available_memory_bytes")
        under_pressure = (
            (isinstance(avail, int) and avail < 6 * 1024**3)
            or (isinstance(rss, int) and rss >= min_rss_bytes)
        )
        if not under_pressure:
            return None
    try:
        return _trim_diagnostic()
    except Exception:
        logger.debug("Allocator trim unavailable", exc_info=True)
        return None


def log_validation_memory(
    owner: Any,
    stage: str,
    *,
    state: Optional[dict[str, Any]] = None,
    after_gc: bool = False,
) -> None:
    """Log passive counters. Optional state containers are counted by length.

    ZSCOPE_DIAG_TRACEMALLOC=1 reports tracing only when tracing is already on.
    ZSCOPE_DIAG_MALLOC_TRIM=1 explicitly enables a glibc diagnostic after GC.
    No collection, heap walk, tracing startup or object serialization occurs.
    """
    try:
        data: dict[str, Any] = {
            "stage": stage,
            "after_gc": after_gc,
            "process": _process_memory(),
            "resources": resource_limits(),
            "gc_counts": gc.get_count(),
        }
        index = getattr(owner, "code_index", None)
        data["code_index"] = _container_counts(
            index,
            (
                "_file_lines_cache",
                "_function_impl_cache",
                "_shared_cache_lru",
                "_function_index",
                "_function_file_resolution_cache",
                "_declaration_comment_index",
                "_macro_definition_index",
                "_global_definition_index",
                "_regex_type_definition_cache",
            ),
        )
        for name in ("_shared_cache_bytes", "_shared_cache_budget_bytes"):
            value = getattr(index, name, None)
            if isinstance(value, int):
                data["code_index"][name.lstrip("_")] = value
        facts = getattr(owner, "_decision_fact_cache", None)
        data["decision_facts"] = _container_counts(facts, ("_items",))
        items = getattr(facts, "_items", None)
        if isinstance(items, dict):
            data["decision_facts"]["items_shallow_bytes"] = sys.getsizeof(items)
        maximum = getattr(facts, "max_entries", None)
        if isinstance(maximum, int):
            data["decision_facts"]["max_entries"] = maximum
        total_bytes = getattr(facts, "total_bytes", None)
        if isinstance(total_bytes, int):
            data["decision_facts"]["total_bytes"] = total_bytes
        max_bytes = getattr(facts, "max_bytes", None)
        if isinstance(max_bytes, int):
            data["decision_facts"]["max_bytes"] = max_bytes
        ledger = getattr(owner, "_candidate_ledger", None)
        data["ledger"] = _container_counts(ledger, ("_records",))
        term_pool = getattr(ledger, "_terminal_evidence", None)
        term_encoder = getattr(term_pool, "_encoder", None)
        term_objects = getattr(term_encoder, "objects", None)
        if isinstance(term_objects, Mapping):
            data["ledger"]["terminal_evidence_objects"] = len(term_objects)
        data["frozen_context"] = _container_counts(
            getattr(owner, "_instance_semantics_context", None),
            ("snapshots", "native_input_receipts"),
        )
        data["validation_context"] = _container_counts(
            owner,
            (
                "_validation_semantics_snapshots",
                "_validation_semantics_receipts",
                "_validation_semantics_fact_receipts",
                "_validation_contracts_by_build",
            ),
        )
        data["queue_live_objects"] = {
            key: len(value)
            for key, value in getattr(owner, "_validation_memory_objects", {}).items()
        }
        backend = getattr(index, "_backend", None)
        # Only known backend links are inspected. No arbitrary object graph walk.
        databases = []
        seen = set()
        for source in (
            backend,
            getattr(backend, "clang", None),
            getattr(backend, "_clang", None),
            getattr(backend, "_clang_backend", None),
        ):
            for name in ("db", "_db"):
                db = getattr(source, name, None)
                if db is not None and id(db) not in seen:
                    seen.add(id(db))
                    databases.append(
                        _container_counts(
                            db, ("_connections", "_callee_cache", "_indirect_callee_cache")
                        )
                    )
        data["knowledge_dbs"] = databases
        data["state"] = {
            key: len(value) if isinstance(value, (Mapping, list, tuple, set, frozenset)) else value
            for key, value in (state or {}).items()
            if isinstance(
                value, (Mapping, list, tuple, set, frozenset, int, float, bool, type(None))
            )
        }
        if os.environ.get("ZSCOPE_DIAG_TRACEMALLOC") == "1":
            import tracemalloc

            data["tracemalloc"] = {"tracing": tracemalloc.is_tracing()}
            if tracemalloc.is_tracing():
                data["tracemalloc"]["current_peak_bytes"] = tracemalloc.get_traced_memory()
        if after_gc and os.environ.get("ZSCOPE_DIAG_MALLOC_TRIM") == "1":
            try:
                data["malloc_trim_diagnostic"] = _trim_diagnostic()
            except Exception as exc:
                data["malloc_trim_diagnostic"] = {"error": type(exc).__name__}
        logger.info("[validation-memory] %s", json.dumps(data, sort_keys=True))
    except Exception:
        logger.debug("Validation memory observation unavailable", exc_info=True)
