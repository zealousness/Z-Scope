"""Shared project-semantics onboarding, currentness and atomic human edits.

The YAML remains the sole human authority. Nonblocking recommendations and
task databases cannot authorize contracts or count as review decisions.
"""

from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
import ctypes
import gc
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import time
from typing import Any, BinaryIO, Callable, Iterator, Mapping
from weakref import WeakValueDictionary

from .evidence_json import EvidenceProgress
from .project_semantics import (
    ProjectSemanticsError,
    ProjectSemanticsStore,
    canonical_digest,
    discovery_digests,
    file_sha256,
    semantics_readiness,
    streaming_canonical_digest,
    validate_project_semantics,
    _yaml_round_trip_dump,
)

WORKFLOW_SCHEMA = "zscope.semantics-workflow.v1"
REVIEW_POLICY = "verified_or_disputed.v1"
COLLECTIONS = ("interfaces", "dispatchers", "function_pointer_bindings")
_locks: dict[str, threading.RLock] = {}
_local = threading.local()


class SemanticsConflict(ProjectSemanticsError):
    pass


class ProjectActivityBusy(SemanticsConflict):
    """Another project activity still holds the lock after the wait period."""


def revision(path: Path) -> str:
    return file_sha256(path) if path.is_file() else "missing"


@contextmanager
def project_activity(root: Path, *, wait_seconds: float = 0) -> Iterator[None]:
    """One project writer/scanner across CLI, HTTP and detached processes."""
    key = str(Path(root).resolve())
    held: set[str] = getattr(_local, "held", set())
    if key in held:
        yield
        return
    lock = _locks.setdefault(key, threading.RLock())
    if not lock.acquire(timeout=max(0, wait_seconds)):
        raise ProjectActivityBusy("工程正在执行扫描或原语任务，请完成或停止该任务后再发布修改。")
    try:
        from ..common.layout import resolve_existing_or_new

        directory = resolve_existing_or_new(root, ".zscope/semantics", ".zscope_snapshots/semantics")
        if not directory.resolve().is_relative_to(Path(root).resolve()):
            raise SemanticsConflict("工程状态目录不能通过符号链接指向工程外。")
        directory.mkdir(parents=True, exist_ok=True)
        with (directory / "activity.lock").open("a+b") as handle:
            if sys.platform != "linux":
                raise SemanticsConflict("项目原语任务需要 Linux/WSL 后台。")
            import fcntl

            deadline = time.monotonic() + wait_seconds
            while True:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError as exc:
                    if time.monotonic() >= deadline:
                        raise ProjectActivityBusy("工程正在执行扫描或原语任务，请稍后重试。") from exc
                    time.sleep(0.01)
            _local.held = held | {key}
            try:
                yield
            finally:
                _local.held = held
                fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        lock.release()


def roots_digest(document: Mapping[str, Any]) -> str:
    """Reviewing a rebound root must not require discovery forever."""
    current_ref = str((document.get("discovery_receipt") or {}).get("evidence_ref") or "").strip()
    rows = []
    for row in document.get("interfaces", []):
        if (
            row.get("catalog_promoted") is True
            and current_ref
            and str(row.get("evidence_ref") or "").split("#", 1)[0] == current_ref
        ):
            continue
        if row.get("primitive") and row.get("status") != "rejected":
            item = {
                key: deepcopy(row.get(key))
                for key in (
                    "id",
                    "selector",
                    "basis",
                    "effects",
                    "cases",
                    "otherwise",
                    "pairs",
                    "derived_from",
                )
            }
            for list_key in ("pairs", "derived_from"):
                raw_list = item.get(list_key)
                if isinstance(raw_list, list):
                    item[list_key] = sorted(str(value) for value in raw_list)
            rows.append(item)
    return canonical_digest(sorted(rows, key=lambda row: row["id"]))


def decisions_digest(document: Mapping[str, Any]) -> str:
    return canonical_digest({key: document.get(key, []) for key in COLLECTIONS})


def _strip_svf_indexing_config(config: Mapping[str, Any] | None) -> dict[str, Any]:
    """Ignore SVF-only linking settings that never affect Clang primitive discovery."""
    if not isinstance(config, Mapping):
        return {}
    copied = dict(config)
    indexing = copied.get("indexing")
    if isinstance(indexing, Mapping):
        stripped = {key: value for key, value in indexing.items() if key != "svf"}
        copied["indexing"] = stripped or None
    return copied


def _inputs_match(snapshot_inputs: Any, current_inputs: Mapping[str, Any]) -> bool:
    if snapshot_inputs == current_inputs:
        return True
    if not isinstance(snapshot_inputs, Mapping):
        return False
    left = dict(snapshot_inputs)
    right = dict(current_inputs)
    left["configuration"] = _strip_svf_indexing_config(left.get("configuration"))
    right["configuration"] = _strip_svf_indexing_config(right.get("configuration"))
    return left == right


def project_inputs(root: Path, config_path: Path | None = None) -> dict[str, Any]:
    """Content hashes, not mtime, include newly added source/header files."""
    from ..semantics.contracts import CONTRACT_COMPILER_VERSION
    from ..semantics.c_linux_catalog import CATALOG_VERSION

    files = {}
    for directory, names, filenames in os.walk(root, followlinks=False):
        names[:] = sorted(
            name
            for name in names
            if not name.startswith(".") and name not in {"__pycache__", "node_modules"}
        )
        for name in sorted(filenames):
            path = Path(directory) / name
            if (
                path.suffix.lower()
                in {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inc"}
                or name == "compile_commands.json"
            ):
                files[path.relative_to(root).as_posix()] = revision(path)
    config: dict[str, Any] = {}
    if config_path is not None:
        from .support import load_yaml_unique

        raw = load_yaml_unique(config_path)
        config = _strip_svf_indexing_config(
            {
                "project": raw.get("project"),
                "indexing": raw.get("indexing"),
                "rules": raw.get("rules"),
            }
        )
        for target in (raw.get("project") or {}).get("targets", []):
            if target.get("compile_commands"):
                database = (root / target["compile_commands"]).resolve()
                try:
                    db_key = database.relative_to(root.resolve()).as_posix()
                except ValueError:
                    db_key = str(database)
                files[db_key] = revision(database)
    return {
        "files": files,
        "configuration": config,
        "compiler": CONTRACT_COMPILER_VERSION,
        "catalog": CATALOG_VERSION,
    }


def native_tool_snapshot(config: Any) -> dict[str, Any]:
    """Capture the configured native clang indexer with portable bundle normalization."""
    from ..common.portable import default_tool, normalize_bundle_path

    tool = getattr(getattr(config, "indexing", None), "clang_indexer_path", "")
    executable = shutil.which(str(tool or default_tool("zscope-clang-indexer")))
    return {
        "path": normalize_bundle_path(executable) if executable else None,
        "sha256": revision(Path(executable)) if executable else None,
    }


def native_tool_current(tool: Mapping[str, Any] | None) -> bool:
    """Verify a snapshot's native_tool entry, expanding portable bundle tokens."""
    if not isinstance(tool, Mapping) or not tool.get("path"):
        return True
    from ..common.portable import expand_bundle_path

    try:
        resolved_tool = expand_bundle_path(str(tool["path"]))
    except (ValueError, OSError):
        return False
    return revision(Path(resolved_tool)) == tool.get("sha256")


def discovery_snapshot(
    config: Any,
    index: Any,
    document: Mapping[str, Any],
    *,
    reuse_snapshot: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    root = Path(config.project.project_root)
    configured_path = getattr(config, "config_path", None)
    path = Path(configured_path) if configured_path else None
    contexts = list(index.get_build_contexts() or [])
    from ..retrieval.build_context import context_input_status, input_validation_pass
    from ..orchestration.instance_semantics_context import _native_inputs_current

    with input_validation_pass():
        if not contexts or any(
            context_input_status(context) != "current" or not _native_inputs_current(context)
            for context in contexts
        ):
            raise ProjectSemanticsError("native 编译实例尚未完整或已失效，请重新准备接口目录。")
    from ..retrieval.portable_identity import portable_build_context_id, portable_path_pass

    native_tool = native_tool_snapshot(config)
    reusable_contexts: dict[str, Mapping[str, Any]] = {}
    reusable_portable: Mapping[str, Any] = {}
    reusable_lookups: Mapping[str, Any] = {}
    if (
        isinstance(reuse_snapshot, Mapping)
        and reuse_snapshot.get("schema") == WORKFLOW_SCHEMA
        and reuse_snapshot.get("native_tool") == native_tool
    ):
        raw_reusable_contexts = reuse_snapshot.get("contexts")
        if isinstance(raw_reusable_contexts, list):
            for ctx in raw_reusable_contexts:
                if isinstance(ctx, Mapping) and ctx.get("build_context_id"):
                    reusable_contexts[str(ctx["build_context_id"])] = ctx
        if isinstance(reuse_snapshot.get("portable_contexts"), Mapping):
            reusable_portable = reuse_snapshot["portable_contexts"]
        if isinstance(reuse_snapshot.get("lookup_inputs"), Mapping):
            reusable_lookups = reuse_snapshot["lookup_inputs"]

    path_state_cache: dict[Path, Any] = {}
    lookup_path_caches: dict[str, dict[Any, Any]] = {}
    portable_contexts: dict[str, str] = {}
    lookup_inputs: dict[str, str | None] = {}
    with portable_path_pass():
        for context in contexts:
            bid = str(context.get("build_context_id"))
            matched_reuse = (
                bid in reusable_contexts and reusable_contexts[bid] == context
            )
            reused_pid = reusable_portable.get(bid) if matched_reuse else None
            if isinstance(reused_pid, str) and reused_pid:
                portable_contexts[bid] = reused_pid
            else:
                pid = portable_build_context_id(context, root)
                if pid:
                    portable_contexts[bid] = pid

            reused_lookup = reusable_lookups.get(bid) if matched_reuse else None
            if isinstance(reused_lookup, str) and reused_lookup:
                lookup_inputs[bid] = reused_lookup
            else:
                lookup_inputs[bid] = _lookup_inputs_digest(
                    context,
                    path_state_cache=path_state_cache,
                    path_caches=lookup_path_caches,
                )

    return {
        "schema": WORKFLOW_SCHEMA,
        "inputs": project_inputs(root, path),
        "contexts": contexts,
        "portable_contexts": portable_contexts,
        "lookup_inputs": lookup_inputs,
        "roots_digest": roots_digest(document),
        "native_tool": native_tool,
    }


def _lookup_inputs_digest(
    context: Mapping[str, Any],
    *,
    path_state_cache: dict[Path, Any] | None = None,
    path_caches: dict[str, dict[Any, Any]] | None = None,
) -> str | None:
    """Bind all possible native lookup names, including absent candidates.

    A report or queue added after discovery is not a compiler input. Only a
    complete ordinary-lookup receipt can narrow the full directory census;
    unsupported lookup modes retain the original conservative invalidation.
    Reuse the scanner's strict lookup verifier, never a suffix/output allowlist.
    """
    from ..retrieval.indexing_identity import _lookup_path_state, _runtime_lookup_candidates

    try:
        candidates = _runtime_lookup_candidates(context, path_caches=path_caches)
        if path_state_cache is None:
            states = {str(path): _lookup_path_state(path) for path in sorted(candidates)}
        else:
            states = {}
            for path in sorted(candidates):
                if path not in path_state_cache:
                    path_state_cache[path] = _lookup_path_state(path)
                states[str(path)] = path_state_cache[path]
        return canonical_digest(states)
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _discovery_context_current(
    context: Mapping[str, Any],
    lookups: Mapping[str, Any],
    *,
    path_state_cache: dict[Path, Any] | None = None,
    path_caches: dict[str, dict[Any, Any]] | None = None,
) -> bool:
    from ..retrieval.build_context import context_input_status
    from ..retrieval.indexing_identity import include_probes_current
    from ..orchestration.instance_semantics_context import _native_inputs_current

    if not _native_inputs_current(context):
        return False
    status = context_input_status(context)
    if status == "current":
        return True
    expected = lookups.get(str(context.get("build_context_id")))
    return bool(
        status == "stale_include_search"
        and expected
        and expected == _lookup_inputs_digest(
            context, path_state_cache=path_state_cache, path_caches=path_caches
        )
        and include_probes_current(context.get("include_probes"), context.get("include_lookups"))
    )


_EVIDENCE_CACHE_MIN_BYTES = 4 * 1024 * 1024
_EVIDENCE_CACHE_MAX_ENTRIES = 2
_EvidenceKey = tuple[Path, bytes]
_EvidenceEntry = tuple[dict[str, Any], str | None, bool]


class _EvidenceCache:
    """Bound the idle lifetime of verified evidence even without another request."""

    def __init__(self, idle_seconds: float = 120.0) -> None:
        self._idle_seconds = idle_seconds
        self._entries: dict[_EvidenceKey, tuple[float, _EvidenceEntry]] = {}
        self._readers: WeakValueDictionary[Path, threading.Lock] = WeakValueDictionary()
        self._lock = threading.Lock()
        self._timer: threading.Timer | None = None

    def reader(self, path: Path) -> threading.Lock:
        # Serialize cold reads of one archive only. Each waiter still opens and
        # hashes the current file, including after replacement or a failed read.
        with self._lock:
            return self._readers.setdefault(path, threading.Lock())

    def has_path(self, path: Path) -> bool:
        with self._lock:
            return any(cached_path == path for cached_path, _ in self._entries)

    def get(self, key: _EvidenceKey, *, include_fact_summaries: bool) -> _EvidenceEntry | None:
        with self._lock:
            cached = self._entries.get(key)
            if cached is None:
                return None
            deadline, entry = cached
            now = time.monotonic()
            if deadline <= now or (include_fact_summaries and entry[2]):
                return None
            self._entries[key] = (now + self._idle_seconds, entry)
            return entry

    def put(self, key: _EvidenceKey, entry: _EvidenceEntry) -> None:
        with self._lock:
            discard = key
            if key not in self._entries and len(self._entries) >= _EVIDENCE_CACHE_MAX_ENTRIES:
                discard = min(self._entries, key=lambda item: self._entries[item][0])
            removed = self._entries.pop(discard, None)
            self._entries[key] = (time.monotonic() + self._idle_seconds, entry)
            if self._timer is None:
                self._schedule(self._idle_seconds)
        del removed

    def _schedule(self, delay: float) -> None:
        # One daemon timer per cache. A hit only moves its entry's deadline.
        self._timer = threading.Timer(delay, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def _expire(self) -> None:
        with self._lock:
            now = time.monotonic()
            expired = [key for key, (deadline, _) in self._entries.items() if deadline <= now]
            removed = [self._entries.pop(key) for key in expired]
            self._timer = None
            if self._entries:
                self._schedule(min(deadline for deadline, _ in self._entries.values()) - now)
        # Destruction of large JSON trees must not hold the lookup lock.
        if removed:
            removed.clear()
            _trim_linux_heap(collect=False)


_EVIDENCE_CACHE = _EvidenceCache()


def _compact_discovery_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Drop gigabyte-scale per-function fact manifests after digest verification."""
    receipt = payload.get("receipt")
    if not isinstance(receipt, dict) or "function_fact_summaries" not in receipt:
        return payload, False
    compact_receipt = {
        k: v for k, v in receipt.items() if k not in {"function_fact_summaries", "behaviour_summaries"}
    }
    return {**payload, "receipt": compact_receipt}, True


def _file_sha256_bytes(handle: BinaryIO) -> bytes:
    hasher = hashlib.sha256()
    while chunk := handle.read(1024 * 1024):
        hasher.update(chunk)
    return hasher.digest()


def _trim_linux_heap(*, collect: bool = True) -> None:
    if collect:
        gc.collect()
    if sys.platform.startswith("linux"):
        try:
            ctypes.CDLL("libc.so.6").malloc_trim(0)
        except OSError:
            pass


def _load_evidence_cached(
    path: Path,
    *,
    copy: bool = True,
    include_fact_summaries: bool = True,
    cache: bool = True,
    progress: EvidenceProgress | None = None,
) -> tuple[dict[str, Any], str | None]:
    if not path.is_file():
        raise ProjectSemanticsError("发现证据文件不存在，请重新发现。")
    is_discovery = path.name.startswith("discovery-")
    key: tuple[Path, bytes] | None = None
    with path.open("rb") as handle:
        large = os.fstat(handle.fileno()).st_size >= _EVIDENCE_CACHE_MIN_BYTES
        # The decoder also hashes the bytes it consumes. A cold discovery
        # needs no preliminary pass over an archive that cannot be cached yet.
        if cache and large and (not is_discovery or _EVIDENCE_CACHE.has_path(path)):
            key = (path, _file_sha256_bytes(handle))
            cached = _EVIDENCE_CACHE.get(key, include_fact_summaries=include_fact_summaries)
            if cached is not None:
                return (deepcopy(cached[0]) if copy else cached[0]), cached[1]
            handle.seek(0)
        if large:
            from .evidence_json import read_evidence_json

            payload, digest = read_evidence_json(handle, progress)
            # Use exactly the bytes decoded, even if the file was edited in
            # place between the cache lookup and the read.
            if cache:
                key = (path, digest)
        else:
            payload = json.loads(handle.read().decode("utf-8"))
    if not isinstance(payload, dict):
        raise ProjectSemanticsError("发现证据必须是对象。")
    if is_discovery:
        if progress:
            progress.update("digest")
        archive_digest, snap_digest = discovery_digests(payload)
        if path.stem != "discovery-" + archive_digest:
            raise ProjectSemanticsError("发现证据摘要不匹配，请重新发现。")
    else:
        snapshot = payload.get("snapshot")
        snap_digest = streaming_canonical_digest(snapshot) if isinstance(snapshot, dict) else None
    compact, omitted = _compact_discovery_payload(payload) if is_discovery else (payload, False)
    if key is not None:
        # Discovery archives can contain gigabytes of per-function facts.
        # Retain only the compact, verified projection for lightweight callers.
        cached_payload = deepcopy(compact) if copy else compact
        _EVIDENCE_CACHE.put(key, (cached_payload, snap_digest, omitted))
    if is_discovery and not include_fact_summaries:
        if omitted:
            del payload
            # JSON is acyclic. A process-wide collection here would pause all
            # other HTTP requests while walking the retained workflow.
            _trim_linux_heap(collect=False)
        return (deepcopy(compact) if copy else compact), snap_digest
    return payload, snap_digest


def evidence_payload_with_digest(
    root: Path,
    reference: str,
    *,
    copy: bool = True,
    include_fact_summaries: bool = True,
    cache: bool = True,
    progress: EvidenceProgress | None = None,
) -> tuple[dict[str, Any], str | None]:
    name = reference.split("#", 1)[0]
    from ..common.layout import normalize_legacy_relpath, resolve_existing_or_new

    normalized_name = normalize_legacy_relpath(name)
    path = (root / normalized_name).resolve()
    directory = (root / ".zscope" / "semantics").resolve()
    if not path.is_file() and normalized_name != name:
        legacy_path = (root / name).resolve()
        legacy_dir = (root / ".zscope_snapshots" / "semantics").resolve()
        if legacy_dir.is_relative_to(root.resolve()) and legacy_path.is_relative_to(legacy_dir):
            path = legacy_path
            directory = legacy_dir
    if (
        not directory.is_relative_to(root.resolve())
        or not name
        or not path.is_relative_to(directory)
        or path.suffix != ".json"
    ):
        raise ProjectSemanticsError("证据引用不属于当前工程。")
    if cache:
        with _EVIDENCE_CACHE.reader(path):
            return _load_evidence_cached(
                path, copy=copy, include_fact_summaries=include_fact_summaries, progress=progress
            )
    return _load_evidence_cached(
        path,
        copy=copy,
        include_fact_summaries=include_fact_summaries,
        cache=False,
        progress=progress,
    )


def evidence_payload(
    root: Path,
    reference: str,
    *,
    copy: bool = True,
    include_fact_summaries: bool = True,
    cache: bool = True,
) -> dict[str, Any]:
    payload, _ = evidence_payload_with_digest(
        root,
        reference,
        copy=copy,
        include_fact_summaries=include_fact_summaries,
        cache=cache,
    )
    return payload


def discovery_current(
    document: Mapping[str, Any],
    root: Path,
    config_path: Path | None = None,
    *,
    scan: bool = False,
    on_current: Callable[[dict[str, Any]], None] | None = None,
    progress: EvidenceProgress | None = None,
) -> tuple[bool, str]:
    receipt = document.get("discovery_receipt") or {}
    evidence_ref = str(receipt.get("evidence_ref") or "").strip()
    if not evidence_ref:
        return False, "尚未执行项目原语发现。"
    try:
        # One-shot scan pre-checks do not need to pin multi-GB workflow.contexts
        # inside _EVIDENCE_CACHE for the entire lifetime of the scanner process.
        evidence, workflow_digest = evidence_payload_with_digest(
            root,
            evidence_ref,
            copy=False,
            include_fact_summaries=False,
            cache=not scan,
            progress=progress,
        )
        try:
            snapshot = evidence.get("receipt", {}).get("workflow")
            # Legacy receipts can be adopted only when they actually contain the
            # same verifiable inputs, never on timestamp or confirmed count alone.
            if not isinstance(snapshot, dict) or snapshot.get("schema") != WORKFLOW_SCHEMA:
                return False, "缺少可核验的发现输入收据，请重新发现。"
            actual_digest = workflow_digest or canonical_digest(snapshot)
            if receipt.get("workflow_digest") != actual_digest:
                return False, "发现收据与机器证据版本不一致，请重新发现。"
            if snapshot.get("review_policy") != receipt.get("review_policy"):
                return False, "审阅方式与发现证据不一致，请重新发现。"
            if snapshot.get("review_policy") == REVIEW_POLICY and (
                receipt.get("resource_summary") != evidence["receipt"].get("resource_summary")
            ):
                return False, "资源统计与发现证据不一致，请重新发现。"
            if (receipt.get("blocking_coverage_gaps") or []) != (
                evidence.get("receipt", {}).get("blocking_coverage_gaps") or []
            ):
                return False, "阻塞性缺口与发现证据不一致，请重新发现。"
            if progress:
                progress.update("inputs")
            if not scan and not _inputs_match(
                snapshot.get("inputs"), project_inputs(root, config_path)
            ):
                return False, "源码、构建配置或契约版本已变化，请重新发现。"
            if snapshot.get("roots_digest") != roots_digest(document):
                return False, "项目原语规格已变化，请重新发现。"
            if scan:
                # Each selected native instance validates its own current compiler inputs.
                return True, ""
        finally:
            if scan:
                del evidence
                _trim_linux_heap()
        contexts = snapshot.get("contexts", [])
        from ..retrieval.build_context import input_validation_pass

        path_state_cache: dict[Path, Any] = {}
        lookup_path_caches: dict[str, dict[Any, Any]] = {}
        with input_validation_pass():
            if not contexts:
                return False, "native 依赖或编译实例已失效，请重新发现。"
            for index, context in enumerate(contexts):
                if progress:
                    progress.update("contexts", index, len(contexts))
                if not _discovery_context_current(
                    context,
                    snapshot.get("lookup_inputs") or {},
                    path_state_cache=path_state_cache,
                    path_caches=lookup_path_caches,
                ):
                    return False, "native 依赖或编译实例已失效，请重新发现。"
        tool = snapshot.get("native_tool") or {}
        if not native_tool_current(tool):
            return False, "native 工具已变化，请重新发现。"
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return False, f"发现证据不可核验：{exc}"
    # Read-only consumers can use the exact archive just verified. Reopening
    # the path here would both hash it again and race an external replacement.
    if on_current is not None:
        on_current(evidence)
    return True, ""


def workflow_status(
    document: Mapping[str, Any],
    root: Path,
    config_path: Path | None = None,
    *,
    scan: bool = False,
    on_current: Callable[[dict[str, Any]], None] | None = None,
    progress: EvidenceProgress | None = None,
) -> dict[str, Any]:
    receipt = document.get("discovery_receipt") or {}
    from .project_semantics import BUILTIN_ONLY_SKIPPED

    if receipt.get("declaration") == BUILTIN_ONLY_SKIPPED:
        from ..orchestration.primitive_tasks import PrimitiveTasks

        active = config_path is not None and PrimitiveTasks(config_path).has_active()
        return {
            "schema": WORKFLOW_SCHEMA, "stage": "discovering" if active else "ready_builtin_only",
            "ready": not active, "discovery_current": False, "review_complete": False,
            "reasons": ["原语任务正在运行"] if active else [], "coverage_gap_count": None,
            "can_complete": False, "declaration": BUILTIN_ONLY_SKIPPED,
        }
    declared = bool(receipt.get("declaration")) or any(
        row.get("primitive") for row in document.get("interfaces", [])
    )
    current, reason = discovery_current(
        document, root, config_path, scan=scan, on_current=on_current, progress=progress
    )
    if progress:
        progress.update("review")
    try:
        checks = semantics_readiness(document, project_root=root)
        row_ready, reasons = checks.ready, list(checks.reasons)
    except ValueError as exc:
        row_ready, reasons = False, [str(exc)]
    review = receipt.get("human_review") or {}
    decisions = decisions_digest(document)
    reviewed = review.get("decisions_digest") == decisions and review.get(
        "evidence_ref"
    ) == receipt.get("evidence_ref")
    automatic = (
        receipt.get("review_policy") == REVIEW_POLICY
        and receipt.get("discovery_decisions_digest") == decisions
        and row_ready and current
    )
    remaining = sum(
        row.get("status") in {"stale", "pending"}
        for key in COLLECTIONS for row in document.get(key, [])
    )
    stage = (
        "undeclared"
        if not declared
        else (
            "needs_discovery"
            if not current
            else "ready" if row_ready and (reviewed or automatic) else "needs_review"
        )
    )
    if declared and not current and receipt.get("evidence_ref"):
        stage = "needs_rediscovery"
    active = False
    if config_path is not None:
        from ..orchestration.primitive_tasks import PrimitiveTasks

        active = PrimitiveTasks(config_path).has_active()
        if active:
            stage = "discovering"
            reasons.insert(0, "原语准备任务正在执行，请等待完成或取消后再发布语义或启动扫描。")
    return {
        "schema": WORKFLOW_SCHEMA,
        "stage": stage,
        "ready": stage == "ready",
        "discovery_current": current,
        "review_complete": (reviewed or automatic) and current,
        "automatic_ready": automatic and not active,
        "resource_summary": {**(receipt.get("resource_summary") or {}), "disputed": remaining},
        "reasons": ([reason] if reason else []) + reasons,
        "coverage_gap_count": receipt.get("coverage_gap_count"),
        "can_complete": declared and current and row_ready and not active and not automatic,
        "declaration": receipt.get("declaration") or ("custom" if declared else None),
    }


def catalog_entries(
    receipt: Mapping[str, Any], state: str, *, category: str = "", kind: str = "",
    query: str = "", reviews: Any = None,
) -> list[dict[str, Any]]:
    """One current, read-only projection for CLI, Web and MCP."""
    from .api_directory import filter_cards

    directory = receipt.get("api_directory") or {}
    docs = directory.get("groups", [])
    if reviews is not None and state in {"catalog", "interfaces", "optional"}:
        docs = reviews.annotate_groups(docs)
    if state in {"catalog", "interfaces"}:
        cards = [*receipt.get("resource_groups", []), *receipt.get("recommended_groups", [])]
        for g in docs:
            if state == "interfaces" or category or kind or query or g.get("featured"):
                if g.get("status") != "suggestion" or state == "interfaces":
                    cards.append(g)
        cards.sort(key=lambda g: (
            -g.get("caller_count", 0), -g.get("paired_callers", g.get("common_callers", 0)),
            -g.get("file_count", 0), -g.get("module_count", 0),
            g.get("status") == "recommended", g.get("id", ""),
        ))
    elif state == "optional":
        cards = [*receipt.get("optional_clues", []),
                 *(g for g in docs if g.get("status") == "suggestion")]
    else:
        section = {"resources": "resource_groups", "recommended": "recommended_groups"}[state]
        cards = list(receipt.get(section, []))
    return filter_cards(cards, category=category, kind=kind, query=query, details=directory.get("details"))


def resource_summary_text(status: Mapping[str, Any]) -> str:
    data = status.get("resource_summary") or {}
    if "functions" not in data:
        return ""
    directory = data.get("directory") or {}
    extra = (
        f" · 目录关系 {directory['relations']} · 独立宏 {directory['independent_macros']}"
        f" · 宏别名 {directory['macro_aliases']} · 复合宏 {directory['compound_macros']}"
        f" · 折叠 {directory['folded']}" if directory else ""
    )
    return " · ".join(
        f"{label} {data.get(key, 0)}"
        for key, label in (
            ("functions", "函数实例"),
            ("families", "资源类别"),
            ("adopted", "自动采用"),
            ("wrappers", "推导包装"),
            ("recommended", "推荐配对"),
            ("caller_coverage", "独立调用者"),
            ("paired_caller_coverage", "成对调用者"),
            ("file_coverage", "覆盖文件"),
            ("disputed", "待审"),
            ("optional", "可选线索"),
            ("candidate_functions", "模型候选"),
            ("candidate_groups", "候选资源组"),
            ("model_groups", "模型分析组"),
            ("llm_processed", "模型处理"),
            ("requests", "模型请求"),
            ("cache_hits", "缓存命中"),
            ("total_tokens", "Token"),
        )
    ) + extra


def require_workflow(config: Any) -> None:
    if config.project.language == "java":
        return
    path = config.project.semantics_file
    if not path:
        raise ProjectSemanticsError("请先配置 project.semantics_file 并完成项目原语引导。")
    document = ProjectSemanticsStore(path).read(allow_unbound_primitive_proposals=True)
    config_path = getattr(config, "config_path", None)
    status = workflow_status(
        document, config.project.project_root, Path(config_path) if config_path else None, scan=True
    )
    if not status["ready"] and not (
        status["stage"] == "needs_review" and status["review_complete"]
    ):
        raise ProjectSemanticsError(
            "项目原语尚未就绪（"
            + status["stage"]
            + "）："
            + "; ".join(status["reasons"][:8])
            + "；请运行 --discover-primitives 并完成 review-semantics。"
        )


def save_document(
    path: Path,
    document: Mapping[str, Any],
    *,
    expected_revision: str,
    root: Path,
    allow_proposals: bool = True,
) -> str:
    with project_activity(root):
        if revision(path) != expected_revision:
            raise SemanticsConflict("语义文档已被其他操作更新。草稿已保留，请重新载入并比较。")
        validated = validate_project_semantics(
            document, allow_unbound_primitive_proposals=allow_proposals
        )
        _yaml_round_trip_dump(path, validated)
        return revision(path)


def complete_review(
    path: Path, *, root: Path, config_path: Path | None, expected_revision: str
) -> str:
    with project_activity(root):
        document = ProjectSemanticsStore(path).read()
        status = workflow_status(document, root, config_path)
        if not status["can_complete"]:
            raise ProjectSemanticsError("尚不能完成审阅：" + "; ".join(status["reasons"]))
        from .project_semantics import stamp_reviewed_sources

        stamp_reviewed_sources(document, root)
        document["discovery_receipt"]["human_review"] = {
            "schema": WORKFLOW_SCHEMA,
            "completed_at_epoch": int(time.time()),
            "decisions_digest": decisions_digest(document),
            "evidence_ref": document["discovery_receipt"]["evidence_ref"],
        }
        return save_document(
            path, document, expected_revision=expected_revision, root=root, allow_proposals=False
        )
