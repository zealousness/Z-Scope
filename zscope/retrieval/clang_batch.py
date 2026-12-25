"""Native TU extraction with resumable packages and atomic public projection.

Each package retains its compile context and exact UTF-8 coordinates. Existing
query tables are a compatible projection; raw packages are never name-keyed.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import time
import threading
import zlib
from collections import Counter
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from types import SimpleNamespace
from contextvars import copy_context
from ..common.scan_profile import current_profile
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple, cast

from .indexing_identity import (
    atomic_json,
    command_identity,
    dependencies_current,
    digest_json,
    executable_identity,
    file_digest,
    load_commands,
    InputValidator,
    include_search_roots,
    include_probes_current,
)
from .indexing_runtime import admitted_workers, run_process, heartbeat
from .knowledge_db import KnowledgeDB
from .compiler_compat import POLICY_VERSION as ARGUMENT_POLICY_VERSION, POLICY_DIGEST
from .clang_derived_cache import DerivedCache, cache_key
from .clang_source_snapshot import DerivedSourceSnapshots
from .build_context import BuildContext
from .clang_fact_storage import (
    BLOB_ENCODING,
    PROTOCOL,
    FactDictionary,
    hydrate_v3_fact,
    read_blob_record,
    records,
    wire_records,
)

logger = logging.getLogger(__name__)
PRODUCER = "zscope.batch.v5"
FAILURE_LOG_SAMPLES = 3


def _include_lookups_hydrated(lookups: Any) -> bool:
    """Reject cached v3 lookup receipts whose file dictionary references were not expanded."""
    if lookups is None:
        return True
    if not isinstance(lookups, dict):
        return False
    for group in ("queries", "probe_lookups"):
        entries = lookups.get(group)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for field in ("location", "spelling_begin", "spelling_end"):
                loc = entry.get(field)
                if isinstance(loc, dict) and "f" in loc and "file" not in loc:
                    return False
    return True

def _diagnostic_preview(text: str, limit: int = 2000) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    marker = "\n... [diagnostic truncated; see stderr log] ...\n"
    remaining = limit - len(marker)
    head = remaining * 3 // 4
    return text[:head] + marker + text[-(remaining - head) :]


class BatchExtractionError(RuntimeError):
    """Keep process diagnostics structured until the coordinator reports them."""

    def __init__(self, code: str, detail: str, metrics: Optional[Dict[str, Any]] = None):
        super().__init__(detail)
        self.code = code
        self.metrics = dict(metrics or {})


def probe_indexer(command: str) -> Tuple[Optional[Tuple[str, Dict[str, Any]]], str]:
    """Probe a clang batch indexer and return ``((executable, capability), '')`` or ``(None, reason)``."""
    executable = shutil.which(command)
    if not executable:
        return None, "missing"
    try:
        response = subprocess.run(
            [executable, "--version"], capture_output=True, text=True, timeout=10, check=False
        )
        value = json.loads(response.stdout)
        if (
            response.returncode
            or not isinstance(value, dict)
            or value.get("protocol") != PROTOCOL
            or value.get("dictionary_version") != 1
            or value.get("compression") != ["none", "gzip"]
            or value.get("position_encoding") != "utf-8"
        ):
            logger.warning(
                "Clang batch indexer lacks %s (dictionary v1, gzip); rebuild zscope-clang-indexer: %s",
                PROTOCOL,
                executable,
            )
            return None, "incompatible"
        if (
            value.get("argument_policy_version") != ARGUMENT_POLICY_VERSION
            or value.get("argument_policy_digest") != POLICY_DIGEST
        ):
            logger.warning(
                "Clang batch indexer lacks argument policy v%d; rebuild zscope-clang-indexer: %s",
                ARGUMENT_POLICY_VERSION,
                executable,
            )
            return None, "incompatible"
        return (executable, value), ""
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, "probe_failed"


def find_indexer(command: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    return probe_indexer(command)[0]


def _file(row: Dict[str, Any]) -> str:
    location = row.get("owner") or row.get("location") or row.get("begin") or {}
    return str(location.get("file") or "")


def _artifact_version(path: Path) -> List[int]:
    observed = path.stat()
    return [observed.st_dev, observed.st_ino, observed.st_size, observed.st_mtime_ns, observed.st_ctime_ns]


class BatchIndexer:
    def __init__(self, backend: Any, executable: str, capability: Dict[str, Any]):
        self._native_cache: Optional[DerivedCache] = None
        self._native_sources: Optional[DerivedSourceSnapshots] = None
        backend_cancel = getattr(backend, "_cancel_event", None)
        self.cancel = backend_cancel if isinstance(backend_cancel, threading.Event) else threading.Event()
        self.backend = backend
        self.root = Path(backend._source_path).resolve()
        self.db = backend._db
        self.executable = executable
        self.tool = {"binary": executable_identity(executable), "capability": capability}
        owner = Path(self.db._db_path).resolve()
        from ..common.layout import clang_batch_cache_dir, project_state_dir

        self.legacy_cache = owner.parent / "clang_batch_cache"
        try:
            owner.relative_to(project_state_dir(self.root).resolve())
            self.cache = clang_batch_cache_dir(self.root)
        except ValueError:
            # Explicit isolated DB paths (e.g. incremental replay A/B branches)
            # keep branch-local caches so independent runs never share state.
            self.cache = self.legacy_cache
        legacy_memory = os.environ.get("Z_SCOPE_CLANG_BATCH_MEMORY_MB")
        self.process_memory_limit_mb = max(256, int(legacy_memory or "8192"))
        self.worker_reservation_mb = max(
            256, int(os.environ.get("Z_SCOPE_CLANG_BATCH_RESERVATION_MB", legacy_memory or "2048"))
        )
        self.cache.mkdir(parents=True, exist_ok=True)
        self.validation_excludes = [self.cache]
        if self.legacy_cache != self.cache:
            self.validation_excludes.append(self.legacy_cache)
        for database in (
            owner,
            owner.parent / "clang_derived_cache.sqlite3",
            owner.parent / "clang_type_refs_cache.sqlite3",
        ):
            self.validation_excludes.extend(
                Path(str(database) + suffix) for suffix in ("", "-wal", "-shm", "-journal")
            )
        self.validation_excludes.append(owner.parent / "clang_type_refs_report.json")
        self.validation_excludes.append(self.root / ".cache" / "clangd")
        # The ordinary CLI publishes these fixed scan/report names in the project
        # root after the native input snapshot has been taken.  They are
        # Z-SCOPE outputs, not compiler inputs; allowing their first creation
        # to alter include-search membership would force an unrelated rebuild
        # or invalidate live job runtime outputs mid-scan.  Keep this list
        # exact -- arbitrary names must remain visible because C/C++ may
        # include any filename.
        self.validation_excludes.extend(
            self.root / name
            for name in (
                "entry_functions_list.json",
                "entry_functions_diff.json",
                "report.json",
                "report.md",
                "report.timings.json",
                "zscope_batch_report.json",
                "zscope_batch_report.md",
                "zscope_batch_report.timings.json",
            )
        )
        if backend._compile_commands_path:
            self.validation_excludes.append(
                Path(backend._compile_commands_path).parent / ".cache" / "clangd"
            )
        self.validator = InputValidator(self.validation_excludes)
        self.stats: Dict[str, Any] = {
            "producer": PRODUCER,
            "compiled_tus": 0,
            "reused_tus": 0,
            "failed_tus": [],
            "fallback_files": [],
            "rpc_requests_native": 0,
            "completed_tus": 0,
            "remaining_tus": 0,
            "failure_logs_suppressed": 0,
            "argument_retries": 0,
        }

    def _jobs(self, allowed_sources: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
        path = Path(self.backend._compile_commands_path)
        self.command_file_hash = file_digest(path)
        selected: Dict[str, Dict[str, Any]] = {}
        rows = load_commands(path)
        if allowed_sources is None:
            allowed_sources = {str(p.resolve()) for p in self.backend._collect_source_files()}
        from .portable_identity import (
            portable_command_identity,
            portable_executable_identity,
            portable_path_token,
        )

        portable_tool = (
            {
                "binary": portable_executable_identity(self.tool["binary"]),
                "capability": self.tool.get("capability"),
            }
            if isinstance(self.tool, dict) and self.tool.get("binary")
            else None
        )
        portable_includes = [portable_path_token(p, self.root) for p in self.backend._include_paths]
        portable_excludes = [portable_path_token(p, self.root) for p in self.backend._exclude_paths]
        for ordinal, row in enumerate(rows):
            identity = command_identity(row, path.parent)
            source = Path(identity["source"])
            if source.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx"}:
                continue
            if str(source) not in allowed_sources:
                continue
            context = digest_json(identity)
            if context in selected:
                continue
            key = digest_json(
                {
                    "producer": PRODUCER,
                    "argument_policy_version": ARGUMENT_POLICY_VERSION,
                    "argument_policy_digest": POLICY_DIGEST,
                    "command": identity,
                    "tool": self.tool,
                    "root": str(self.root),
                    "includes": [str(p) for p in self.backend._include_paths],
                    "excludes": [str(p) for p in self.backend._exclude_paths],
                }
            )
            portable_cmd, portable_reason = portable_command_identity(identity, self.root)
            portable_key = (
                digest_json(
                    {
                        "producer": PRODUCER,
                        "argument_policy_version": ARGUMENT_POLICY_VERSION,
                        "argument_policy_digest": POLICY_DIGEST,
                        "command": portable_cmd,
                        "tool": portable_tool,
                        "root": "<PROJECT_ROOT>",
                        "includes": portable_includes,
                        "excludes": portable_excludes,
                    }
                )
                if portable_tool is not None and portable_cmd is not None and not portable_reason
                else ""
            )
            selected[context] = {
                **identity,
                "context": context,
                "command_identity": identity,
                "key": key,
                "portable_key": portable_key,
                "ordinal": ordinal,
                "root": str(self.root),
                "includes": [str(p.resolve()) for p in self.backend._include_paths],
                "excludes": [str(p.resolve()) for p in self.backend._exclude_paths],
            }
        source_counts = Counter(job["source"] for job in selected.values())
        self.stats.update(
            command_entries=len(rows),
            selected_compile_contexts=len(selected),
            variant_sources={source: count for source, count in source_counts.items() if count > 1},
            projection_complete=all(count == 1 for count in source_counts.values()),
        )
        if file_digest(path) != self.command_file_hash:
            raise RuntimeError("compilation database changed while planning native extraction")
        return list(selected.values())

    @staticmethod
    def _portableize_value(value: Any, root: Path) -> Any:
        from .portable_identity import PROJECT_ROOT_TOKEN

        root_str = str(root.resolve()).rstrip("/")
        prefix = root_str + "/"

        def _convert(item: Any) -> Any:
            if isinstance(item, str):
                if item == root_str:
                    return PROJECT_ROOT_TOKEN
                if item.startswith(prefix):
                    return PROJECT_ROOT_TOKEN + item[len(root_str) :]
                return item
            if isinstance(item, list):
                return [_convert(v) for v in item]
            if isinstance(item, dict):
                return {
                    (_convert(k) if isinstance(k, str) else k): _convert(v)
                    for k, v in item.items()
                }
            return item

        return _convert(value)

    @staticmethod
    def _relocate_portable_value(value: Any, root: Path) -> Any:
        from .portable_identity import PROJECT_ROOT_TOKEN

        root_resolved = root.resolve()
        prefix = PROJECT_ROOT_TOKEN + "/"

        def _convert(item: Any) -> Any:
            if isinstance(item, str):
                if item == PROJECT_ROOT_TOKEN:
                    return str(root_resolved)
                if item.startswith(prefix):
                    rel = item[len(prefix) :]
                    resolved = (root_resolved / rel).resolve()
                    resolved.relative_to(root_resolved)
                    return str(resolved)
                return item
            if isinstance(item, list):
                return [_convert(v) for v in item]
            if isinstance(item, dict):
                return {
                    (_convert(k) if isinstance(k, str) else k): _convert(v)
                    for k, v in item.items()
                }
            return item

        return _convert(value)

    def _cached(self, job: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        exact_manifest_found = False
        for cache_dir in (self.cache, self.legacy_cache):
            if cache_dir != self.cache and not cache_dir.is_dir():
                continue
            manifest_path = cache_dir / (job["key"] + ".json")
            if manifest_path.exists():
                exact_manifest_found = True
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                artifact = cache_dir / (job["key"] + ".jsonl.gz")
                if (
                    manifest.get("key") == job["key"]
                    and manifest.get("dependencies_complete")
                    and self.validator.dependencies(manifest.get("dependencies"))
                    and self.validator.searches(manifest.get("search_directories"))
                    and _include_lookups_hydrated(manifest.get("include_lookups"))
                    and include_probes_current(
                        manifest.get("include_probes"), manifest.get("include_lookups")
                    )
                    and (
                        _artifact_version(artifact) == manifest.get("artifact_version")
                        or file_digest(artifact) == manifest.get("artifact_sha256")
                    )
                ):
                    return {**manifest, "artifact": str(artifact), "reused": True}
            except (OSError, ValueError):
                pass
        portable_key = str(job.get("portable_key") or "")
        if portable_key and not exact_manifest_found:
            try:
                manifest = json.loads(
                    (self.cache / f"p_{portable_key}.json").read_text(encoding="utf-8")
                )
                artifact_name = str(manifest.get("artifact_name") or "")
                if (
                    manifest.get("portable_key") == portable_key
                    and manifest.get("dependencies_complete")
                    and artifact_name
                    and Path(artifact_name).name == artifact_name
                ):
                    artifact = self.cache / artifact_name
                    relocated_deps = self._relocate_portable_value(
                        manifest.get("dependencies") or {}, self.root
                    )
                    relocated_searches = self._relocate_portable_value(
                        manifest.get("search_directories"), self.root
                    )
                    relocated_probes = self._relocate_portable_value(
                        manifest.get("include_probes"), self.root
                    )
                    relocated_lookups = self._relocate_portable_value(
                        manifest.get("include_lookups"), self.root
                    )
                    if (
                        self.validator.dependencies(relocated_deps)
                        and self.validator.searches(relocated_searches)
                        and _include_lookups_hydrated(relocated_lookups)
                        and include_probes_current(relocated_probes, relocated_lookups)
                        and file_digest(artifact) == manifest.get("artifact_sha256")
                    ):
                        return {
                            **manifest,
                            "key": job["key"],
                            "context": job["context"],
                            "source": job["source"],
                            "artifact": str(artifact),
                            "dependencies": relocated_deps,
                            "search_directories": relocated_searches,
                            "include_probes": relocated_probes,
                            "include_lookups": relocated_lookups,
                            "relocated_origin_root": str(manifest.get("origin_root") or ""),
                            "reused": True,
                        }
            except (OSError, ValueError):
                pass
        return None

    def _extract(self, job: Dict[str, Any]) -> Dict[str, Any]:
        cached = self._cached(job)
        if cached:
            if profile := current_profile():
                profile.tool("zscope_clang_indexer", 0.0, hit=True)
            return cached
        job_path = self.cache / (job["key"] + ".job.json")
        atomic_json(job_path, job)
        directory = Path(job["directory"])
        # Build directories may be outside the scanned source root. Never
        # substitute another cwd: relative includes and response files use it.
        try:
            directory_stat = directory.stat()
        except OSError as exc:
            code = (
                "compile_directory_missing"
                if isinstance(exc, FileNotFoundError)
                else "compile_directory_unavailable"
            )
            raise BatchExtractionError(
                code,
                f"Cannot access compile_commands.json directory {str(directory)!r} "
                f"from the Z-SCOPE process: {exc}. The complete working directory "
                "must exist, including its leaf directories and symlink targets; "
                "it may be outside the source root. Restore the build inputs or "
                "regenerate the compilation database for this environment.",
                {"stage": "preflight", "errno": exc.errno, "filename": exc.filename},
            ) from exc
        if not stat.S_ISDIR(directory_stat.st_mode):
            raise BatchExtractionError(
                "compile_directory_not_directory",
                f"compile_commands.json directory {str(directory)!r} is not a directory",
                {"stage": "preflight"},
            )
        self.validator.directories(include_search_roots(job["arguments"], directory))
        # These inputs need explicit module/PCH provenance not present in v1.
        # Auto mode retains their LSP route instead of publishing partial facts.
        if any(
            arg.startswith(("-include-pch", "-fmodule", "-include-pth")) for arg in job["arguments"]
        ):
            raise BatchExtractionError(
                "module_or_pch_context_requires_lsp", "module_or_pch_context_requires_lsp"
            )
        temporary = self.cache / (job["key"] + ".partial.jsonl.gz")
        try:
            process = run_process(
                [self.executable, "--job", str(job_path), "--output", str(temporary), "--compress", "gzip"],
                cwd=directory,
                # LibTooling resolves paths frequently. Avoid testing a stale
                # inherited PWD (which may be a Windows-mounted path in WSL).
                env=dict(os.environ, PWD=str(directory)),
                output_prefix=self.cache / job["key"],
                timeout=1800,
                memory_limit_mb=self.process_memory_limit_mb,
                cancel=self.cancel,
                label="clang-batch:" + job["source"],
                log_level=logging.DEBUG,
            )
        except OSError as exc:
            raise BatchExtractionError(
                "process_start_failed",
                f"Cannot run indexer {self.executable!r} with cwd={str(directory)!r}: {exc}",
                {"errno": exc.errno, "filename": exc.filename},
            ) from exc
        footer: Dict[str, Any] = {}
        footer_dictionary: Optional[FactDictionary] = None
        target_values: Dict[str, Any] = {}
        artifact_error = ""
        first = True
        try:
            for row, dictionary in wire_records(temporary):
                if first and row.get("protocol") != PROTOCOL:
                    raise ValueError("native artifact protocol mismatch")
                first = False
                if row.get("kind") == "program_function":
                    target_values.update(
                        {
                            key: value
                            for key, value in row.get("target_values", {}).items()
                            if key.startswith("target.")
                        }
                    )
                footer = row
                footer_dictionary = dictionary
            if footer.get("kind") != "complete":
                raise ValueError("native artifact missing complete footer")
            if footer_dictionary is None:
                raise ValueError("v3 compilation package is missing its dictionary")
            footer = footer_dictionary.hydrate(footer)
        except (EOFError, OSError, ValueError) as exc:
            artifact_error = f"{type(exc).__name__}: {exc}"
        adjustments = footer.get("argument_adjustments", {}) if not artifact_error else {}
        if not isinstance(adjustments, dict):
            artifact_error = "native artifact has invalid argument adjustments"
            adjustments = {}
        attempts = adjustments.get("attempts", [])
        if not isinstance(attempts, list) or any(
            not isinstance(attempt, dict) for attempt in attempts
        ):
            artifact_error = "native artifact has invalid argument attempts"
            adjustments, attempts = {}, []
        metrics = {**process.metrics, "argument_adjustments": adjustments}
        if (
            process.returncode
            or process.metrics.get("timed_out")
            or process.metrics.get("memory_exceeded")
            or process.metrics.get("cancelled")
        ):
            code = next(
                (
                    name
                    for name in ("timed_out", "memory_exceeded", "cancelled")
                    if process.metrics.get(name)
                ),
                "process_signal" if process.returncode < 0 else "process_exit",
            )
            raise BatchExtractionError(
                code,
                "native extraction failed: "
                + (_diagnostic_preview(process.stderr) or "no stderr output"),
                {**metrics, "exit_code": process.returncode},
            )
        if not artifact_error and (
            adjustments.get("policy_version") != ARGUMENT_POLICY_VERSION
            or adjustments.get("policy_digest") != POLICY_DIGEST
            or not 1 <= len(attempts) <= 2
            or any(
                not isinstance(attempt.get("error_count"), int) or attempt["error_count"] < 0
                for attempt in attempts
            )
        ):
            artifact_error = "native artifact missing supported argument policy and attempts"
        if not artifact_error and (
            not footer.get("success") or (attempts and attempts[-1].get("error_count", 0))
        ):
            artifact_error = "native artifact missing successful error-free footer"
        if artifact_error:
            raise BatchExtractionError(
                "artifact_invalid",
                artifact_error + "; " + (_diagnostic_preview(process.stderr) or "no stderr output"),
                metrics,
            )
        dependencies = footer.get("dependency_digests", {})
        if not dependencies_current(dependencies):
            raise BatchExtractionError(
                "source_or_dependency_changed_during_parse",
                "source_or_dependency_changed_during_parse",
                metrics,
            )
        complete = bool(footer.get("dependencies_complete")) and set(footer["dependencies"]) <= set(
            dependencies
        )
        probes = footer.get("include_probes")
        lookups = footer.get("include_lookups")
        complete = complete and include_probes_current(probes, lookups)
        search_roots = include_search_roots(job["arguments"], Path(job["directory"]), dependencies)
        search_roots.extend(Path(path) for path in footer.get("search_directories", []))
        searches = self.validator.directories(search_roots)
        artifact = self.cache / (job["key"] + ".jsonl.gz")
        temporary.replace(artifact)
        version = _artifact_version(artifact)
        artifact_sha = file_digest(artifact)
        if version != _artifact_version(artifact) or artifact_sha == "missing":
            raise BatchExtractionError("artifact_changed", "native package changed after extraction", metrics)
        return {
            "key": job["key"],
            "context": job["context"],
            "source": job["source"],
            "artifact": str(artifact),
            "artifact_sha256": artifact_sha,
            "artifact_version": version,
            "dependencies": dependencies,
            "dependencies_complete": complete,
            "include_probes": probes,
            "include_lookups": lookups,
            "target_values": target_values,
            "search_directories": searches,
            "metrics": process.metrics,
            "argument_adjustments": adjustments,
            "reused": False,
        }

    def _report_failure(self, job: Dict[str, Any], exc: Exception) -> None:
        metrics = dict(exc.metrics) if isinstance(exc, BatchExtractionError) else {}
        adjustments = metrics.pop("argument_adjustments", {})
        self.stats["argument_retries"] += max(0, len(adjustments.get("attempts", [])) - 1)
        code = exc.code if isinstance(exc, BatchExtractionError) else type(exc).__name__
        reason = str(exc).strip() or type(exc).__name__
        failure = {
            "source": job["source"],
            "reason": reason,
            "code": code,
            "exception": type(exc).__name__,
            "context": job["context"],
            "directory": job["directory"],
            "indexer": self.executable,
            "job_path": str(self.cache / (job["key"] + ".job.json")),
            "stderr_path": metrics.get("stderr_path"),
            "stdout_path": metrics.get("stdout_path"),
            "metrics": metrics,
            "argument_adjustments": adjustments,
        }
        self.stats["failed_tus"].append(failure)
        reasons = self.stats.setdefault("failure_reasons", {})
        reasons[code] = reasons.get(code, 0) + 1
        # Keep representative failures visible without thousands of repeated
        # warnings. Every failure remains in the report and DEBUG log.
        level = logging.WARNING
        if reasons[code] > FAILURE_LOG_SAMPLES:
            level = logging.DEBUG
            self.stats["failure_logs_suppressed"] += 1
        logger.log(
            level,
            "[clang-batch-failed] source=%s context=%s reason=%s exit_code=%s "
            "timed_out=%s memory_exceeded=%s cancelled=%s cwd=%s job=%s stderr=%s "
            "sample=%d/%d report=%s detail=%s",
            job["source"],
            job["context"],
            code,
            metrics.get("exit_code"),
            metrics.get("timed_out", False),
            metrics.get("memory_exceeded", False),
            metrics.get("cancelled", False),
            job["directory"],
            failure["job_path"],
            failure["stderr_path"] or "-",
            reasons[code],
            FAILURE_LOG_SAMPLES,
            self.cache / "latest_run.json",
            _diagnostic_preview(reason),
        )

    def run(self) -> bool:
        started = time.monotonic()
        self.stats["complete"] = False
        logger.info(
            "[clang-batch] frontend=%s indexer=%s report=%s",
            self.backend._frontend,
            self.executable,
            self.cache / "latest_run.json",
        )
        try:
            with heartbeat("clang-batch", self.stats), self._import_session():
                ready = self._run()
                self.stats["complete"] = bool(
                    ready
                    and self.stats.get("type_refs_complete", True)
                    and self.stats.get("projection_complete", True)
                    and not self.stats["failed_tus"]
                )
                return ready
        except Exception as exc:
            self.stats["error"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            self.stats["wall_seconds"] = time.monotonic() - started
            atomic_json(self.cache / "latest_run.json", self.stats)
            logger.info(
                "[clang-batch] finished complete=%s phase=%s done=%d/%d compiled=%d "
                "reused=%d failed=%d suppressed=%d argument_retries=%d elapsed=%.1fs report=%s",
                self.stats["complete"],
                self.stats.get("phase", "startup"),
                self.stats["completed_tus"],
                self.stats.get("selected_compile_contexts", 0),
                self.stats["compiled_tus"],
                self.stats["reused_tus"],
                len(self.stats["failed_tus"]),
                self.stats["failure_logs_suppressed"],
                self.stats["argument_retries"],
                self.stats["wall_seconds"],
                self.cache / "latest_run.json",
            )

    _STALE_CACHE_SUFFIXES = (
        ".partial.jsonl.gz",
        ".partial.jsonl",
        ".jsonl.gz",
        ".jsonl",
        ".job.json",
        ".stdout.log",
        ".stderr.log",
        ".json",
    )

    def _prune_stale_cache(self, active_keys: Set[str]) -> int:
        """Remove obsolete TU package generations not referenced by the current plan.

        A toolchain or header upgrade changes every TU's key. Reclaiming obsolete
        cache files before extraction prevents multi-GB 2x disk amplification
        (and downstream SQLite import ENOSPC) on large C/C++ repositories while
        preserving every active key, ``latest_run.json``, and any foreign files.
        """
        if not self.cache.is_dir():
            return 0
        removed = 0
        try:
            entries = list(os.scandir(self.cache))
        except OSError:
            return 0
        for entry in entries:
            name = entry.name
            if name == "latest_run.json" or name.endswith(".tmp"):
                continue
            try:
                if entry.is_symlink() or not entry.is_file():
                    continue
            except OSError:
                continue
            stem: Optional[str] = None
            for suffix in self._STALE_CACHE_SUFFIXES:
                if name.endswith(suffix):
                    stem = name[: -len(suffix)]
                    break
            # Package keys are SHA-256 digests. A common suffix alone does not
            # identify a cache artifact (e.g. a manually saved diagnostic).
            if not stem or stem in active_keys or not re.fullmatch(r"[0-9a-f]{64}", stem):
                continue
            try:
                Path(entry.path).unlink()
                removed += 1
            except OSError:
                pass
        if removed:
            logger.info(
                "[clang-batch] pruned %d stale cache file(s) from %s", removed, self.cache
            )
        return removed

    def _trim_package_cache(self, key: str) -> None:
        """Discard execution temporaries, retaining the reusable TU package.

        The projected staging rows cannot replace the original facts: another
        run may select a different TU context for a shared header. Keep both
        the complete payload and its dependency manifest for warm rebuilds and
        interrupted publication recovery. Retain stderr for retry diagnostics.
        """

        for suffix in (".job.json", ".stdout.log", ".partial.jsonl", ".partial.jsonl.gz"):
            candidate = self.cache / (key + suffix)
            try:
                candidate.unlink()
            except OSError:
                pass

    @contextmanager
    def _import_session(self) -> Iterator[None]:
        self._native_cache = DerivedCache()
        self._native_sources = DerivedSourceSnapshots(
            SimpleNamespace(project_root=self.root), self._native_cache, threading.local()
        )
        self.stats["import_cache"] = self._native_cache.stats
        self.stats["import_paths"] = self._native_sources.stats
        try:
            yield
        finally:
            self.stats["import_cache"] = self._native_cache.snapshot()
            self.stats["import_paths"] = self._native_sources.snapshot()
            self._native_cache.close()
            self._native_cache = None
            self._native_sources = None

    def _portable_referenced_keys(self, jobs: List[Dict[str, Any]]) -> Set[str]:
        """Collect cache artifact keys referenced by active portable manifests."""
        referenced: Set[str] = set()
        for job in jobs:
            portable_key = str(job.get("portable_key") or "")
            if not portable_key:
                continue
            manifest_path = self.cache / f"p_{portable_key}.json"
            if not manifest_path.is_file():
                continue
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if manifest.get("portable_key") != portable_key:
                    continue
                artifact_name = str(manifest.get("artifact_name") or "")
                if artifact_name.endswith(".jsonl.gz") and Path(artifact_name).name == artifact_name:
                    stem = artifact_name[: -len(".jsonl.gz")]
                    if re.fullmatch(r"[0-9a-f]{64}", stem):
                        referenced.add(stem)
            except (OSError, ValueError):
                continue
        return referenced

    def _run(self) -> bool:
        started = time.monotonic()
        self.stats["phase"] = "input_validation"
        files = self.backend._collect_source_files()
        hashes = {str(path.resolve()): file_digest(path) for path in files}
        jobs = self._jobs(set(hashes))
        packages: Dict[str, Dict[str, Any]] = {}
        failed: Set[str] = set()
        workers = admitted_workers(self.backend._max_threads, len(jobs), self.worker_reservation_mb)
        self.stats.update(
            workers=workers,
            remaining_tus=len(jobs),
            worker_reservation_mb=self.worker_reservation_mb,
            process_memory_limit_mb=self.process_memory_limit_mb,
        )
        if jobs and not workers:
            raise RuntimeError(
                "insufficient memory for a batch worker reservation "
                f"({self.worker_reservation_mb} MiB)"
            )
        if jobs:
            from ..orchestration.jobs.scheduler_hook import report_job_phase, report_job_progress

            active_keys = {job["key"] for job in jobs} | self._portable_referenced_keys(jobs)
            self._prune_stale_cache(active_keys)
            self.stats["phase"] = "extract"
            report_job_phase(
                "indexing_clang",
                message=f"extracting {len(jobs)} C/C++ translation unit(s)",
                total=len(jobs),
                unit="tus",
            )
            logger.info(
                "[clang-batch] phase=extract total=%d workers=%d progress_interval=30s "
                "failure_samples_per_reason=%d",
                len(jobs),
                workers,
                FAILURE_LOG_SAMPLES,
            )
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ClangBatch") as pool:
                futures = {pool.submit(copy_context().run, self._extract, job): job for job in jobs}
                try:
                    for future in as_completed(futures):
                        if self.cancel.is_set():
                            for pending_future in futures:
                                pending_future.cancel()
                            return False
                        job = futures[future]
                        try:
                            package = future.result()
                            packages[job["key"]] = package
                            if not package["reused"]:
                                atomic_json(self.cache / (job["key"] + ".json"), package)
                                if job.get("portable_key") and package.get("dependencies_complete"):
                                    from .portable_identity import portable_path_token

                                    portable_manifest = {
                                        "portable_key": job["portable_key"],
                                        "origin_root": str(self.root),
                                        "artifact_name": Path(package["artifact"]).name,
                                        "artifact_sha256": package["artifact_sha256"],
                                        "dependencies_complete": True,
                                        "dependencies": {
                                            portable_path_token(p, self.root): sha
                                            for p, sha in package["dependencies"].items()
                                        },
                                        "search_directories": self._portableize_value(
                                            package.get("search_directories") or {}, self.root
                                        ),
                                        "target_values": package.get("target_values"),
                                        "include_probes": self._portableize_value(
                                            package.get("include_probes"), self.root
                                        ),
                                        "include_lookups": self._portableize_value(
                                            package.get("include_lookups"), self.root
                                        ),
                                        "argument_adjustments": package.get("argument_adjustments"),
                                    }
                                    atomic_json(
                                        self.cache / f"p_{job['portable_key']}.json",
                                        portable_manifest,
                                    )
                                self._trim_package_cache(job["key"])
                                self.stats["argument_retries"] += max(
                                    0,
                                    len(package.get("argument_adjustments", {}).get("attempts", []))
                                    - 1,
                                )
                            self.stats["reused_tus" if package["reused"] else "compiled_tus"] += 1
                        except Exception as exc:
                            failed.add(job["key"])
                            self._report_failure(job, exc)
                        self.stats["completed_tus"] = len(packages) + len(failed)
                        self.stats["remaining_tus"] = len(jobs) - self.stats["completed_tus"]
                        report_job_progress(
                            completed=self.stats["completed_tus"],
                            total=len(jobs),
                            active=min(workers, self.stats["remaining_tus"]),
                            unit="tus",
                        )
                        logger.debug(
                            "[clang-batch] done=%d/%d compiled=%d reused=%d failed=%d",
                            len(packages) + len(failed),
                            len(jobs),
                            self.stats["compiled_tus"],
                            self.stats["reused_tus"],
                            len(failed),
                        )
                except BaseException:
                    self.cancel.set()
                    for future in futures:
                        future.cancel()
                    raise
            report_job_progress(
                completed=self.stats["completed_tus"],
                total=len(jobs),
                active=0,
                unit="tus",
                force=True,
            )
            logger.info(
                "[clang-batch] phase=extract_complete done=%d/%d compiled=%d reused=%d failed=%d",
                self.stats["completed_tus"],
                len(jobs),
                self.stats["compiled_tus"],
                self.stats["reused_tus"],
                len(failed),
            )
        self.stats["extraction_complete"] = len(packages) == len(jobs) and not failed
        covered = (
            set().union(*(set(p["dependencies"]) for p in packages.values())) if packages else set()
        )
        failed_sources = {job["source"] for job in jobs if job["key"] in failed}
        selected_sources = {job["source"] for job in jobs}
        uncompiled = set(hashes) - covered - selected_sources
        self.stats.update(
            uncompiled_files_count=len(uncompiled),
            uncompiled_files_sample=sorted(uncompiled)[:20],
        )
        hashes = {path: digest for path, digest in hashes.items() if path not in uncompiled}
        fallback = failed_sources
        self.stats["fallback_files"] = sorted(fallback)
        from ..orchestration.jobs.scheduler_hook import report_job_phase as _report_finalize_phase

        _report_finalize_phase(
            "indexing_clang_finalize",
            message="publishing Clang symbol and derived indexes",
        )
        batch_only = self.backend._frontend == "batch"
        if failed:
            # Persist the failing commands even when other builds remain usable.
            atomic_json(self.cache / "latest_run.json", self.stats)
            logger.warning(
                "[clang-batch] failed=%d/%d reasons=%s suppressed=%d next=%s fallback_files=%d report=%s",
                len(failed),
                len(jobs),
                self.stats["failure_reasons"],
                self.stats["failure_logs_suppressed"],
                ("publish_healthy_builds" if packages else "strict_batch_abort")
                if batch_only else "lsp_fallback",
                len(fallback),
                self.cache / "latest_run.json",
            )
        if fallback and batch_only and not packages:
            raise RuntimeError(
                f"strict batch extraction incomplete: {len(fallback)} files require LSP"
            )
        if file_digest(Path(self.backend._compile_commands_path)) != self.command_file_hash:
            raise RuntimeError("compilation database changed during extraction")
        input_key = digest_json(
            {
                "files": hashes,
                "compilation_database": self.command_file_hash,
                "jobs": [j["key"] for j in jobs],
                "packages": {key: p["artifact_sha256"] for key, p in packages.items()},
                "search_directories": {key: p["search_directories"] for key, p in packages.items()},
                "producer": PRODUCER,
                "fallback": sorted(fallback),
                "validation_excludes": [str(p) for p in self.validation_excludes],
            }
        )
        if (
            self.db.get_metadata("clang_batch_input") == input_key
            and self.db.get_metadata("clang_fact_frontend") == "batch"
            and self.backend._derived_indexes_ready_for_queries(self.db)
        ):
            self.stats["wall_seconds"] = time.monotonic() - started
            from .clang_type_state import counts

            coverage = counts(self.db)
            complete = not any(coverage[k] for k in ("pending", "in_progress", "failed"))
            self.stats.update(
                complete=complete and self.stats["projection_complete"] and not failed,
                ready_for_queries=True,
                type_refs_complete=complete,
                type_refs_functions=coverage,
                phase="complete",
                import_seconds=0.0,
            )
            self.db.set_metadata("clang_batch_stats", json.dumps(self.stats))
            logger.info(
                "[clang-batch] unchanged query-ready input; type_refs_complete=%s", complete
            )
            return True
        if self.cancel.is_set():
            return False
        visible = {p: h for p, h in hashes.items() if p in covered} if batch_only else hashes
        self._publish_incremental(jobs, packages, visible, set() if batch_only else fallback, input_key, started)
        return True

    def _publish_incremental(
        self, jobs: List[Dict[str, Any]], packages: Dict[str, Dict[str, Any]],
        hashes: Dict[str, str], fallback: Set[str], input_key: str, started: float,
    ) -> None:
        from .clang_type_state import GENERATION_KEY, counts, initialize_states

        import_started = time.monotonic()
        self.stats["phase"] = "import"
        db = self.db
        conn = db._conn
        cold_db = (
            conn.execute("SELECT 1 FROM compilation_instances LIMIT 1").fetchone() is None
            and conn.execute("SELECT 1 FROM translation_units LIMIT 1").fetchone() is None
        )
        with db.replace_tu_facts_batch_transaction(
            native_publication=True,
            prefer_rollback_journal=cold_db,
        ):
            generation = db.get_metadata(GENERATION_KEY) or digest_json([input_key, "function-types-v7"])
            old = {
                row["context_id"]: (row["artifact_sha"], row["manifest"])
                for row in conn.execute("SELECT context_id,artifact_sha,manifest FROM compilation_instances")
            }
            instances = self._compilation_plan(jobs, packages)
            removed = old.keys() - instances.keys()
            changed = {
                key for key, item in instances.items()
                if key not in old or old[key][0] != item[2]
            }
            unchanged = instances.keys() - changed
            projection: Dict[str, str] = {}
            main_files: Set[str] = set()
            for key, (_, manifest, _, package) in instances.items():
                if package is None:
                    continue
                for path in package["dependencies"]:
                    if path in hashes and path not in fallback:
                        projection.setdefault(path, key)
                main = manifest["command"]["source"]
                if main in hashes and main not in fallback and main not in main_files:
                    projection[main] = key
                    main_files.add(main)
            previous = json.loads(db.get_metadata("clang_projection_map") or "{}")
            dirty = {
                path for path in previous.keys() | projection.keys()
                if previous.get(path) != projection.get(path) or projection.get(path) in changed
            }
            dirty.update(fallback)
            dirty_relative = {self._relative(path) for path in dirty}
            for key in removed | changed:
                if self.cancel.is_set():
                    raise RuntimeError("batch extraction cancelled during publication")
                conn.execute("DELETE FROM compilation_facts WHERE context_id=?", (key,))
                conn.execute("DELETE FROM compilation_instances WHERE context_id=?", (key,))
            refreshed = 0
            for key in unchanged:
                receipt_json = json.dumps(instances[key][1], sort_keys=True, separators=(",", ":"))
                if receipt_json != old[key][1]:
                    conn.execute("UPDATE compilation_instances SET manifest=? WHERE context_id=?", (receipt_json, key))
                    refreshed += 1

            cold = not old
            if cold:
                for name in db.COMPILATION_FACT_INDEXES:
                    conn.execute(f"DROP INDEX IF EXISTS {name}")
            self._import_compilation_facts(conn, instances, changed)
            if cold:
                from ..orchestration.jobs.scheduler_hook import report_job_phase as _report_idx_phase

                _report_idx_phase(
                    "indexing_clang_indexes",
                    message="building SQLite compilation fact indexes",
                )
                db.create_compilation_fact_indexes()
            from ..orchestration.jobs.scheduler_hook import report_job_phase as _report_pub_phase

            _report_pub_phase(
                "indexing_clang_publish",
                message="publishing derived Clang symbol, reference, and program fact indexes",
            )

            conn.execute("CREATE TEMP TABLE IF NOT EXISTS native_projection(file TEXT PRIMARY KEY, context TEXT)")
            conn.execute("DELETE FROM native_projection")
            conn.executemany(
                "INSERT INTO native_projection VALUES (?,?)",
                ((self._relative(path), key) for path, key in projection.items()),
            )
            definitions, changed_names = self._update_definitions(db, dirty_relative)
            reference_dirty = set(dirty_relative)
            if previous and dirty_relative:
                related = db.compute_derived_affected_files(
                    dirty_relative, (self._relative(path) for path in projection), max_affected_ratio=1.0
                )
                reference_dirty.update(related or ())
            self._publish_base(db, hashes, fallback, dirty_files=dirty, definitions=definitions)
            self._refresh_call_targets(db, changed_names, definitions, dirty_relative)
            if reference_dirty or cold:
                self._publish_references(db, fallback, dirty_files=reference_dirty if previous else None)
            self._publish_program_facts(db, dirty_relative)
            contexts = {
                self._relative(p): digest_json([p, [job["context"] for job in jobs if job["source"] == p]])
                for p in fallback
            }
            initialize_states(db, generation, contexts, files=dirty_relative if previous else None)
            coverage = counts(db)
            type_complete = not any(coverage[k] for k in ("pending", "in_progress", "failed"))
            self._gc_fact_blobs(db, len(old), len(removed) + len(changed & old.keys()))
            self.stats.update(
                ready_for_queries=True, type_refs_complete=type_complete, type_refs_functions=coverage,
                complete=type_complete and self.stats["projection_complete"] and not self.stats["failed_tus"],
                changed_contexts=len(changed), removed_contexts=len(removed),
                reused_compilation_facts=len(unchanged), refreshed_manifests=refreshed, dirty_files=len(dirty),
                wall_seconds=time.monotonic() - started, import_seconds=time.monotonic() - import_started,
            )
            db.set_metadata("clang_projection_map", json.dumps(projection, sort_keys=True), commit=False)
            db.set_metadata("clang_batch_input", input_key, commit=False)
            db.set_metadata("clang_batch_stats", json.dumps(self.stats), commit=False)
            db.set_metadata("clang_fact_frontend", "batch", commit=False)
            self.backend._mark_base_indexes_current(db, commit=False)
            self._validate_publication(hashes, packages)
        db._invalidate_callgraph_query_cache()
        self.stats.update(
            phase="complete", import_seconds=time.monotonic() - import_started,
            wall_seconds=time.monotonic() - started,
        )

    def _validate_publication(self, hashes: Dict[str, str], packages: Dict[str, Dict[str, Any]]) -> None:
        dependencies = dict(hashes)
        database = str(Path(self.backend._compile_commands_path).resolve())
        dependencies[database] = self.command_file_hash
        directories: Dict[str, str] = {}
        for package in packages.values():
            for expected, snapshot in (
                (dependencies, package["dependencies"]), (directories, package["search_directories"]),
            ):
                for path, digest in snapshot.items():
                    if expected.setdefault(path, digest) != digest:
                        raise RuntimeError("conflicting inputs before publication: " + path)

        final_validator = InputValidator(self.validation_excludes)
        with ThreadPoolExecutor(max_workers=min(os.cpu_count() or 1, 8)) as pool:
            pending = [
                pool.submit(final_validator.dependencies, {path: digest})
                for path, digest in dependencies.items()
            ]
            pending.extend(
                pool.submit(final_validator.searches, {path: digest})
                for path, digest in directories.items()
            )
            if not all(future.result() for future in pending):
                raise RuntimeError("source or dependency changed before publication")
            probes = [
                pool.submit(include_probes_current, p.get("include_probes"), p.get("include_lookups"))
                for p in packages.values() if p["dependencies_complete"]
            ]
            if not all(future.result() for future in probes):
                raise RuntimeError("include probe changed before publication")
        if self._native_sources is not None:
            self._native_sources.validate_all()
        receipt = getattr(self.backend, "_compile_preparation", None)
        if receipt is not None:
            receipt.validate()

    @staticmethod
    def _gc_fact_blobs(db: KnowledgeDB, old_count: int, changed_count: int) -> None:
        pending = int(db.get_metadata("clang_blob_gc_pending") or 0) + changed_count
        if old_count and pending > max(1, old_count // 10):
            db._conn.execute(
                "DELETE FROM fact_blobs WHERE blob_id NOT IN (SELECT blob_id FROM compilation_facts "
                "UNION SELECT blob_id FROM function_program_facts)"
            )
            pending = 0
        if pending or changed_count:
            db.set_metadata("clang_blob_gc_pending", str(pending), commit=False)

    def _relative(self, value: str) -> str:
        if not value:
            return ""
        try:
            snapshots = getattr(self, "_native_sources", None)
            path = Path(value)
            absolute = (
                Path(snapshots.path(path if path.is_absolute() else Path.cwd() / path)["absolute"])
                if snapshots is not None
                else path.resolve()
            )
            return absolute.relative_to(self.root).as_posix()
        except ValueError:
            return Path(value).as_posix()

    def _native_binding(
        self, stage: KnowledgeDB, kind: str, target: Dict[str, Any], types: Dict[Any, Any]
    ) -> Dict[str, Any]:
        usr, name = target.get("usr", ""), target.get("qualified_name") or target["name"]
        if kind == "type" and target.get("is_system_header"):
            record = types.get(
                (
                    name,
                    target.get("type_kind"),
                    self._relative(target["location"]["file"]),
                    target["location"]["line"],
                )
            )
            if record:
                return {
                    "id": record["id"],
                    "index_name": KnowledgeDB.type_index_name(record),
                    "reason": "",
                }

        def compute() -> Dict[str, Any]:
            self.stats["identity_queries"] = self.stats.get("identity_queries", 0) + 1
            definitions, matches = set(), {}
            seen = False
            for row in stage._conn.execute(
                "SELECT data FROM native_identities WHERE usr=? AND kind=?", (usr, kind)
            ):
                seen = True
                declaration = json.loads(row[0])
                if kind == "global":
                    if declaration["definition_kind"] == "definition":
                        definitions.add(self._relative(declaration["location"]["file"]))
                else:
                    if (
                        target.get("definition_hash")
                        and declaration["target"].get("definition_hash")
                        != target["definition_hash"]
                    ):
                        continue
                    begin = declaration["begin"]
                    candidate = types.get(
                        (
                            name,
                            declaration["type_kind"],
                            self._relative(begin["file"]),
                            begin["line"],
                        )
                    )
                    if candidate:
                        matches[candidate["id"]] = candidate
            if kind == "global":
                return {
                    "_volatile": True,
                    "target_file": next(iter(definitions)) if len(definitions) == 1 else None,
                    "reason": (
                        "multiple_definitions_for_usr"
                        if len(definitions) > 1
                        else "global_outside_base" if not seen else ""
                    ),
                }
            record = next(iter(matches.values())) if len(matches) == 1 else None
            return {
                "_volatile": True,
                "id": record["id"] if record else None,
                "index_name": KnowledgeDB.type_index_name(record) if record else "",
                "reason": (
                    "" if record else "type_context_not_projected" if seen else "type_not_in_base"
                ),
            }

        cache = getattr(self, "_native_cache", None)
        if cache is None:
            return compute()
        return cast(
            Dict[str, Any],
            cache.compute(
                "native_binding",
                cache_key([kind, usr, name, target.get("definition_hash")]),
                compute,
            ),
        )

    def _projected_rows(
        self, db: KnowledgeDB, file: Optional[str] = None,
        kinds: Optional[Iterable[str]] = None, files: Optional[Set[str]] = None,
    ) -> Iterator[sqlite3.Row]:
        conn = db._conn
        terms, args = [], []
        if file is not None:
            terms.append("p.file=?")
            args.append(self._relative(file))
        if kinds:
            values = list(kinds)
            terms.append("f.kind IN (" + ",".join("?" for _ in values) + ")")
            args.extend(values)
        scope = "native_projection"
        if files is not None:
            if not files:
                return
            conn.execute("CREATE TEMP TABLE IF NOT EXISTS native_projection_scope(file TEXT PRIMARY KEY, context TEXT)")
            conn.execute("DELETE FROM native_projection_scope")
            conn.executemany(
                "INSERT INTO native_projection_scope "
                "SELECT file,context FROM native_projection WHERE file=?",
                ((path,) for path in files),
            )
            scope = "native_projection_scope"
        if file is None:
            terms.append(f"f.context_id IN (SELECT DISTINCT context FROM {scope})")
        yield from conn.execute(
            "SELECT f.file_path,f.owner_usr,f.blob_id,f.data,b.encoding,b.raw_bytes,b.payload "
            f"FROM compilation_facts f JOIN {scope} p ON p.file=f.file_path AND p.context=f.context_id "
            "JOIN fact_blobs b ON b.blob_id=f.blob_id WHERE " + " AND ".join(terms)
            + " ORDER BY f.context_id,f.sequence", args
        )

    def _rows(
        self, stage: KnowledgeDB, file: Optional[str] = None,
        kinds: Optional[Iterable[str]] = None, files: Optional[Set[str]] = None,
    ) -> Iterator[Dict[str, Any]]:
        for row in self._projected_rows(stage, file, kinds, files):
            yield stage.hydrate_fact_row(row)

    def _update_definitions(
        self, db: KnowledgeDB, dirty: Set[str],
    ) -> tuple[Dict[str, Dict[str, Any]], Set[str]]:
        owners = json.loads(db.get_metadata("function_definitions_by_usr") or "{}")

        def choose() -> Dict[str, Dict[str, Any]]:
            return {
                usr: next(iter(sorted(candidates.items())))[1]
                for usr, candidates in owners.items() if candidates
            }

        previous = choose()
        for usr, candidates in list(owners.items()):
            for path in dirty.intersection(candidates):
                del candidates[path]
            if not candidates:
                del owners[usr]
        for row in self._rows(db, kinds=("function",), files=dirty):
            if not row.get("is_declaration") and row.get("usr"):
                file = row["begin"]["file"]
                owners.setdefault(row["usr"], {})[self._relative(file)] = {
                    "begin": {"file": file}, "name": row["name"], "signature": row["signature"],
                }
        chosen = choose()
        changed = {key for key in previous.keys() | chosen.keys() if previous.get(key) != chosen.get(key)}
        names = {items[key]["name"] for key in changed for items in (previous, chosen) if key in items}
        if dirty:
            db.set_metadata("function_definitions_by_usr", json.dumps(owners, sort_keys=True), commit=False)
        return chosen, names

    def _call_values(self, row: Dict[str, Any], source: str, definitions: Dict[str, Dict[str, Any]]) -> tuple:
        target = row["target"]
        definition = definitions.get(str(target.get("usr") or ""))
        resolved_file = definition["begin"]["file"] if definition else target["location"]["file"]
        signature = definition["signature"] if definition else target.get("signature", "")
        if definition:
            kind = "function"
        elif target.get("is_system_header"):
            kind = "system_function"
        elif not target.get("has_definition", True):
            kind = "external_function"
        else:
            kind = row.get("callee_kind", "function")
        return (
            row["owner"]["name"], source, target["qualified_name"],
            self._relative(resolved_file), row["location"]["line"],
            row.get("call_type", "direct"), kind, signature,
        )

    def _refresh_call_targets(
        self, db: KnowledgeDB, names: Set[str], definitions: Dict[str, Dict[str, Any]], dirty: Set[str],
    ) -> None:
        if not names:
            return
        conn = db._conn
        conn.execute("CREATE TEMP TABLE IF NOT EXISTS native_changed_callees(name TEXT PRIMARY KEY)")
        conn.execute("DELETE FROM native_changed_callees")
        conn.executemany("INSERT INTO native_changed_callees VALUES (?)", ((name,) for name in names))
        callers = {
            str(row[0]) for row in conn.execute(
                "SELECT DISTINCT c.caller_file FROM native_changed_callees n "
                "JOIN call_edges c ON c.callee_name=n.name "
                "JOIN native_projection p ON p.file=c.caller_file"
            )
        } - dirty
        if callers:
            conn.executemany(
                "DELETE FROM call_edges WHERE caller_file=? AND callee_name IN (SELECT name FROM native_changed_callees)",
                ((path,) for path in callers),
            )
            for row in self._rows(db, kinds=("call",), files=callers):
                if row["target"]["qualified_name"] in names:
                    db.insert_call_edges_batch([
                        self._call_values(row, self._relative(row["owner"]["file"]), definitions)
                    ])

    def _publish_base(
        self, stage: KnowledgeDB, hashes: Dict[str, str], fallback: Set[str], *,
        dirty_files: Optional[Set[str]] = None, definitions: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> None:
        """Publish base facts from the caller's transaction-local native_projection."""
        from .clang_extractor import ClangExtractor

        if definitions is None:
            definitions = {
                str(row["usr"]): row for row in self._rows(stage, kinds=("function",))
                if not row.get("is_declaration") and row.get("usr")
            }
        existing: Dict[str, List[Dict[str, Any]]] = {}
        for row in stage.get_all_tus():
            source = str((self.root / row["file_path"]).resolve())
            existing.setdefault(source, []).append(row)
        for source, rows in existing.items():
            # File-owned query rows use project-relative paths. Older batch
            # versions and clangd fallback registered absolute TU paths.  An
            # interrupted/hot run can therefore leave both spellings for the
            # same source.  Coalesce those identities before normalization so
            # updating the absolute row cannot collide with the relative row's
            # UNIQUE(file_path) key.
            relative = self._relative(source)
            if source not in hashes:
                for row in rows:
                    stage.delete_tu(int(row["id"]), commit=False)
                continue
            keeper = next(
                (row for row in rows if str(row.get("file_path") or "") == relative),
                min(rows, key=lambda row: int(row["id"])),
            )
            duplicates = [row for row in rows if int(row["id"]) != int(keeper["id"])]
            for row in duplicates:
                stage.delete_tu(int(row["id"]), commit=False)
            if duplicates:
                # Duplicate cleanup removes file-owned/path-keyed projections;
                # force the survivor through the normal exact native republish.
                stage._conn.execute(
                    "UPDATE translation_units SET status='pending' WHERE id=?",
                    (keeper["id"],),
                )
            if keeper["file_path"] != relative:
                stage._conn.execute(
                    "UPDATE translation_units SET file_path=? WHERE id=?",
                    (relative, keeper["id"]),
                )
        base_kinds = ("function", "type", "global", "macro", "include", "call", "type_reference")
        pending_files: Dict[str, Tuple[str, str]] = {}
        for source, digest in hashes.items():
            if dirty_files is not None and source not in dirty_files:
                continue
            if source in fallback:
                continue
            pending_files[self._relative(source)] = (source, digest)

        by_context: Dict[str, List[str]] = {}
        projected_files: Set[str] = set()
        if pending_files:
            for proj_file, proj_ctx in stage._conn.execute(
                "SELECT file, context FROM native_projection"
            ):
                if proj_file in pending_files:
                    by_context.setdefault(proj_ctx, []).append(proj_file)
                    projected_files.add(proj_file)

        def _empty_values() -> Dict[str, Any]:
            return {
                key: []
                for key in (
                    "func_rows",
                    "call_rows",
                    "type_rows",
                    "global_rows",
                    "macro_rows",
                    "include_rows",
                )
            }

        def _append_fact(
            values: Dict[str, Any], seen: Set[str], relative: str, tu_id: int, row: Dict[str, Any]
        ) -> None:
            key = digest_json(row)
            if key in seen:
                return
            seen.add(key)
            kind = row["kind"]
            if kind == "function":
                values["func_rows"].append(
                    (
                        row["name"],
                        relative,
                        row["begin"]["line"],
                        row["end"]["line"],
                        " ".join(row["signature"].strip().rstrip(";").split()),
                        int(row["is_static"]),
                        int(row["is_inline"]),
                        int(row["is_declaration"]),
                        tu_id,
                    )
                )
            elif kind == "type_reference" and row["target"].get("is_system_header"):
                target = row["target"]
                if target.get("type_definition"):
                    values["type_rows"].append(
                        {
                            "name": target.get("qualified_name") or target["name"],
                            "kind": target["type_kind"],
                            "file_path": self._relative(target["location"]["file"]),
                            "start_line": target["location"]["line"],
                            "end_line": target["location"]["line"],
                            "full_definition": target["type_definition"],
                            "members": [],
                        }
                    )
            elif kind == "type":
                values["type_rows"].append(
                    {
                        "name": row["target"]["qualified_name"],
                        "kind": row["type_kind"],
                        "file_path": relative,
                        "start_line": row["begin"]["line"],
                        "end_line": row["end"]["line"],
                        "full_definition": row["definition"],
                        "members": [
                            (m["name"], m["type"], i) for i, m in enumerate(row["members"])
                        ],
                    }
                )
            elif kind == "global":
                values["global_rows"].append(
                    {
                        "name": row["target"]["qualified_name"],
                        "detail": row["type"],
                        "file_path": relative,
                        "line": row["location"]["line"],
                        "metadata": {
                            k: row[k]
                            for k in (
                                "is_extern",
                                "storage_class",
                                "qualifiers",
                                "initializer",
                                "definition_kind",
                            )
                        },
                    }
                )
            elif kind == "macro":
                values["macro_rows"].append(
                    (
                        row["name"],
                        relative,
                        row["begin"]["line"],
                        row["end"]["line"],
                        f'{row["name"]}@{relative}:{row["begin"]["line"]}-{row["end"]["line"]}',
                        row["definition"],
                        int(row["is_function_like"]),
                    )
                )
            elif kind == "include":
                values["include_rows"].append(
                    (
                        relative,
                        self._relative(row["target_file"]),
                        row["location"]["line"],
                        int(row["is_system"]),
                    )
                )
            elif kind == "call":
                values["call_rows"].append(self._call_values(row, relative, definitions))

        def _flush_file(relative: str, tu_id: int, changed: bool, values: Dict[str, Any]) -> None:
            fingerprint = digest_json([PRODUCER, values])
            if changed or stage.get_metadata("clang_batch_base:" + relative) != fingerprint:
                ClangExtractor._publish_tu_facts(stage, tu_id, **values)
                stage.mark_tu_indexed(tu_id, commit=False)
                stage.set_metadata("clang_batch_base:" + relative, fingerprint, commit=False)

        kind_placeholders = ",".join("?" for _ in base_kinds)
        blob_cache: Dict[str, Any] = {}
        for context_id, rel_files in by_context.items():
            target_set = set(rel_files)
            tu_meta: Dict[str, Tuple[int, bool]] = {}
            values_by_file: Dict[str, Dict[str, Any]] = {}
            seen_by_file: Dict[str, Set[str]] = {}
            for rel in rel_files:
                _, digest = pending_files[rel]
                tu_meta[rel] = stage.register_tu_hash(rel, digest, commit=False)
                values_by_file[rel] = _empty_values()
                seen_by_file[rel] = set()
            for fact in stage._conn.execute(
                "SELECT file_path, blob_id, data FROM compilation_facts "
                f"WHERE context_id=? AND kind IN ({kind_placeholders}) ORDER BY sequence",
                (context_id, *base_kinds),
            ):
                rel = fact["file_path"]
                if rel not in target_set:
                    continue
                blob_id = fact["blob_id"]
                if blob_id:
                    blob_row = blob_cache.get(blob_id)
                    if blob_row is None:
                        blob_row = stage._conn.execute(
                            "SELECT encoding, raw_bytes, payload FROM fact_blobs WHERE blob_id=?",
                            (blob_id,),
                        ).fetchone()
                        if len(blob_cache) >= 8192:
                            blob_cache.clear()
                        blob_cache[blob_id] = blob_row
                    if blob_row is None:
                        continue
                    row = hydrate_v3_fact(
                        blob_id, blob_row["encoding"], blob_row["raw_bytes"], blob_row["payload"]
                    )
                else:
                    row = json.loads(fact["data"])
                _append_fact(values_by_file[rel], seen_by_file[rel], rel, tu_meta[rel][0], row)
            for rel in rel_files:
                tu_id, changed = tu_meta[rel]
                _flush_file(rel, tu_id, changed, values_by_file[rel])

        for rel, (_, digest) in pending_files.items():
            if rel in projected_files:
                continue
            tu_id, changed = stage.register_tu_hash(rel, digest, commit=False)
            _flush_file(rel, tu_id, changed, _empty_values())
        if fallback:
            if not self.backend._ensure_extractor():
                raise RuntimeError("clangd fallback could not start")
            seed = getattr(self.backend._extractor, "seed_project_file_index", None)
            if callable(seed):
                seed([Path(p) for p in hashes])
            stats = self.backend._extractor.run_batch_extraction(
                [Path(p) for p in sorted(fallback)], stage, batch_size=self.backend._batch_size
            )
            self.stats["fallback_base_stats"] = stats
            if stats.get("failed"):
                raise RuntimeError("clangd fallback base facts incomplete")

    def _compilation_plan(
        self, jobs: List[Dict[str, Any]], packages: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Tuple[str, Dict[str, Any], str, Optional[Dict[str, Any]]]]:
        failures = {row["context"]: row for row in self.stats["failed_tus"]}
        result = {}
        database_path = str(Path(self.backend._compile_commands_path).resolve())
        for job in jobs:
            package = packages.get(job["key"])
            dependencies = package["dependencies"] if package else {job["source"]: file_digest(Path(job["source"]))}
            context = BuildContext.create(
                job["command_identity"], tool=self.tool, dependencies=dependencies,
                dependencies_complete=bool(package and package["dependencies_complete"]),
                target=package.get("target_values", {}) if package else {},
                include_probes=package.get("include_probes") if package else None,
                include_lookups=package.get("include_lookups") if package else None,
            )
            manifest = context.to_dict()
            manifest.update(
                source=self._relative(job["source"]), status="indexed" if package else "failed",
                failure=failures.get(job["context"]),
                argument_adjustments={"effective_arguments": list(package["argument_adjustments"].get("effective_arguments", []))} if package else {},
                search_directories=package["search_directories"] if package else {},
                search_excludes=[str(path) for path in self.validation_excludes],
                compilation_database={"path": database_path, "sha256": self.command_file_hash},
            )
            result[context.context_id] = (
                context.command_id, manifest, package["artifact_sha256"] if package else "", package
            )
        return result

    def _import_compilation_facts(
        self, conn: sqlite3.Connection,
        instances: Dict[str, Tuple[str, Dict[str, Any], str, Optional[Dict[str, Any]]]],
        changed: Set[str],
    ) -> None:
        if not changed:
            return
        from ..orchestration.jobs.scheduler_hook import report_job_phase, report_job_progress

        total_changed = len(changed)
        report_job_phase(
            "indexing_clang_import",
            message=f"importing native facts for {total_changed} compilation instance(s)",
            total=total_changed,
            unit="tus",
        )
        known = {row[0] for row in conn.execute("SELECT blob_id FROM fact_blobs")}
        blob_rows: List[tuple] = []
        fact_rows: List[tuple] = []
        local_paths: Dict[str, str] = {"": ""}
        imported = 0

        def flush() -> None:
            conn.executemany("INSERT OR IGNORE INTO fact_blobs VALUES (?,?,?,?)", blob_rows)
            conn.executemany(
                "INSERT INTO compilation_facts "
                "(context_id,sequence,kind,file_path,symbol,owner_usr,blob_id,data) VALUES (?,?,?,?,?,?,?,?)",
                fact_rows,
            )
            blob_rows.clear()
            fact_rows.clear()

        for key, (command, manifest, artifact_sha, package) in instances.items():
            if key not in changed:
                continue
            conn.execute(
                "INSERT INTO compilation_instances (context_id,command_id,source,manifest,protocol,artifact_sha) "
                "VALUES (?,?,?,?,?,?)",
                (key, command, manifest["source"], json.dumps(manifest, sort_keys=True, separators=(",", ":")), PROTOCOL, artifact_sha),
            )
            digest = hashlib.sha256()
            if package:
                artifact = Path(package["artifact"])
                version = _artifact_version(artifact)
                if version != package.get("artifact_version") and file_digest(artifact) != artifact_sha:
                    raise ValueError("native package changed before import: " + str(artifact))
                old_root = str(package.get("relocated_origin_root") or "").rstrip("/")
                new_root = str(self.root).rstrip("/")
                needs_remap = bool(old_root and old_root != new_root)
                old_prefix = old_root + "/" if needs_remap else ""
                remapped_files_count = 0
                for sequence, (row, dictionary) in enumerate(wire_records(artifact)):
                    if dictionary is None:
                        raise ValueError("v3 compilation package is missing its dictionary")
                    if needs_remap:
                        files_tbl = dictionary.tables["files"]
                        if len(files_tbl) > remapped_files_count:
                            for idx in range(remapped_files_count, len(files_tbl)):
                                entry = files_tbl[idx]
                                if isinstance(entry, str):
                                    if entry == old_root:
                                        files_tbl[idx] = new_root
                                    elif entry.startswith(old_prefix):
                                        files_tbl[idx] = new_root + entry[len(old_root) :]
                            remapped_files_count = len(files_tbl)
                    absolute, symbol, usr = dictionary.route(row)
                    relative = local_paths.get(absolute)
                    if relative is None:
                        relative = local_paths[absolute] = self._relative(absolute)
                    raw = dictionary.pack(row)
                    blob_id = hashlib.sha256(raw).hexdigest()
                    if blob_id not in known:
                        known.add(blob_id)
                        blob_rows.append((blob_id, BLOB_ENCODING, len(raw), zlib.compress(raw, 1)))
                    route = (sequence, row["kind"], relative, symbol, usr, blob_id)
                    self.db.update_compilation_fact_digest(digest, route)
                    fact_rows.append((key, *route, ""))
                    if len(fact_rows) >= 1000:
                        flush()
                if version != _artifact_version(artifact):
                    raise ValueError("native package changed during import: " + str(artifact))
            flush()
            conn.execute("UPDATE compilation_instances SET facts_digest=? WHERE context_id=?", (digest.hexdigest(), key))
            imported += 1
            report_job_progress(
                completed=imported,
                total=total_changed,
                active=1 if imported < total_changed else 0,
                unit="tus",
                force=(imported == total_changed),
            )

    def _publish_program_facts(self, stage: KnowledgeDB, dirty_files: Set[str]) -> None:
        if not dirty_files:
            return
        stage._conn.executemany("DELETE FROM function_program_facts WHERE file_path=?", ((file,) for file in dirty_files))
        rows = []
        for fact in self._projected_rows(stage, kinds=("program_function", "program_access"), files=dirty_files):
            row = read_blob_record(
                fact["blob_id"], fact["encoding"], fact["raw_bytes"], fact["payload"]
            )["row"]
            owner = row.get("owner") or {}
            callable_row = row.get("callable") if row.get("kind") == "program_function" else None
            callable_row = callable_row if isinstance(callable_row, dict) else {}
            func_name = (
                callable_row.get("qualified_name")
                or callable_row.get("name")
                or owner.get("name")
                or fact["symbol"]
            )
            if func_name:
                rows.append((
                    func_name, fact["file_path"], int(owner.get("line") or 0), row["kind"],
                    fact["blob_id"], "", fact["blob_id"], fact["owner_usr"],
                ))
            if len(rows) >= 1000:
                self._write_program_rows(stage, rows)
                rows.clear()
        self._write_program_rows(stage, rows)

    @staticmethod
    def _write_program_rows(stage: KnowledgeDB, rows: List[tuple]) -> None:
        stage._conn.executemany(
            "INSERT OR REPLACE INTO function_program_facts "
            "(function,file_path,start_line,fact_kind,identity,data,blob_id,owner_usr) VALUES (?,?,?,?,?,?,?,?)",
            rows,
        )

    def _publish_references(
        self, stage: KnowledgeDB, fallback: Set[str], *, dirty_files: Optional[Set[str]] = None
    ) -> None:
        symbol_index, type_index = (
            self.backend.FUNCTION_SYMBOL_CONTEXT_INDEX,
            self.backend.FUNCTION_TYPE_REFS_INDEX,
        )
        versions = {
            symbol_index: self.backend.SYMBOL_CONTEXT_EXTRACTOR_VERSION,
            type_index: self.backend.FUNCTION_TYPE_REF_EXTRACTOR_VERSION,
        }
        for name, version in versions.items():
            stage.begin_derived_index_rebuild(name, version, commit=False)
            stage.prepare_derived_index_staging(name)
        if fallback:
            logger.info(
                "[clang-batch] fallback phase=symbol-context files=%d type_refs=deferred",
                len(fallback),
            )
            result = self.backend._extractor.rebuild_function_symbol_refs(
                stage, use_staging=True, only_files={self._relative(p) for p in fallback}
            )
            get_stats = getattr(self.backend._extractor, "get_last_derived_stats", None)
            symbol_stats = get_stats(symbol_index) if callable(get_stats) else {}
            errors = result.get("errors") if isinstance(result, dict) else None
            self.stats["fallback_derived_stats"] = {
                "symbol_context": symbol_stats,
                "result": result,
            }
            if errors or symbol_stats.get("_incomplete"):
                raise RuntimeError(
                    "clangd fallback derived facts incomplete: " + str(errors or symbol_stats)
                )
            get_stats = getattr(self.backend._extractor, "get_last_derived_stats", None)
            if callable(get_stats):
                self.stats["fallback_rpc_stats"] = {name: get_stats(name) for name in versions}
        functions = {
            (row["name"], row["file_path"], row["start_line"]): row["id"]
            for row in stage._conn.execute("SELECT id,name,file_path,start_line FROM functions")
        }
        macros = {
            (row["name"], row["file_path"], row["start_line"]): row["id"]
            for row in stage._conn.execute(
                "SELECT id,name,file_path,start_line FROM macro_definitions"
            )
        }
        types = {
            (row["name"], row["kind"], row["file_path"], row["start_line"]): dict(row)
            for row in stage._conn.execute("SELECT * FROM type_definitions")
        }
        # Compiler identity, never (file, name), connects declarations across TUs.
        stage._conn.execute("CREATE TEMP TABLE IF NOT EXISTS native_identities(usr TEXT, kind TEXT, data TEXT)")
        stage._conn.execute("DELETE FROM native_identities")
        stage._conn.execute("CREATE INDEX IF NOT EXISTS native_identity_usr ON native_identities(usr,kind)")
        identities = []
        for declaration in self._rows(stage, kinds=("global", "type")):
            identity = declaration["target"]["usr"]
            if identity:
                identities.append((identity, declaration["kind"], json.dumps(declaration)))
            if len(identities) >= 1000:
                stage._conn.executemany("INSERT INTO native_identities VALUES (?,?,?)", identities)
                identities.clear()
        stage._conn.executemany("INSERT INTO native_identities VALUES (?,?,?)", identities)
        symbols, macro_refs, type_refs = [], [], []
        reasons: Counter[str] = Counter()
        for row in self._rows(
            stage, kinds=("symbol_reference", "type_reference", "macro_reference"), files=dirty_files,
        ):
            source = row["owner"]["file"]
            if source in fallback:
                continue
            owner, target, use = row["owner"], row["target"], row["location"]
            relative = self._relative(source)
            function_id = functions.get((owner["name"], relative, owner["line"]))
            if function_id is None:
                reasons["function_not_in_base"] += 1
                continue
            target_file = self._relative(target["location"]["file"])
            name = target.get("qualified_name") or target["name"]
            if row["kind"] == "symbol_reference":
                binding = self._native_binding(stage, "global", target, types)
                if binding["reason"]:
                    reasons[binding["reason"]] += 1
                    continue
                if binding["target_file"] is not None:
                    target_file = binding["target_file"]
                symbols.append(
                    (
                        owner["name"],
                        relative,
                        name,
                        "global",
                        target_file,
                        use["line"],
                        row["access_kind"],
                    )
                )
            elif row["kind"] == "macro_reference":
                macro_id = macros.get((name, target_file, target["location"]["line"]))
                if macro_id is not None:
                    macro_refs.append((function_id, macro_id, use["line"]))
                    symbols.append(
                        (owner["name"], relative, name, "macro", target_file, use["line"], "read")
                    )
                else:
                    reasons["macro_not_in_base"] += 1
            else:
                binding = self._native_binding(stage, "type", target, types)
                reason = binding["reason"]
                if reason:
                    reasons[reason] += 1
                type_refs.append(
                    (
                        function_id,
                        binding["id"],
                        binding["index_name"],
                        name,
                        relative,
                        use["line"],
                        row["reference_kind"],
                        reason,
                    )
                )
            if len(symbols) + len(macro_refs) + len(type_refs) >= 1000:
                stage.stage_function_symbol_refs_batch(symbols)
                stage.stage_function_macro_refs_batch(macro_refs)
                stage.stage_function_type_refs_batch(type_refs)
                symbols.clear()
                macro_refs.clear()
                type_refs.clear()
        stage.stage_function_symbol_refs_batch(symbols)
        stage.stage_function_macro_refs_batch(macro_refs)
        stage.stage_function_type_refs_batch(type_refs)
        self.stats["unresolved_reasons"] = dict(reasons)
        for name, version in versions.items():
            stage.finalize_derived_index_rebuild(
                name, version, self.stats, merge_files=sorted(dirty_files) if dirty_files is not None else None, commit=False
            )
