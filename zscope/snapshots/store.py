"""Snapshot storage, cache management, and index-name schema migration."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import uuid
import re
import sqlite3
import threading
import weakref
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, Optional, cast

from ..common.utils import compute_code_hash, compute_semantic_fingerprint
from .policy import (
    DETERMINISTIC_SNAPSHOT_KINDS,
    is_current_deterministic_snapshot_shape,
)

logger = logging.getLogger(__name__)

_SQLITE_PRAGMA_LOCK = threading.Lock()
_INITIALIZATION_LOCKS: weakref.WeakValueDictionary[str, Any] = weakref.WeakValueDictionary()
_INITIALIZATION_GUARD = threading.Lock()


def _initialization_lock(path: Path) -> Any:
    key = os.path.normcase(str(path.resolve()))
    with _INITIALIZATION_GUARD:
        lock = _INITIALIZATION_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _INITIALIZATION_LOCKS[key] = lock
        return lock


# Keep the readable component short enough for legacy Windows MAX_PATH once
# snapshot directories and the atomic-write ".tmp" suffix are included.
_INDEX_FILENAME_PREFIX_LIMIT = 96
_SYMBOL_CONTEXT_ARRAY_FIELDS = (
    "referenced_globals",
    "referenced_macros",
)
_SYMBOL_CONTEXT_OPTIONAL_FIELDS = (
    "referenced_globals_truncation",
    "referenced_macros_truncation",
    "project_callees_truncation",
    "external_callees_truncation",
    "unresolved_callees_truncation",
)
_GLOBAL_STORAGE_CLASSES = {
    "static",
    "extern",
    "thread_local",
    "global",
    "unknown",
}
_GLOBAL_QUALIFIER_ORDER = (
    "const",
    "volatile",
    "atomic",
)


def _clone_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _clone_json_value(val) for key, val in value.items()}
    if isinstance(value, list):
        return [_clone_json_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_clone_json_value(item) for item in value)
    return value


def _clone_snapshot(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    return {str(key): _clone_json_value(value) for key, value in snapshot.items()}


def _ensure_snapshot_symbol_context(snapshot: Dict[str, Any]) -> bool:
    changed = False
    for field in _SYMBOL_CONTEXT_ARRAY_FIELDS:
        if not isinstance(snapshot.get(field), list):
            snapshot[field] = []
            changed = True
    for item in snapshot["referenced_globals"]:
        if not isinstance(item, dict):
            continue
        storage_class = str(item.get("storage_class") or "unknown")
        if storage_class not in _GLOBAL_STORAGE_CLASSES:
            item["storage_class"] = "unknown"
            changed = True
        qualifiers = item.get("qualifiers")
        if isinstance(qualifiers, str):
            raw_qualifiers = [part.strip() for part in qualifiers.split(",")]
        elif isinstance(qualifiers, (list, tuple, set)):
            raw_qualifiers = [str(part).strip() for part in qualifiers]
        else:
            raw_qualifiers = []
        selected = {value for value in raw_qualifiers if value}
        normalized = [qualifier for qualifier in _GLOBAL_QUALIFIER_ORDER if qualifier in selected]
        if qualifiers != normalized:
            item["qualifiers"] = normalized
            changed = True
    return changed


def _canonical_symbol_records(value: Any) -> list[Any]:
    records = list(value) if isinstance(value, list) else []
    return sorted(
        records,
        key=lambda item: json.dumps(
            item,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ),
    )


def _canonical_callee_records(
    value: Any,
    *,
    identity_field: str,
    include_project_flags: bool = False,
    include_summary: bool = False,
) -> list[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict):
            continue
        identity = str(item.get(identity_field) or "").strip()
        if not identity:
            continue
        entry = groups.setdefault(
            identity,
            {
                identity_field: identity,
                "callee_signature": "",
                "direct_callsite_lines": set(),
                "indirect_callsites": [],
                "is_static": False,
                "callee_summary": "unknown",
            },
        )
        raw_lines = item.get("direct_callsite_lines")
        if raw_lines is None:
            raw_lines = item.get("callsite_lines")
        if isinstance(raw_lines, (list, tuple, set)):
            entry["direct_callsite_lines"].update(
                int(line)
                for line in raw_lines
                if isinstance(line, int) and not isinstance(line, bool) and line > 0
            )
        entry["indirect_callsites"].extend(
            _clone_json_value(callsite)
            for callsite in list(item.get("indirect_callsites") or [])
            if isinstance(callsite, dict)
        )
        signature = str(item.get("callee_signature") or "").strip()
        if signature:
            entry["callee_signature"] = signature
        if include_project_flags:
            entry["is_static"] = bool(item.get("is_static"))
        if include_summary:
            candidate_summary = str(item.get("callee_summary") or "").strip()
            if candidate_summary and candidate_summary != "unknown":
                entry["callee_summary"] = candidate_summary

    result = []
    for identity, entry in sorted(groups.items()):
        record = {
            identity_field: identity,
            "direct_callsite_lines": sorted(entry["direct_callsite_lines"]),
            "indirect_callsites": _canonical_symbol_records(entry["indirect_callsites"]),
        }
        if entry["callee_signature"]:
            record["callee_signature"] = entry["callee_signature"]
        if include_project_flags:
            record["is_static"] = entry["is_static"]
        if include_summary:
            record["callee_summary"] = entry["callee_summary"]
        result.append(record)
    return result


def compute_symbol_context_hash(payload: Dict[str, Any]) -> str:
    """Hash the program-extracted callee, global, and macro dependencies."""

    context: Dict[str, Any] = {
        field: _canonical_symbol_records(payload.get(field))
        for field in _SYMBOL_CONTEXT_ARRAY_FIELDS
    }
    context["project_callees"] = _canonical_callee_records(
        payload.get("project_callees"),
        identity_field="callee_index_name",
        include_project_flags=True,
    )
    context["external_callees"] = _canonical_callee_records(
        payload.get("external_callees"),
        identity_field="callee_name",
    )
    if payload.get("unresolved_callees"):
        context["unresolved_callees"] = _canonical_callee_records(
            payload.get("unresolved_callees"),
            identity_field="callee_name",
        )
    for field in _SYMBOL_CONTEXT_OPTIONAL_FIELDS:
        if field in payload:
            context[field] = payload[field]
    encoded = json.dumps(
        context,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def compute_callee_summary_hash(payload: Dict[str, Any]) -> str:
    """Hash only canonical project-callee identities and passthrough summaries."""

    summaries: Dict[str, str] = {}
    raw_callees = payload.get("project_callees")
    for item in raw_callees if isinstance(raw_callees, list) else []:
        if not isinstance(item, dict):
            continue
        index_name = str(item.get("callee_index_name") or "").strip()
        if not index_name:
            continue
        summary = str(item.get("callee_summary") or "").strip() or "unknown"
        existing = summaries.get(index_name)
        if existing is None or (existing == "unknown" and summary != "unknown"):
            summaries[index_name] = summary
    encoded = json.dumps(
        [
            {"callee_index_name": index_name, "callee_summary": summaries[index_name]}
            for index_name in sorted(summaries)
        ],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _normalized_type_definition(value: Any) -> str:
    text = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in text.split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def compute_type_context_hash(payload: Dict[str, Any]) -> str:
    """Hash direct type identities/references using internal definition digests."""
    resolved: Dict[str, Dict[str, Any]] = {}
    raw_types = payload.get("referenced_types")
    for item in raw_types if isinstance(raw_types, list) else []:
        if not isinstance(item, dict):
            continue
        identity = str(item.get("type_index_name") or "").strip()
        if not identity:
            continue
        definition = _normalized_type_definition(item.get("full_definition"))
        resolved[identity] = {
            "type_index_name": identity,
            "kind": str(item.get("kind") or ""),
            "definition_hash": hashlib.sha256(definition.encode("utf-8")).hexdigest(),
            "reference_kinds": sorted({str(value) for value in item.get("reference_kinds", [])}),
            "reference_lines": sorted(
                {
                    int(value)
                    for value in item.get("reference_lines", [])
                    if isinstance(value, int) and not isinstance(value, bool) and value > 0
                }
            ),
        }

    unresolved_records = []
    raw_unresolved = payload.get("unresolved_referenced_types")
    for item in raw_unresolved if isinstance(raw_unresolved, list) else []:
        if not isinstance(item, dict):
            continue
        unresolved_records.append(
            {
                "name": str(item.get("name") or ""),
                "reason": str(item.get("reason") or ""),
                "reference_kinds": sorted(
                    {str(value) for value in item.get("reference_kinds", [])}
                ),
                "reference_lines": sorted(
                    {
                        int(value)
                        for value in item.get("reference_lines", [])
                        if isinstance(value, int) and not isinstance(value, bool) and value > 0
                    }
                ),
            }
        )
    unresolved_records.sort(
        key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":"))
    )
    projection: Dict[str, Any] = {
        "referenced_types": [resolved[key] for key in sorted(resolved)],
        "unresolved_referenced_types": unresolved_records,
    }
    if "referenced_types_truncation" in payload:
        projection["referenced_types_truncation"] = payload["referenced_types_truncation"]
    encoded = json.dumps(
        projection,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class SnapshotLockManager:
    """Serialize snapshot builds by canonical function index name."""

    def __init__(self) -> None:
        self._global_lock = threading.Lock()
        self._func_locks: Dict[str, threading.Lock] = {}
        self._modeling_status: Dict[str, str] = {}

    @staticmethod
    def _lock_key(index_name: str) -> str:
        key = str(index_name or "").strip()
        if not key:
            raise ValueError("snapshot lock requires a non-empty index_name")
        return key

    def acquire(self, index_name: str, timeout: float = 120.0) -> str:
        """Return acquired, done, or timeout for one canonical function."""

        lock_key = self._lock_key(index_name)
        with self._global_lock:
            if lock_key not in self._func_locks:
                self._func_locks[lock_key] = threading.Lock()
                self._modeling_status[lock_key] = "idle"
            if self._modeling_status[lock_key] == "done":
                return "done"

        lock = self._func_locks[lock_key]
        if not lock.acquire(timeout=timeout):
            return "timeout"
        with self._global_lock:
            if self._modeling_status[lock_key] == "done":
                lock.release()
                return "done"
            self._modeling_status[lock_key] = "modeling"
        return "acquired"

    def acquire_refresh(self, index_name: str, timeout: float = 120.0) -> str:
        """Acquire the per-index lock even when a completed snapshot already exists."""

        lock_key = self._lock_key(index_name)
        with self._global_lock:
            if lock_key not in self._func_locks:
                self._func_locks[lock_key] = threading.Lock()
                self._modeling_status[lock_key] = "idle"
            lock = self._func_locks[lock_key]
        if not lock.acquire(timeout=timeout):
            return "timeout"
        with self._global_lock:
            self._modeling_status[lock_key] = "modeling"
        return "acquired"

    def release(self, index_name: str, success: bool = True) -> None:
        lock_key = self._lock_key(index_name)
        with self._global_lock:
            self._modeling_status[lock_key] = "done" if success else "failed"
        lock = self._func_locks.get(lock_key)
        if lock:
            try:
                lock.release()
            except RuntimeError:
                pass

    def invalidate(self, index_name: str) -> None:
        lock_key = self._lock_key(index_name)
        with self._global_lock:
            if lock_key in self._modeling_status:
                self._modeling_status[lock_key] = "failed"


class SnapshotStore:
    """Persist snapshots and final reports using index_name as the only key."""

    DEFAULT_CACHE_MAX_BYTES = 512 * 1024 * 1024

    def __init__(
        self,
        snapshot_dir: Path,
        *,
        cache_max_bytes: int = DEFAULT_CACHE_MAX_BYTES,
        effective_rules_sha256: str = "",
    ):
        self.snapshot_dir = Path(snapshot_dir)
        self.snapshot_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.snapshot_dir / "snapshots.db"
        self.lock_manager = SnapshotLockManager()
        self.effective_rules_sha256 = str(effective_rules_sha256 or "").strip()
        self._cache_max_bytes = max(0, int(cache_max_bytes))
        self._cache_bytes = 0
        self._cache: "OrderedDict[tuple[str, str, str], bytes]" = OrderedDict()
        self._cache_lock = threading.RLock()
        self._observed = threading.local()
        self._init_db()

    @classmethod
    def from_config(
        cls,
        config: Any,
        *,
        cache_max_bytes: int = DEFAULT_CACHE_MAX_BYTES,
    ) -> "SnapshotStore":
        """Create a store bound to the config's effective deterministic rules."""

        provenance = getattr(config, "rule_catalog_provenance", None)
        effective = getattr(config, "effective_rules", None)
        if provenance is None and effective is not None:
            provenance = getattr(effective, "provenance", None)
        effective_sha256 = str(getattr(provenance, "effective_sha256", "") or "").strip()
        return cls(
            Path(config.analysis.snapshot_dir),
            cache_max_bytes=cache_max_bytes,
            effective_rules_sha256=effective_sha256,
        )

    @staticmethod
    def _encoded_index_name(index_name: str) -> str:
        raw = str(index_name or "").strip()
        if not raw:
            raise ValueError("snapshot storage requires a non-empty index_name")
        readable = re.sub(r"[^A-Za-z0-9._-]+", "_", raw)
        readable = readable[:_INDEX_FILENAME_PREFIX_LIMIT] or "snapshot"
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        return f"{readable}-{digest}"

    @classmethod
    def _snapshot_filename(cls, index_name: str) -> str:
        return f"{cls._encoded_index_name(index_name)}.json"

    @classmethod
    def _final_report_filename(cls, index_name: str) -> str:
        return f"{cls._encoded_index_name(index_name)}_final.json"

    def _cached_snapshot(self, index_name: str) -> Optional[Dict[str, Any]]:
        return self._cached_json_value(("snapshot", self.effective_rules_sha256, index_name))

    def _cache_snapshot(self, index_name: str, snapshot: Dict[str, Any]) -> None:
        self._cache_json_value(("snapshot", self.effective_rules_sha256, index_name), snapshot)

    def _invalidate_snapshot_cache(self, index_name: str) -> None:
        self._invalidate_cache_key(("snapshot", self.effective_rules_sha256, index_name))
        generation = self.observed_generation(index_name)
        if generation:
            self._invalidate_cache_key(("snapshot", self.effective_rules_sha256, generation))

    def _cached_final_report(self, index_name: str) -> Optional[Dict[str, Any]]:
        return self._cached_json_value(("report", self.effective_rules_sha256, index_name))

    def _cache_final_report(self, index_name: str, report: Dict[str, Any]) -> None:
        self._cache_json_value(("report", self.effective_rules_sha256, index_name), report)

    def _invalidate_final_report_cache(self, index_name: str) -> None:
        self._invalidate_cache_key(("report", self.effective_rules_sha256, index_name))

    def _cached_json_value(
        self,
        key: tuple[str, str, str],
    ) -> Optional[Dict[str, Any]]:
        with self._cache_lock:
            encoded = self._cache.get(key)
            if encoded is None:
                return None
            self._cache.move_to_end(key)
        # Cached values are immutable JSON bytes.  Parsing gives each caller an
        # isolated object without retaining duplicate deep-copied object graphs.
        try:
            value = json.loads(encoded)
        except Exception:
            self._invalidate_cache_key(key)
            logger.exception(
                "[snapshot-store] in-memory cache decode failed kind=%s index_name=%s",
                key[0],
                key[2],
            )
            return None
        return value if isinstance(value, dict) else None

    def _cache_json_value(
        self,
        key: tuple[str, str, str],
        value: Dict[str, Any],
    ) -> None:
        if self._cache_max_bytes <= 0:
            return
        from ..reporting.json_io import LARGE_REPORT_BYTES
        from ..reporting.json_stream import bounded_json_bytes

        # A small on-disk shared graph can expand to GiB of logical JSON.
        # Leave large entries on disk and reserve the LRU for reusable small ones.
        encoded = bounded_json_bytes(value, min(self._cache_max_bytes, LARGE_REPORT_BYTES))
        if encoded is None:
            self._invalidate_cache_key(key)
            return
        with self._cache_lock:
            previous = self._cache.pop(key, None)
            if previous is not None:
                self._cache_bytes -= len(previous)
            self._cache[key] = encoded
            self._cache_bytes += len(encoded)
            while self._cache and self._cache_bytes > self._cache_max_bytes:
                _evicted_key, evicted = self._cache.popitem(last=False)
                self._cache_bytes -= len(evicted)

    def _invalidate_cache_key(self, key: tuple[str, str, str]) -> None:
        with self._cache_lock:
            encoded = self._cache.pop(key, None)
            if encoded is not None:
                self._cache_bytes -= len(encoded)

    def cache_stats(self) -> Dict[str, int]:
        """Return bounded-cache telemetry for diagnostics and regression tests."""

        with self._cache_lock:
            return {
                "entries": len(self._cache),
                "bytes": self._cache_bytes,
                "max_bytes": self._cache_max_bytes,
            }

    def clear_read_cache(self) -> None:
        """Release decoded snapshot copies. On-disk generations stay unchanged."""
        with self._cache_lock:
            self._cache.clear()
            self._cache_bytes = 0

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    @staticmethod
    def _create_schema(conn: sqlite3.Connection, table_name: str = "snapshots") -> None:
        conn.execute(f"""
            CREATE TABLE {table_name} (
                index_name TEXT PRIMARY KEY,
                func_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                semantic_hash TEXT NOT NULL,
                symbol_context_hash TEXT NOT NULL,
                callee_summary_hash TEXT NOT NULL,
                type_context_hash TEXT NOT NULL,
                effective_rules_sha256 TEXT NOT NULL DEFAULT '',
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                snapshot_file TEXT NOT NULL,
                final_report_file TEXT
            )
            """)

    @staticmethod
    def _create_validation_cache_schema(conn: sqlite3.Connection) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS validation_cache (
                cache_key TEXT PRIMARY KEY,
                protocol TEXT NOT NULL,
                candidate_schema_version TEXT NOT NULL,
                environment_fingerprint TEXT NOT NULL,
                result_json TEXT NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
            """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_validation_cache_time "
            "ON validation_cache(timestamp DESC, cache_key DESC)"
        )
        conn.execute("""
            CREATE TABLE IF NOT EXISTS snapshot_final_issue_index (
                index_name TEXT NOT NULL,
                final_report_file TEXT NOT NULL,
                key_kind TEXT NOT NULL,
                key_value TEXT NOT NULL,
                build_context_id TEXT NOT NULL,
                PRIMARY KEY (index_name, final_report_file, key_kind, key_value, build_context_id)
            )
            """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS snapshot_final_issue_lookup "
            "ON snapshot_final_issue_index(key_kind, key_value, build_context_id)"
        )
        conn.execute("""
            CREATE TABLE IF NOT EXISTS snapshot_final_indexed (
                index_name TEXT PRIMARY KEY,
                final_report_file TEXT NOT NULL
            )
            """)

    def _init_db(self) -> None:
        # Multiple Analyzers can open the same store before modeling joins its
        # shared Future. Serialize schema inspection and every migration commit,
        # while allowing unrelated snapshot directories to initialize in parallel.
        with _initialization_lock(self.db_path):
            self._init_db_locked()

    def _init_db_locked(self) -> None:
        conn = self._connect()
        try:
            with _SQLITE_PRAGMA_LOCK:
                conn.execute("PRAGMA journal_mode=WAL")
            self._create_validation_cache_schema(conn)
            conn.commit()
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='snapshots'"
            ).fetchone()
            if not table_exists:
                self._create_schema(conn)
            else:
                columns = {row[1]: row for row in conn.execute("PRAGMA table_info(snapshots)")}
                if "index_name" in columns and int(columns["index_name"][5] or 0) == 1:
                    self._ensure_symbol_context_column(conn, columns)
                    self._ensure_callee_summary_column(conn, columns)
                    self._ensure_type_context_column(conn, columns)
                    self._ensure_effective_rules_column(conn, columns)
                else:
                    self._migrate_to_index_schema(conn)
            # Ownership checks run for every load and retirement. Keep both
            # lookups indexed, including databases created by older releases.
            conn.execute("CREATE INDEX IF NOT EXISTS snapshots_files ON snapshots(snapshot_file)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS snapshots_finals ON snapshots(final_report_file)"
            )
            conn.commit()
            if table_exists:
                self._audit_storage_filename_collisions(conn)
        finally:
            conn.close()

    def _audit_storage_filename_collisions(self, conn: sqlite3.Connection) -> None:
        """Invalidate ambiguous legacy report links without deleting their files.

        Snapshot payloads carry ``index_name`` and are therefore validated when
        loaded. Final reports do not carry a storage identity, so a filename
        referenced by multiple rows cannot be attributed safely. Clearing only
        those database links forces regeneration while preserving every legacy
        JSON file for manual recovery.
        """

        snapshot_collisions = [
            str(row[0])
            for row in conn.execute(
                "SELECT snapshot_file FROM snapshots "
                "WHERE snapshot_file <> '' "
                "GROUP BY snapshot_file HAVING COUNT(*) > 1"
            )
        ]
        for snapshot_file in snapshot_collisions:
            index_names = [
                str(row[0])
                for row in conn.execute(
                    "SELECT index_name FROM snapshots "
                    "WHERE snapshot_file = ? ORDER BY index_name",
                    (snapshot_file,),
                )
            ]
            logger.error(
                "[snapshot-store] shared legacy snapshot file detected "
                "snapshot_file=%s index_names=%s "
                "reason=snapshot_filename_collision",
                snapshot_file,
                index_names,
            )

        final_collisions = [
            str(row[0])
            for row in conn.execute(
                "SELECT final_report_file FROM snapshots "
                "WHERE final_report_file IS NOT NULL AND final_report_file <> '' "
                "GROUP BY final_report_file HAVING COUNT(*) > 1"
            )
        ]
        if not final_collisions:
            return
        for final_report_file in final_collisions:
            index_names = [
                str(row[0])
                for row in conn.execute(
                    "SELECT index_name FROM snapshots "
                    "WHERE final_report_file = ? ORDER BY index_name",
                    (final_report_file,),
                )
            ]
            logger.error(
                "[snapshot-store] invalidating ambiguous legacy final report links "
                "final_report_file=%s index_names=%s "
                "reason=final_report_filename_collision",
                final_report_file,
                index_names,
            )
            conn.execute(
                "UPDATE snapshots SET final_report_file = NULL " "WHERE final_report_file = ?",
                (final_report_file,),
            )
            conn.execute(
                "DELETE FROM snapshot_final_issue_index WHERE final_report_file = ?",
                (final_report_file,),
            )
            conn.execute(
                "DELETE FROM snapshot_final_indexed WHERE final_report_file = ?",
                (final_report_file,),
            )
        conn.commit()

    def _ensure_symbol_context_column(
        self,
        conn: sqlite3.Connection,
        columns: Dict[str, Any],
    ) -> None:
        if "symbol_context_hash" in columns:
            return

        empty_hash = compute_symbol_context_hash({})
        conn.execute(
            "ALTER TABLE snapshots ADD COLUMN symbol_context_hash "
            f"TEXT NOT NULL DEFAULT '{empty_hash}'"
        )
        rows = conn.execute("SELECT index_name, snapshot_file FROM snapshots").fetchall()
        migrated = 0
        failed = 0
        for index_name, snapshot_file in rows:
            snapshot_path = self.snapshot_dir / str(snapshot_file or "")
            try:
                snapshot = cast(
                    Dict[str, Any],
                    json.loads(snapshot_path.read_text(encoding="utf-8")),
                )
                changed = _ensure_snapshot_symbol_context(snapshot)
                if changed:
                    self._write_json_atomic(snapshot_path, snapshot)
                symbol_hash = compute_symbol_context_hash(snapshot)
                conn.execute(
                    "UPDATE snapshots SET symbol_context_hash = ? WHERE index_name = ?",
                    (symbol_hash, str(index_name)),
                )
                migrated += 1
            except Exception as exc:
                failed += 1
                logger.warning(
                    "[snapshot-migration] symbol context backfill failed "
                    "index_name=%s snapshot_file=%s "
                    "reason=symbol_context_backfill_failed error=%s",
                    index_name,
                    snapshot_file,
                    exc,
                )
        conn.commit()
        logger.info(
            "[snapshot-migration] symbol context column completed "
            "total=%d migrated=%d failed=%d",
            len(rows),
            migrated,
            failed,
        )

    def _ensure_callee_summary_column(
        self,
        conn: sqlite3.Connection,
        columns: Dict[str, Any],
    ) -> None:
        if "callee_summary_hash" in columns:
            return

        empty_hash = compute_callee_summary_hash({})
        conn.execute(
            "ALTER TABLE snapshots ADD COLUMN callee_summary_hash "
            f"TEXT NOT NULL DEFAULT '{empty_hash}'"
        )
        rows = conn.execute("SELECT index_name, snapshot_file FROM snapshots").fetchall()
        migrated = 0
        failed = 0
        for index_name, snapshot_file in rows:
            snapshot_path = self.snapshot_dir / str(snapshot_file or "")
            try:
                snapshot = cast(
                    Dict[str, Any],
                    json.loads(snapshot_path.read_text(encoding="utf-8")),
                )
                conn.execute(
                    "UPDATE snapshots SET symbol_context_hash = ?, "
                    "callee_summary_hash = ? WHERE index_name = ?",
                    (
                        compute_symbol_context_hash(snapshot),
                        compute_callee_summary_hash(snapshot),
                        str(index_name),
                    ),
                )
                migrated += 1
            except Exception as exc:
                failed += 1
                logger.warning(
                    "[snapshot-migration] callee summary backfill failed "
                    "index_name=%s snapshot_file=%s "
                    "reason=callee_summary_backfill_failed error=%s",
                    index_name,
                    snapshot_file,
                    exc,
                )
        conn.commit()
        logger.info(
            "[snapshot-migration] callee summary column completed "
            "total=%d migrated=%d failed=%d",
            len(rows),
            migrated,
            failed,
        )

    def _ensure_type_context_column(
        self,
        conn: sqlite3.Connection,
        columns: Dict[str, Any],
    ) -> None:
        if "type_context_hash" in columns:
            return
        empty_hash = compute_type_context_hash({"referenced_types": []})
        conn.execute(
            "ALTER TABLE snapshots ADD COLUMN type_context_hash "
            f"TEXT NOT NULL DEFAULT '{empty_hash}'"
        )
        conn.commit()
        logger.info(
            "[snapshot-migration] type context column completed "
            "default=canonical_empty_type_context"
        )

    @staticmethod
    def _ensure_effective_rules_column(
        conn: sqlite3.Connection,
        columns: Dict[str, Any],
    ) -> None:
        if "effective_rules_sha256" in columns:
            return
        # Historical snapshots remain readable, but the empty identity cannot
        # match a configured ruleset and therefore forces regeneration.
        conn.execute(
            "ALTER TABLE snapshots ADD COLUMN effective_rules_sha256 " "TEXT NOT NULL DEFAULT ''"
        )
        conn.commit()
        logger.info(
            "[snapshot-migration] effective rules identity column completed "
            "default=legacy_unidentified"
        )

    def _legacy_table_name(self, conn: sqlite3.Connection) -> str:
        base = "snapshots_legacy"
        candidate = base
        suffix = 1
        while conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (candidate,),
        ).fetchone():
            candidate = f"{base}_{suffix}"
            suffix += 1
        return candidate

    @staticmethod
    def _legacy_index_name(snapshot: Dict[str, Any], row: sqlite3.Row) -> str:
        existing = str(snapshot.get("index_name") or "").strip()
        if existing:
            return existing
        row_keys = set(row.keys())
        func_name = str(
            snapshot.get("func_name") or (row["func_name"] if "func_name" in row_keys else "") or ""
        ).strip()
        file_path = str(
            snapshot.get("file_path") or (row["file_path"] if "file_path" in row_keys else "") or ""
        ).strip()
        start_line = int(snapshot.get("start_line") or 0)
        end_line = int(snapshot.get("end_line") or 0)
        if not func_name or not file_path or start_line <= 0 or end_line < start_line:
            return ""
        return f"{func_name}@{file_path}:{start_line}-{end_line}"

    def _migrate_to_index_schema(self, conn: sqlite3.Connection) -> None:
        previous_row_factory = conn.row_factory
        conn.row_factory = sqlite3.Row
        rows = list(conn.execute("SELECT * FROM snapshots"))
        conn.row_factory = previous_row_factory
        created_files: list[Path] = []
        migrated: list[tuple[Any, ...]] = []
        seen: set[str] = set()
        failed = 0
        collisions = 0
        logger.info("[snapshot-migration] start total=%d", len(rows))

        try:
            for row in rows:
                snapshot_file = str(row["snapshot_file"] or "")
                snapshot_path = self.snapshot_dir / snapshot_file
                if not snapshot_path.exists():
                    failed += 1
                    logger.warning(
                        "[snapshot-migration] snapshot file missing snapshot_file=%s "
                        "reason=migration_snapshot_file_missing",
                        snapshot_file,
                    )
                    continue
                try:
                    snapshot = cast(
                        Dict[str, Any],
                        json.loads(snapshot_path.read_text(encoding="utf-8")),
                    )
                except Exception as exc:
                    failed += 1
                    logger.warning(
                        "[snapshot-migration] snapshot unreadable snapshot_file=%s "
                        "reason=migration_snapshot_unreadable error=%s",
                        snapshot_file,
                        exc,
                    )
                    continue

                index_name = self._legacy_index_name(snapshot, row)
                if not index_name:
                    failed += 1
                    logger.warning(
                        "[snapshot-migration] identity incomplete snapshot_file=%s "
                        "reason=migration_identity_incomplete",
                        snapshot_file,
                    )
                    continue
                if index_name in seen:
                    collisions += 1
                    logger.error(
                        "[snapshot-migration] index collision index_name=%s snapshot_file=%s "
                        "reason=migration_index_collision",
                        index_name,
                        snapshot_file,
                    )
                    continue
                seen.add(index_name)

                snapshot["index_name"] = index_name
                _ensure_snapshot_symbol_context(snapshot)
                row_keys = set(row.keys())
                func_name = str(
                    snapshot.get("func_name")
                    or (row["func_name"] if "func_name" in row_keys else "")
                    or ""
                )
                file_path = str(
                    snapshot.get("file_path")
                    or (row["file_path"] if "file_path" in row_keys else "")
                    or ""
                )
                start_line = int(snapshot.get("start_line") or 0)
                end_line = int(snapshot.get("end_line") or 0)
                new_snapshot_file = self._snapshot_filename(index_name)
                new_snapshot_path = self.snapshot_dir / new_snapshot_file
                self._write_json_atomic(new_snapshot_path, snapshot)
                created_files.append(new_snapshot_path)

                final_report_file = (
                    str(row["final_report_file"] or "") if "final_report_file" in row.keys() else ""
                )
                new_final_file: Optional[str] = None
                if final_report_file:
                    old_final_path = self.snapshot_dir / final_report_file
                    if old_final_path.exists():
                        from ..reporting.json_io import read_report

                        report = read_report(old_final_path)
                        new_final_file = self._final_report_filename(index_name)
                        new_final_path = self.snapshot_dir / new_final_file
                        self._write_json_atomic(new_final_path, report)
                        created_files.append(new_final_path)
                    else:
                        logger.warning(
                            "[snapshot-migration] final report file missing index_name=%s file=%s "
                            "reason=migration_final_report_file_missing",
                            index_name,
                            final_report_file,
                        )

                migrated.append(
                    (
                        index_name,
                        func_name,
                        file_path,
                        start_line,
                        end_line,
                        str(row["code_hash"] or ""),
                        str(row["semantic_hash"] or ""),
                        compute_symbol_context_hash(snapshot),
                        compute_callee_summary_hash(snapshot),
                        compute_type_context_hash(snapshot),
                        new_snapshot_file,
                        new_final_file,
                    )
                )

            if failed or collisions:
                raise RuntimeError(
                    f"snapshot migration failed: failed={failed}, collisions={collisions}"
                )

            conn.execute("BEGIN IMMEDIATE")
            self._create_schema(conn, "snapshots_v5")
            conn.executemany(
                """
                INSERT INTO snapshots_v5 (
                    index_name, func_name, file_path, start_line, end_line,
                    code_hash, semantic_hash, symbol_context_hash, callee_summary_hash,
                    type_context_hash, snapshot_file, final_report_file
                    , effective_rules_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [row + ("",) for row in migrated],
            )
            legacy_table = self._legacy_table_name(conn)
            conn.execute(f"ALTER TABLE snapshots RENAME TO {legacy_table}")
            conn.execute("ALTER TABLE snapshots_v5 RENAME TO snapshots")
            conn.commit()
            logger.info(
                "[snapshot-migration] completed total=%d migrated=%d skipped=0 failed=0 collisions=0 legacy_table=%s",
                len(rows),
                len(migrated),
                legacy_table,
            )
        except Exception:
            conn.rollback()
            for path in created_files:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            logger.exception(
                "[snapshot-migration] failed total=%d migrated=%d failed=%d collisions=%d "
                "reason=snapshot_migration_failed",
                len(rows),
                len(migrated),
                failed,
                collisions,
            )
            raise

    @staticmethod
    def _write_json_atomic(path: Path, payload: Any) -> None:
        # Each writer owns its temporary file, even across processes.
        fd, name = tempfile.mkstemp(prefix=".snapshot-", suffix=".tmp", dir=path.parent)
        temp_path = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file_obj:
                json.dump(payload, file_obj, indent=2, ensure_ascii=False)
                file_obj.flush()
                os.fsync(file_obj.fileno())
            temp_path.replace(path)
        finally:
            temp_path.unlink(missing_ok=True)

    def _observe_generation(self, index_name: str, generation: str) -> None:
        if not hasattr(self._observed, "versions"):
            self._observed.versions = {}
        self._observed.versions[index_name] = generation

    def observed_generation(self, index_name: str) -> Optional[str]:
        """Version actually read/written by this thread, never a fresh DB lookup."""
        return getattr(self._observed, "versions", {}).get(index_name)

    def _retire_files(self, filenames: list[str]) -> None:
        # Version names are never reused. A reader racing retirement retries its
        # committed pointer. Legacy shared filenames must retain all owners.
        conn = self._connect()
        try:
            for name in set(filenames):
                if not name or Path(name).name != name:
                    continue
                referenced = conn.execute(
                    "SELECT 1 FROM snapshots WHERE snapshot_file=? OR final_report_file=?",
                    (name, name),
                ).fetchone()
                if not referenced:
                    try:
                        path = self.snapshot_dir / name
                        path.unlink(missing_ok=True)
                        if name.endswith("_final.json"):
                            path.with_suffix(".timings.json").unlink(missing_ok=True)
                    except OSError:
                        logger.warning("[snapshot-store] retirement deferred file=%s", name)
        finally:
            conn.close()

    def save_snapshot(
        self,
        index_name: str,
        snapshot: Dict[str, Any],
        code: str,
        dependency_context: Optional[Dict[str, Any]] = None,
    ) -> str:
        payload_index = str(snapshot.get("index_name") or "").strip()
        index_name = str(index_name or "").strip()
        if not index_name or payload_index != index_name:
            logger.error(
                "[snapshot-store] index mismatch argument=%s payload=%s "
                "reason=snapshot_index_mismatch",
                index_name,
                payload_index,
            )
            raise ValueError("snapshot index_name does not match save argument")

        func_name = str(snapshot.get("func_name") or "").strip()
        file_path = str(snapshot.get("file_path") or "").strip()
        start_line = int(snapshot.get("start_line") or 0)
        end_line = int(snapshot.get("end_line") or 0)
        if not func_name or not file_path or start_line <= 0 or end_line < start_line:
            logger.error(
                "[snapshot-store] identity incomplete index_name=%s reason=snapshot_identity_incomplete",
                index_name,
            )
            raise ValueError("snapshot identity fields are incomplete")
        invalid_symbol_fields = [
            field
            for field in _SYMBOL_CONTEXT_ARRAY_FIELDS
            if not isinstance(snapshot.get(field), list)
        ]
        if invalid_symbol_fields:
            logger.error(
                "[snapshot-store] symbol context incomplete index_name=%s missing=%s "
                "reason=snapshot_symbol_context_incomplete",
                index_name,
                invalid_symbol_fields,
            )
            raise ValueError("snapshot symbol context fields are incomplete")
        if not isinstance(snapshot.get("referenced_types"), list):
            logger.error(
                "[snapshot-store] type context incomplete index_name=%s "
                "reason=snapshot_type_context_incomplete",
                index_name,
            )
            raise ValueError("snapshot referenced_types field is incomplete")

        snapshot_file = f"{self._encoded_index_name(index_name)}.{uuid.uuid4().hex}.json"
        previous_files: list[str] = []
        committed = False
        try:
            snapshot_path = self.snapshot_dir / snapshot_file
            self._write_json_atomic(snapshot_path, snapshot)
            code_hash = compute_code_hash(code)
            semantic_hash = compute_semantic_fingerprint(code)
            symbol_context_hash = compute_symbol_context_hash(
                dependency_context if dependency_context is not None else snapshot
            )
            callee_summary_hash = compute_callee_summary_hash(
                dependency_context if dependency_context is not None else snapshot
            )
            type_context_hash = compute_type_context_hash(
                dependency_context if dependency_context is not None else snapshot
            )

            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                previous = conn.execute(
                    "SELECT snapshot_file, final_report_file FROM snapshots WHERE index_name=?",
                    (index_name,),
                ).fetchone()
                previous_files = [str(value) for value in previous or () if value]
                conn.execute(
                    """
                    INSERT OR REPLACE INTO snapshots (
                        index_name, func_name, file_path, start_line, end_line,
                        code_hash, semantic_hash, symbol_context_hash, callee_summary_hash,
                        type_context_hash, effective_rules_sha256, snapshot_file,
                        final_report_file
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        index_name,
                        func_name,
                        file_path,
                        start_line,
                        end_line,
                        code_hash,
                        semantic_hash,
                        symbol_context_hash,
                        callee_summary_hash,
                        type_context_hash,
                        self.effective_rules_sha256,
                        snapshot_file,
                    ),
                )
                self._clear_final_report_index(conn, index_name)
                conn.commit()
                committed = True
            finally:
                conn.close()
        except Exception:
            if not committed:
                (self.snapshot_dir / snapshot_file).unlink(missing_ok=True)
            logger.exception(
                "[snapshot-store] save failed index_name=%s reason=snapshot_save_failed",
                index_name,
            )
            raise
        self._invalidate_snapshot_cache(index_name)
        self._invalidate_final_report_cache(index_name)
        self._observe_generation(index_name, snapshot_file)
        self._cache_snapshot(snapshot_file, snapshot)
        self._retire_files(previous_files)
        logger.info(
            "[snapshot-store] saved index_name=%s snapshot_file=%s",
            index_name,
            snapshot_file,
        )

        return snapshot_file

    @staticmethod
    def _clear_final_report_index(conn: sqlite3.Connection, index_name: str) -> None:
        conn.execute("DELETE FROM snapshot_final_issue_index WHERE index_name = ?", (index_name,))
        conn.execute("DELETE FROM snapshot_final_indexed WHERE index_name = ?", (index_name,))

    @staticmethod
    def _write_final_report_index(
        conn: sqlite3.Connection,
        index_name: str,
        final_file: str,
        issue_keys: list[tuple[str, str, str]],
    ) -> None:
        conn.execute("DELETE FROM snapshot_final_issue_index WHERE index_name = ?", (index_name,))
        if issue_keys:
            conn.executemany(
                "INSERT OR IGNORE INTO snapshot_final_issue_index "
                "(index_name, final_report_file, key_kind, key_value, build_context_id) "
                "VALUES (?, ?, ?, ?, ?)",
                [
                    (index_name, final_file, kind, value, build)
                    for kind, value, build in issue_keys
                ],
            )
        conn.execute(
            "INSERT OR REPLACE INTO snapshot_final_indexed (index_name, final_report_file) "
            "VALUES (?, ?)",
            (index_name, final_file),
        )

    @staticmethod
    def _issue_key_part(value: Any) -> Any:
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        try:
            return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        except TypeError:
            return str(value)

    @classmethod
    def _legacy_issue_key_value(cls, issue: Dict[str, Any]) -> str:
        return json.dumps(
            [
                cls._issue_key_part(issue.get("id")),
                cls._issue_key_part(issue.get("function")),
                cls._issue_key_part(issue.get("location")),
                cls._issue_key_part(issue.get("subcategory")),
            ],
            ensure_ascii=False,
            separators=(",", ":"),
        )

    @classmethod
    def _extract_final_report_issue_keys(
        cls, report: Dict[str, Any]
    ) -> list[tuple[str, str, str]]:
        from ..common.issue_identity import issue_build_context_id
        from ..reporting.indexed_report import iter_report_rows
        from ..reporting.issue_markdown import issue_identity

        keys: set[tuple[str, str, str]] = set()
        seen_refs: set[str] = set()

        def collect_list(items: Any) -> None:
            if not isinstance(items, list):
                return
            for item in iter_report_rows(items):
                if not isinstance(item, dict):
                    continue
                ref_key = (
                    getattr(item, "_ref_key", None)
                    if not getattr(item, "_dirty", True)
                    else None
                )
                if ref_key is not None:
                    if ref_key in seen_refs:
                        continue
                    seen_refs.add(ref_key)
                build = issue_build_context_id(item)
                keys.add(("strict", issue_identity(item), build))
                keys.add(("legacy", cls._legacy_issue_key_value(item), build))
                dedup = item.get("dedup_key")
                if dedup:
                    keys.add(("dedup", str(dedup), build))

        collect_list(report.get("issues"))
        collect_list(report.get("findings"))
        results = report.get("results")
        if isinstance(results, dict):
            for nested in results.values():
                if isinstance(nested, dict):
                    collect_list(nested.get("issues"))
        func_results = report.get("function_results")
        if isinstance(func_results, list):
            for nested in iter_report_rows(func_results):
                if isinstance(nested, dict):
                    collect_list(nested.get("issues"))
        by_sev = report.get("issues_by_severity")
        if isinstance(by_sev, dict):
            for bucket in by_sev.values():
                collect_list(bucket)
        report_views = report.get("report_views")
        if isinstance(report_views, dict):
            for view in report_views.values():
                if not isinstance(view, dict):
                    continue
                collect_list(view.get("issues"))
                view_sev = view.get("issues_by_severity")
                if isinstance(view_sev, dict):
                    for bucket in view_sev.values():
                        collect_list(bucket)
        return sorted(keys)

    def candidate_final_report_versions(
        self, updates: list[Any], *, strict_identity: bool = False
    ) -> tuple[Dict[str, tuple[str, str]], Dict[str, tuple[str, str]]]:
        """Return (indexed_matches, unindexed_versions) to avoid scanning untouched snapshots."""
        from ..common.issue_identity import issue_build_context_id
        from ..reporting.issue_markdown import issue_identity

        terms: set[tuple[str, str, str]] = set()
        for issue in updates:
            if not isinstance(issue, dict):
                continue
            build = issue_build_context_id(issue)
            if strict_identity:
                terms.add(("strict", issue_identity(issue), build))
            else:
                terms.add(("legacy", self._legacy_issue_key_value(issue), build))
                dedup = issue.get("dedup_key")
                if dedup:
                    terms.add(("dedup", str(dedup), build))

        conn = self._connect()
        try:
            unindexed = {
                str(filename): (str(index_name), str(generation))
                for filename, index_name, generation in conn.execute(
                    "SELECT s.final_report_file, s.index_name, s.snapshot_file "
                    "FROM snapshots AS s "
                    "LEFT JOIN snapshot_final_indexed AS idx "
                    "  ON idx.index_name = s.index_name "
                    " AND idx.final_report_file = s.final_report_file "
                    "WHERE s.final_report_file IS NOT NULL AND s.final_report_file <> '' "
                    "  AND idx.index_name IS NULL"
                )
            }
            matched: Dict[str, tuple[str, str]] = {}
            if not terms:
                return matched, unindexed
            if len(terms) <= 200:
                query = (
                    "SELECT s.final_report_file, s.index_name, s.snapshot_file "
                    "FROM snapshot_final_issue_index AS idx "
                    "JOIN snapshots AS s "
                    "  ON s.index_name = idx.index_name "
                    " AND s.final_report_file = idx.final_report_file "
                    "WHERE idx.key_kind = ? AND idx.key_value = ? AND idx.build_context_id = ?"
                )
                for term in terms:
                    for filename, index_name, generation in conn.execute(query, term):
                        matched[str(filename)] = (str(index_name), str(generation))
            else:
                conn.execute(
                    "CREATE TEMP TABLE IF NOT EXISTS _snapshot_lookup "
                    "(key_kind TEXT NOT NULL, key_value TEXT NOT NULL, build_context_id TEXT NOT NULL)"
                )
                conn.execute("DELETE FROM _snapshot_lookup")
                conn.executemany(
                    "INSERT INTO _snapshot_lookup VALUES (?, ?, ?)", list(terms)
                )
                for filename, index_name, generation in conn.execute(
                    "SELECT DISTINCT s.final_report_file, s.index_name, s.snapshot_file "
                    "FROM _snapshot_lookup AS q "
                    "JOIN snapshot_final_issue_index AS idx "
                    "  ON idx.key_kind = q.key_kind "
                    " AND idx.key_value = q.key_value "
                    " AND idx.build_context_id = q.build_context_id "
                    "JOIN snapshots AS s "
                    "  ON s.index_name = idx.index_name "
                    " AND s.final_report_file = idx.final_report_file"
                ):
                    matched[str(filename)] = (str(index_name), str(generation))
            return matched, unindexed
        finally:
            conn.close()

    def record_final_report_index(
        self, index_name: str, final_report_file: str, final_report: Dict[str, Any]
    ) -> None:
        """Lazily backfill the reverse issue index for a legacy unindexed final report."""
        issue_keys = self._extract_final_report_issue_keys(final_report)
        self.record_final_report_indices([(index_name, final_report_file, issue_keys)])

    def record_final_report_indices(
        self, entries: list[tuple[str, str, list[tuple[str, str, str]]]]
    ) -> None:
        """Batch-backfill reverse issue index rows for legacy unindexed final reports."""
        if not entries:
            return
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for index_name, final_report_file, issue_keys in entries:
                row = conn.execute(
                    "SELECT final_report_file FROM snapshots WHERE index_name = ?",
                    (index_name,),
                ).fetchone()
                if row and str(row[0] or "") == final_report_file:
                    self._write_final_report_index(conn, index_name, final_report_file, issue_keys)
            conn.commit()
        finally:
            conn.close()

    def final_report_versions(self) -> Dict[str, tuple[str, str]]:
        """Map committed final filenames to the entry and snapshot generation they belong to."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT final_report_file, index_name, snapshot_file FROM snapshots "
                "WHERE final_report_file IS NOT NULL AND final_report_file <> ''"
            )
            return {filename: (index_name, generation) for filename, index_name, generation in rows}
        finally:
            conn.close()

    @staticmethod
    def is_versioned_final_report(filename: str) -> bool:
        return re.search(r"\.[0-9a-f]{32}_final\.json$", filename) is not None

    def save_final_report(
        self,
        index_name: str,
        final_report: Dict[str, Any],
        *,
        expected_generation: Optional[str] = None,
        expected_final_file: Optional[str] = None,
    ) -> bool:
        index_name = str(index_name or "").strip()
        expected = expected_generation or self.observed_generation(index_name)
        if not expected:
            logger.warning(
                "[snapshot-store] report has no observed snapshot index_name=%s", index_name
            )
            return False
        final_file = f"{self._encoded_index_name(index_name)}.{uuid.uuid4().hex}_final.json"
        final_path = self.snapshot_dir / final_file
        timing_path = final_path.with_suffix(".timings.json")
        committed = False
        old_file = ""
        try:
            from ..reporting.json_io import write_report_atomic

            issue_keys = self._extract_final_report_issue_keys(final_report)
            write_report_atomic(final_path, final_report)
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT snapshot_file, final_report_file FROM snapshots WHERE index_name=?",
                    (index_name,),
                ).fetchone()
                if (
                    not row
                    or row[0] != expected
                    or (expected_final_file is not None and row[1] != expected_final_file)
                ):
                    conflict_dir = self.snapshot_dir / "conflicts"
                    conflict_dir.mkdir(exist_ok=True)
                    conflict_file = conflict_dir / final_file
                    final_path.replace(conflict_file)
                    # A rejected report keeps its payload for diagnosis, but
                    # its write timing is not a separately consumable report
                    # and would make conflict enumeration ambiguous.
                    timing_path.unlink(missing_ok=True)
                    final_report.setdefault("metadata", {})["snapshot_conflict_report"] = str(
                        conflict_file
                    )
                    logger.warning(
                        "[snapshot-store] report version conflict index_name=%s retained=%s",
                        index_name,
                        conflict_file,
                    )
                    return False
                old_file = str(row[1] or "")
                conn.execute(
                    "UPDATE snapshots SET final_report_file=? WHERE index_name=? AND snapshot_file=?",
                    (final_file, index_name, expected),
                )
                self._write_final_report_index(conn, index_name, final_file, issue_keys)
                conn.commit()
                committed = True
            finally:
                conn.close()
        finally:
            if not committed:
                final_path.unlink(missing_ok=True)
                timing_path.unlink(missing_ok=True)
        self._cache_final_report(final_file, final_report)
        self._retire_files([old_file])
        return True

    def save_validation_result(
        self,
        cache_key: str,
        result: Dict[str, Any],
        *,
        protocol: str,
        candidate_schema_version: str,
        environment_fingerprint: str,
        max_entries: int = 8192,
    ) -> None:
        """Persist one successful contextual Validator response."""

        if not cache_key or not isinstance(result, dict):
            return
        encoded = json.dumps(
            result,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO validation_cache (
                    cache_key, protocol, candidate_schema_version,
                    environment_fingerprint, result_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    cache_key,
                    protocol,
                    candidate_schema_version,
                    environment_fingerprint,
                    encoded,
                ),
            )
            if max_entries > 0:
                conn.execute(
                    """
                    DELETE FROM validation_cache
                    WHERE cache_key IN (
                        SELECT cache_key FROM validation_cache
                        ORDER BY timestamp DESC, cache_key DESC
                        LIMIT -1 OFFSET ?
                    )
                    """,
                    (int(max_entries),),
                )
            conn.commit()
        finally:
            conn.close()

    def load_validation_result(
        self,
        cache_key: str,
        *,
        protocol: str,
        candidate_schema_version: str,
        environment_fingerprint: str,
    ) -> Optional[Dict[str, Any]]:
        """Load only an exactly compatible v3 validation result."""

        if not cache_key:
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT result_json FROM validation_cache
                WHERE cache_key = ?
                  AND protocol = ?
                  AND candidate_schema_version = ?
                  AND environment_fingerprint = ?
                """,
                (
                    cache_key,
                    protocol,
                    candidate_schema_version,
                    environment_fingerprint,
                ),
            ).fetchone()
        finally:
            conn.close()
        if not row:
            return None
        try:
            value = json.loads(str(row[0]))
        except (TypeError, ValueError, json.JSONDecodeError):
            logger.exception(
                "[snapshot-store] validation cache decode failed cache_key=%s",
                cache_key,
            )
            return None
        return value if isinstance(value, dict) else None

    def _load_committed(
        self, index_name: str, *, report: bool, cache_read: bool = True
    ) -> Optional[Dict[str, Any]]:
        index_name = str(index_name or "").strip()
        for _attempt in range(4):
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT snapshot_file, final_report_file FROM snapshots WHERE index_name=?",
                    (index_name,),
                ).fetchone()
                if not row or (report and not row[1]):
                    return None
                if (
                    report
                    and conn.execute(
                        "SELECT COUNT(*) FROM snapshots WHERE final_report_file=?", (row[1],)
                    ).fetchone()[0]
                    != 1
                ):
                    logger.error(
                        "[snapshot-store] ambiguous final report reference index_name=%s",
                        index_name,
                    )
                    return None
            finally:
                conn.close()
            from ..reporting.json_io import read_report

            filename = str(row[1] if report else row[0])
            cached = (
                self._cached_final_report(filename) if report else self._cached_snapshot(filename)
            )
            try:
                if report:
                    owner = json.loads(
                        (self.snapshot_dir / str(row[0])).read_text(encoding="utf-8")
                    )
                    if not isinstance(owner, dict) or owner.get("index_name") != index_name:
                        return None
                value = (
                    cached
                    if cached is not None
                    else read_report(
                        self.snapshot_dir / filename, indexed=report, validate_nodes=report
                    )
                )
            except FileNotFoundError:
                continue  # A concurrent commit may already have retired this version.
            except (OSError, ValueError):
                logger.exception("[snapshot-store] invalid committed file=%s", filename)
                return None
            if not isinstance(value, dict):
                return None
            if not report:
                if value.get("index_name") != index_name:
                    return None
                _ensure_snapshot_symbol_context(value)
                if cached is None and cache_read:
                    self._cache_snapshot(filename, value)
            elif cached is None and cache_read:
                self._cache_final_report(filename, value)
            self._observe_generation(index_name, str(row[0]))
            return value
        logger.warning("[snapshot-store] read contention/missing file index_name=%s", index_name)
        return None

    def load_snapshot(self, index_name: str) -> Optional[Dict[str, Any]]:
        return self._load_committed(index_name, report=False)

    def load_snapshot_versioned(
        self, index_name: str
    ) -> tuple[Optional[Dict[str, Any]], Optional[str]]:
        value = self.load_snapshot(index_name)
        return value, self.observed_generation(index_name) if value is not None else None

    def load_final_report(
        self, index_name: str, *, cache_read: bool = True
    ) -> Optional[Dict[str, Any]]:
        return self._load_committed(index_name, report=True, cache_read=cache_read)

    def get_fingerprints(self, index_name: str) -> Optional[Dict[str, str]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT code_hash, semantic_hash, symbol_context_hash, callee_summary_hash, "
                "type_context_hash, effective_rules_sha256, snapshot_file "
                "FROM snapshots WHERE index_name = ?",
                (index_name,),
            ).fetchone()
        finally:
            conn.close()
        if not row:
            return None
        return {
            "code_hash": str(row[0]),
            "semantic_hash": str(row[1]),
            "symbol_context_hash": str(row[2]),
            "callee_summary_hash": str(row[3]),
            "type_context_hash": str(row[4]),
            "effective_rules_sha256": str(row[5] or ""),
            "snapshot_generation": str(row[6]),
        }

    def reconcile_project_callee_summaries(
        self,
        index_name: str,
        current_symbol_context: Dict[str, Any],
    ) -> str:
        """Refresh program-owned project callee summaries without invoking an LLM.

        Returns one of refreshed, unchanged, missing, llm_refresh_required, timeout,
        or failed.
        """

        index_name = str(index_name or "").strip()
        project_callees = current_symbol_context.get("project_callees")
        if not index_name or not isinstance(project_callees, list):
            return "failed"
        if any(not isinstance(item, dict) or "is_macro" in item for item in project_callees):
            return "llm_refresh_required"

        lock_status = self.lock_manager.acquire_refresh(index_name)
        if lock_status == "timeout":
            return "timeout"

        success = False
        try:
            snapshot = self.load_snapshot(index_name)
            fingerprints = self.get_fingerprints(index_name)
            if snapshot is None or fingerprints is None:
                return "missing"
            expected = self.observed_generation(index_name)
            if fingerprints["snapshot_generation"] != expected:
                return "llm_refresh_required"
            if (
                compute_symbol_context_hash(current_symbol_context)
                != fingerprints["symbol_context_hash"]
            ):
                return "llm_refresh_required"
            if (
                compute_type_context_hash(current_symbol_context)
                != fingerprints["type_context_hash"]
            ):
                return "llm_refresh_required"

            desired = _clone_json_value(project_callees)
            desired_hash = compute_callee_summary_hash({"project_callees": desired})
            if snapshot.get("project_callees") == desired:
                if desired_hash != fingerprints["callee_summary_hash"]:
                    conn = self._connect()
                    try:
                        updated = conn.execute(
                            "UPDATE snapshots SET callee_summary_hash = ?, "
                            "timestamp = CURRENT_TIMESTAMP WHERE index_name = ? AND snapshot_file = ?",
                            (desired_hash, index_name, expected),
                        )
                        conn.commit()
                        if updated.rowcount != 1:
                            return "llm_refresh_required"
                    finally:
                        conn.close()
                success = True
                return "unchanged"

            refreshed = _clone_snapshot(snapshot)
            refreshed["project_callees"] = desired
            snapshot_file = f"{self._encoded_index_name(index_name)}.{uuid.uuid4().hex}.json"
            committed = False
            previous_files: list[str] = []
            try:
                self._write_json_atomic(self.snapshot_dir / snapshot_file, refreshed)
                conn = self._connect()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    row = conn.execute(
                        "SELECT snapshot_file,final_report_file FROM snapshots WHERE index_name=?",
                        (index_name,),
                    ).fetchone()
                    if not row or row[0] != expected:
                        return "llm_refresh_required"
                    previous_files = [str(value) for value in row if value]
                    conn.execute(
                        "UPDATE snapshots SET callee_summary_hash=?, timestamp=CURRENT_TIMESTAMP, "
                        "snapshot_file=?, final_report_file=NULL WHERE index_name=? AND snapshot_file=?",
                        (desired_hash, snapshot_file, index_name, expected),
                    )
                    self._clear_final_report_index(conn, index_name)
                    conn.commit()
                    committed = True
                finally:
                    conn.close()
            finally:
                if not committed:
                    (self.snapshot_dir / snapshot_file).unlink(missing_ok=True)
            self._observe_generation(index_name, snapshot_file)
            self._cache_snapshot(snapshot_file, refreshed)
            self._retire_files(previous_files)
            logger.info(
                "[snapshot-reconcile] refreshed index_name=%s project_callees=%d",
                index_name,
                len(desired),
            )
            success = True
            return "refreshed"
        except Exception as exc:
            logger.exception(
                "[snapshot-reconcile] failed index_name=%s "
                "reason=callee_summary_reconcile_failed error=%s",
                index_name,
                exc,
            )
            return "failed"
        finally:
            self.lock_manager.release(index_name, success=success)

    def needs_refresh(
        self,
        index_name: str,
        current_code: str,
        current_symbol_context: Dict[str, Any],
    ) -> tuple[bool, Optional[str]]:
        snapshot = self.load_snapshot(index_name)
        if snapshot is None:
            return True, "no_snapshot"
        if snapshot is not None and (
            "callees" in snapshot
            or "callees_truncation" in snapshot
            or not isinstance(snapshot.get("referenced_macros"), list)
            or any(
                isinstance(item, dict)
                and (
                    "callee_behavior" in item or "callee_summary" not in item or "is_macro" in item
                )
                for item in snapshot.get("project_callees", [])
            )
            or any(
                not isinstance(item, dict)
                or set(item)
                != {
                    "macro_index_name",
                    "definition",
                    "is_function_like",
                    "reference_lines",
                }
                for item in snapshot.get("referenced_macros", [])
            )
        ):
            return True, "snapshot_shape_changed"
        if snapshot is not None and (
            not isinstance(snapshot.get("referenced_types"), list)
            or (
                "unresolved_referenced_types" in snapshot
                and (
                    not isinstance(snapshot.get("unresolved_referenced_types"), list)
                    or not snapshot.get("unresolved_referenced_types")
                )
            )
            or (
                "referenced_types_truncation" in snapshot
                and not isinstance(snapshot.get("referenced_types_truncation"), dict)
            )
        ):
            return True, "snapshot_shape_changed"
        if (
            snapshot is not None
            and str(snapshot.get("snapshot_kind") or "") in DETERMINISTIC_SNAPSHOT_KINDS
            and not is_current_deterministic_snapshot_shape(snapshot)
        ):
            return True, "snapshot_shape_changed"
        fingerprints = self.get_fingerprints(index_name)
        if not fingerprints:
            return True, "no_snapshot"
        if fingerprints["snapshot_generation"] != self.observed_generation(index_name):
            return True, "snapshot_version_changed"
        if self.effective_rules_sha256:
            persisted_rules = fingerprints.get("effective_rules_sha256", "")
            if not persisted_rules:
                return True, "effective_rules_identity_missing"
            if persisted_rules != self.effective_rules_sha256:
                return True, "effective_rules_changed"
        if (
            compute_symbol_context_hash(current_symbol_context)
            != fingerprints["symbol_context_hash"]
        ):
            return True, "symbol_context_changed"
        current_type_hash = compute_type_context_hash(current_symbol_context)
        if current_type_hash != fingerprints["type_context_hash"]:
            logger.info(
                "[type-context] refresh index_name=%s old_hash=%s new_hash=%s "
                "reason=type_context_changed",
                index_name,
                fingerprints["type_context_hash"][:12],
                current_type_hash[:12],
            )
            return True, "type_context_changed"
        code_unchanged = compute_code_hash(current_code) == fingerprints["code_hash"]
        semantic_unchanged = (
            code_unchanged
            or compute_semantic_fingerprint(current_code) == fingerprints["semantic_hash"]
        )
        if not semantic_unchanged:
            return True, "code_changed"
        if (
            compute_callee_summary_hash(current_symbol_context)
            != fingerprints["callee_summary_hash"]
        ):
            return False, "callee_summary_changed"
        if code_unchanged:
            return False, None
        return False, "cosmetic_change_only"

    def list_snapshots(self, *, limit: int | None = None, offset: int = 0) -> list[str]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT index_name FROM snapshots ORDER BY index_name LIMIT ? OFFSET ?",
                (-1 if limit is None else limit, offset),
            )
            return [str(row[0]) for row in rows]
        finally:
            conn.close()

    def delete_snapshot(self, index_name: str) -> None:
        files_to_delete: list[str] = []
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT snapshot_file, final_report_file FROM snapshots WHERE index_name = ?",
                (index_name,),
            ).fetchone()
            if row:
                for column, raw_file in (
                    ("snapshot_file", row[0]),
                    ("final_report_file", row[1]),
                ):
                    filename = str(raw_file or "")
                    if not filename:
                        continue
                    references = int(
                        conn.execute(
                            f"SELECT COUNT(*) FROM snapshots "
                            f"WHERE {column} = ? AND index_name <> ?",
                            (filename, index_name),
                        ).fetchone()[0]
                    )
                    if references == 0:
                        files_to_delete.append(filename)
                    else:
                        logger.warning(
                            "[snapshot-store] preserving shared legacy file "
                            "index_name=%s file=%s references=%d "
                            "reason=shared_storage_file",
                            index_name,
                            filename,
                            references,
                        )
            conn.execute("DELETE FROM snapshots WHERE index_name = ?", (index_name,))
            self._clear_final_report_index(conn, index_name)
            conn.commit()
        finally:
            conn.close()
        snapshot_root = self.snapshot_dir.resolve()
        for filename in dict.fromkeys(files_to_delete):
            candidate = (self.snapshot_dir / filename).resolve()
            try:
                candidate.relative_to(snapshot_root)
            except ValueError:
                logger.error(
                    "[snapshot-store] refusing to delete file outside snapshot directory "
                    "index_name=%s file=%s reason=unsafe_storage_path",
                    index_name,
                    filename,
                )
                continue
            candidate.unlink(missing_ok=True)
            if filename.endswith("_final.json"):
                candidate.with_suffix(".timings.json").unlink(missing_ok=True)
        self._invalidate_snapshot_cache(index_name)
        self._invalidate_final_report_cache(index_name)
        self.lock_manager.invalidate(index_name)
        logger.info("[snapshot-store] deleted index_name=%s", index_name)
