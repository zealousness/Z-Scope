"""Durable validation windows and a read-only snapshot for the current job attempt."""

from __future__ import annotations

from collections import OrderedDict
from contextlib import AbstractContextManager, closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import hashlib
import logging
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Callable, Iterable, Iterator, NamedTuple

from ..reporting.issue_markdown import issue_identity, parse_location
from ..reporting.schema import REPORT_SCHEMA_VERSION
from .validation_payloads import (
    PayloadReader,
    PayloadWindow,
    pack_issue,
    pack_json as _pack_json,
    prune_parts,
    save_parts,
    unpack_json as _unpack_json,
)

logger = logging.getLogger(__name__)

FILENAME = "validation-state.sqlite3"
UNIT = "validation_obligations"
PARTIAL_ID_PREFIX = "partial:"
READ_ONLY_MESSAGE = "作业仍在验证中，请待验证完成生成正式报告后再提交反馈"
LIVE_JOB_STATUSES = frozenset(
    {"running", "stopping", "paused", "partial", "cancelled", "failed", "lost"}
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS validation_payloads (
    digest BLOB PRIMARY KEY,
    data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS validation_results (
    obligation_uid TEXT NOT NULL,
    build_context_id TEXT NOT NULL,
    evidence_hash TEXT NOT NULL,
    decision_evidence_hash TEXT NOT NULL,
    context_signature TEXT NOT NULL,
    semantics_digest TEXT NOT NULL,
    input_revision TEXT NOT NULL,
    model_identity TEXT NOT NULL,
    issue_id TEXT NOT NULL,
    validation_status TEXT NOT NULL,
    disposition TEXT NOT NULL,
    acceptance_state TEXT NOT NULL,
    severity TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER,
    function TEXT NOT NULL,
    category TEXT NOT NULL,
    suppressed INTEGER NOT NULL,
    producer_run_id TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_issue_json TEXT NOT NULL,
    stats_json TEXT NOT NULL,
    report_bucket TEXT NOT NULL,
    visible_run_id TEXT NOT NULL,
    resumed_run_id TEXT NOT NULL DEFAULT '',
    diagnostics_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (obligation_uid, build_context_id, evidence_hash, decision_evidence_hash,
                 context_signature, semantics_digest, input_revision, model_identity)
);
CREATE INDEX IF NOT EXISTS validation_visible ON validation_results(visible_run_id, input_revision);
CREATE INDEX IF NOT EXISTS validation_input ON validation_results(input_revision);
CREATE TABLE IF NOT EXISTS validation_progress (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    job_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    input_revision TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('running', 'completed', 'interrupted')),
    total_obligations INTEGER NOT NULL,
    completed_obligations INTEGER NOT NULL,
    resumed_obligations INTEGER NOT NULL,
    pending_obligations INTEGER NOT NULL,
    validated_count INTEGER NOT NULL,
    needs_review_count INTEGER NOT NULL,
    rejected_count INTEGER NOT NULL,
    suppressed_count INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    deduplicated_alias_count INTEGER NOT NULL DEFAULT 0,
    streaming_limits_json TEXT
);
"""

_PROGRESS = """
SELECT state, total_obligations AS total, completed_obligations AS completed,
       pending_obligations AS pending, resumed_obligations AS resumed,
       validated_count AS validated, needs_review_count AS needs_review,
       rejected_count AS rejected, suppressed_count AS suppressed, updated_at
FROM validation_progress WHERE job_id = ? AND run_id = ? AND input_revision = ?
"""


def _valid_sha256(value: Any) -> str:
    return (
        value
        if isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
        else ""
    )


def _diagnostic_hashes(value: Any) -> dict[str, str]:
    """Keep optional SHA-256 components separate from reusable result identity."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return {}
    if not isinstance(value, dict):
        return {}
    return {
        name: digest
        for name, digest in value.items()
        if isinstance(name, str) and name.endswith("_sha256") and _valid_sha256(digest)
    }


def _upgrade_schema(connection: sqlite3.Connection) -> None:
    """Add accounting and diagnostic fields without changing the eight-part key."""
    columns = {row[1] for row in connection.execute("PRAGMA table_info(validation_results)")}
    if "resumed_run_id" not in columns:
        connection.execute(
            "ALTER TABLE validation_results ADD COLUMN resumed_run_id TEXT NOT NULL DEFAULT ''"
        )
        # Older writers preserve the original producer when adopting a result.
        connection.execute("""UPDATE validation_results SET resumed_run_id = visible_run_id
               WHERE visible_run_id != '' AND producer_run_id != visible_run_id""")
    if "diagnostics_json" not in columns:
        connection.execute(
            "ALTER TABLE validation_results ADD COLUMN diagnostics_json TEXT NOT NULL DEFAULT '{}'"
        )
    if "portable_build_context_id" not in columns:
        connection.execute(
            "ALTER TABLE validation_results ADD COLUMN portable_build_context_id TEXT NOT NULL DEFAULT ''"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS validation_portable "
            "ON validation_results(obligation_uid, portable_build_context_id)"
        )
    columns = {row[1] for row in connection.execute("PRAGMA table_info(validation_progress)")}
    if "deduplicated_alias_count" not in columns:
        connection.execute(
            "ALTER TABLE validation_progress ADD COLUMN deduplicated_alias_count INTEGER NOT NULL DEFAULT 0"
        )
    if "streaming_limits_json" not in columns:
        connection.execute("ALTER TABLE validation_progress ADD COLUMN streaming_limits_json TEXT")


def _other_terminal_count(progress: dict[str, Any]) -> int:
    """Account for operational and shadow outcomes without changing their status."""
    return max(
        0,
        int(progress["completed"])
        - sum(
            int(progress[name])
            for name in (
                "validated",
                "needs_review",
                "rejected",
                "suppressed",
                "deduplicated_alias",
            )
        ),
    )


def has_partial_identity(value: Any) -> bool:
    return isinstance(value, dict) and any(
        str(value.get(key, "")).startswith(PARTIAL_ID_PREFIX) for key in ("report_id", "issue_id")
    )


class ValidationKey(NamedTuple):
    obligation_uid: str
    build_context_id: str
    evidence_hash: str
    decision_evidence_hash: str
    context_signature: str
    semantics_digest: str
    input_revision: str
    model_identity: str

    @property
    def reusable(self) -> bool:
        return all(self)

    def content_key(self) -> tuple[str, str, str, str, str, str, str]:
        """Return the seven content fields excluding ``input_revision``."""
        return (
            self.obligation_uid,
            self.build_context_id,
            self.evidence_hash,
            self.decision_evidence_hash,
            self.context_signature,
            self.semantics_digest,
            self.model_identity,
        )

    def portable_content_key(self, portable_build_id: str) -> tuple[str, str, str, str, str, str, str]:
        """Return content fields keyed by ``portable_build_id`` instead of local build ID."""
        return (
            self.obligation_uid,
            portable_build_id,
            self.evidence_hash,
            self.decision_evidence_hash,
            self.context_signature,
            self.semantics_digest,
            self.model_identity,
        )


@dataclass
class ValidationResult:
    key: ValidationKey
    issue: dict[str, Any]
    stats: dict[str, Any]
    bucket: str
    diagnostics: dict[str, str] = field(default_factory=dict)

    @property
    def status(self) -> str:
        return str(
            self.issue.get("validation_status") or self.issue.get("status") or self.disposition
        )

    @property
    def disposition(self) -> str:
        return str(
            self.issue.get("candidate_disposition") or self.issue.get("validation_status") or ""
        )


def validation_path(root: Path, job_id: str) -> Path:
    path = root / job_id / FILENAME
    if (
        Path(job_id).name != job_id
        or job_id in {"", ".", ".."}
        or path.parent.is_symlink()
        or path.is_symlink()
    ):
        raise ValueError("invalid_validation_state_path")
    return path


def _read_connection(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)
    connection.row_factory = sqlite3.Row
    return connection


class ValidationProjectionCache:
    """Bounded cache of display rows, scoped to one service, never raw evidence.

    Each poll still reads the row and progress from one SQLite transaction.
    Hash the stored bytes, including related results, so replacing a row under
    the same key or timestamp cannot resurrect an earlier decision. Store JSON
    to isolate per-request annotations and account for the retained size.
    """

    def __init__(self, max_bytes: int = 16 * 1024 * 1024) -> None:
        self._max_bytes = max_bytes
        self._size = 0
        self._entries: OrderedDict[tuple[Any, ...], bytes] = OrderedDict()
        self._lock = threading.Lock()

    def rows(
        self,
        namespace: tuple[str, ...],
        item: sqlite3.Row,
        project: Callable[[sqlite3.Row], list[tuple[str, dict[str, Any]]]],
        reader: PayloadReader,
    ) -> list[tuple[str, dict[str, Any]]]:
        def digest(raw: str | bytes) -> bytes:
            return hashlib.sha256(raw if isinstance(raw, bytes) else raw.encode()).digest()

        key = (
            namespace,
            item["report_bucket"],
            digest(item["resolved_issue_json"]),
            digest(item["stats_json"]),
        )
        with self._lock:
            data = self._entries.get(key)
            if data is not None:
                self._entries.move_to_end(key)
        if data is not None:
            if item["report_bucket"]:
                reader.resolve(item["resolved_issue_json"])
            return [(bucket, row) for bucket, row in json.loads(data)]
        rows = project(item)
        data = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode()
        # Charge a fixed allowance for the key and OrderedDict entry as well.
        charge = len(data) + 512
        with self._lock:
            if charge <= self._max_bytes and key not in self._entries:
                while self._size + charge > self._max_bytes:
                    _, evicted = self._entries.popitem(last=False)
                    self._size -= len(evicted) + 512
                self._entries[key] = data
                self._size += charge
        return rows


def read_validation_snapshot(
    root: Path,
    job: dict[str, Any],
    *,
    include_issues: bool = False,
    project_issue: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    cache: ValidationProjectionCache | None = None,
    cache_key: tuple[str, ...] = (),
    detail_keys: frozenset[str] | None = None,
) -> tuple[dict[str, Any] | None, list[tuple[str, dict[str, Any]]]]:
    """Read progress and visible rows in the same WAL snapshot.

    A read-only consumer may reduce each row before the next evidence pack
    is decompressed. Related rows use the same projection and ordering.
    """
    try:
        path = validation_path(root, job["job_id"])
        if not path.is_file():
            return None, []
        with closing(_read_connection(path)) as connection:
            connection.execute("BEGIN")
            row = connection.execute(
                _PROGRESS, (job["job_id"], job["run_id"], job["input_revision"])
            ).fetchone()
            if row is None:
                return None, []
            progress = dict(row)
            columns = {
                item[1] for item in connection.execute("PRAGMA table_info(validation_progress)")
            }
            if "streaming_limits_json" in columns:
                raw = connection.execute(
                    "SELECT streaming_limits_json FROM validation_progress WHERE singleton = 1"
                ).fetchone()[0]
                if raw:
                    try:
                        limits = json.loads(raw)
                    except (TypeError, ValueError):
                        limits = None
                    if isinstance(limits, dict) and limits:
                        progress["streaming_limits"] = limits
            progress["deduplicated_alias"] = (
                connection.execute(
                    "SELECT deduplicated_alias_count FROM validation_progress WHERE singleton = 1"
                ).fetchone()[0]
                if "deduplicated_alias_count" in columns
                else connection.execute(
                    """SELECT COUNT(*) FROM validation_results
                       WHERE visible_run_id = ? AND input_revision = ? AND suppressed = 0
                         AND disposition = 'deduplicated_alias'""",
                    (job["run_id"], job["input_revision"]),
                ).fetchone()[0]
            )
            progress["other"] = _other_terminal_count(progress)
            if progress["state"] == "running" and job["status"] not in {"running", "stopping"}:
                progress["state"] = "interrupted"
            issues: list[tuple[str, dict[str, Any]]] = []
            reader = PayloadReader(connection)

            def project(item: sqlite3.Row) -> list[tuple[str, dict[str, Any]]]:
                values: list[tuple[str, dict[str, Any]]] = []

                def append(bucket: str, issue: dict[str, Any]) -> None:
                    values.append(
                        (bucket, project_issue(bucket, issue) if project_issue else issue)
                    )

                bucket = item["report_bucket"]
                if bucket and item["resolved_issue_json"] is not None:
                    raw, parts = reader.resolve(item["resolved_issue_json"])
                    assert raw is not None
                    append(bucket, reader.restore(_unpack_json(raw), parts))
                stats = _unpack_json(item["stats_json"])
                if isinstance(stats, dict):
                    for child in stats.get("_related_results", []):
                        if isinstance(child, dict) and isinstance(child.get("issue"), dict):
                            append(child["bucket"], child["issue"])
                return values

            if include_issues:
                # The main issue has an indexed identity stored alongside it.
                # Related results can belong to another identity. Always read
                # their stats and preserve first-occurrence suppression order.
                payload = "resolved_issue_json"
                params: list[str] = []
                if detail_keys is not None:
                    params = [key.removeprefix(PARTIAL_ID_PREFIX) for key in detail_keys]
                    marks = ",".join("?" for _ in params) or "NULL"
                    payload = (
                        f"CASE WHEN issue_id IN ({marks}) OR report_bucket='suppressed' "
                        "THEN resolved_issue_json END AS resolved_issue_json"
                    )
                for item in connection.execute(
                    f"""SELECT report_bucket, {payload}, stats_json FROM validation_results
                       WHERE visible_run_id = ? AND input_revision = ? ORDER BY rowid""",
                    (*params, job["run_id"], job["input_revision"]),
                ):
                    if (
                        cache is not None
                        and cache_key
                        and project_issue is not None
                        and detail_keys is None
                    ):
                        issues.extend(cache.rows(cache_key, item, project, reader))
                    else:
                        issues.extend(project(item))
            return progress, issues
    except (sqlite3.Error, OSError, KeyError, ValueError):
        return None, []


def mark_validation_interrupted(root: Path, job: dict[str, Any]) -> None:
    """Close a still-running snapshot after the job owner/watchdog settles."""
    try:
        path = validation_path(root, job["job_id"])
        if not path.is_file():
            return
        with closing(
            sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True, timeout=2)
        ) as connection:
            with connection:
                connection.execute(
                    """UPDATE validation_progress SET state = 'interrupted', updated_at = ?
                       WHERE job_id = ? AND run_id = ? AND input_revision = ? AND state = 'running'""",
                    (
                        datetime.now(timezone.utc).isoformat(),
                        job["job_id"],
                        job["run_id"],
                        job["input_revision"],
                    ),
                )
    except (sqlite3.Error, OSError, KeyError, ValueError):
        logger.warning("Could not close validation progress for job %s", job.get("job_id"))


class ValidationRun:
    """Current attempt's writer. A window is either fully visible or absent."""

    def __init__(
        self,
        root: Path,
        *,
        job_id: str,
        run_id: str,
        input_revision: str,
        fence: Callable[[], AbstractContextManager[Any]],
        report_progress: Callable[[dict[str, Any]], None],
        validation_input_sha256: str = "",
    ) -> None:
        self.path = validation_path(root, job_id)
        self.job_id = job_id
        self.run_id = run_id
        self.input_revision = input_revision
        self.validation_input_sha256 = _valid_sha256(validation_input_sha256)
        self._fence = fence
        self._report_progress = report_progress
        self._started = time.monotonic()
        self.progress: dict[str, Any] | None = None
        self.streaming_limits: dict[str, Any] | None = None
        self._recent_payloads: OrderedDict[bytes, None] = OrderedDict()

    def _row_to_result(
        self, row: sqlite3.Row, reader: PayloadReader, *, diagnostics: dict[str, str]
    ) -> ValidationResult | None:
        key = ValidationKey(*(row[name] for name in ValidationKey._fields))
        if not key.reusable:
            return None
        try:
            raw, parts = reader.resolve(row["resolved_issue_json"])
            if raw is None:
                return None
            issue = reader.restore(_unpack_json(raw), parts)
            stats = _unpack_json(row["stats_json"])
        except (TypeError, ValueError):
            return None
        if (
            not isinstance(issue, dict)
            or not isinstance(stats, dict)
            or issue.get("obligation_uid") != key.obligation_uid
            or not row["disposition"]
            or row["disposition"] == "interrupted"
        ):
            return None
        return ValidationResult(key, issue, stats, row["report_bucket"], diagnostics)

    def _query_rows(
        self,
        connection: sqlite3.Connection,
        *,
        revision_clause: str,
        order_clause: str,
        uids: list[str] | None,
    ) -> Iterator[sqlite3.Row]:
        if uids is None:
            yield from connection.execute(
                f"SELECT * FROM validation_results WHERE {revision_clause}{order_clause}",
                (self.input_revision,),
            )
            return
        # Stay well below SQLite's default 999 bound-parameter limit.
        for start in range(0, len(uids), 900):
            chunk = uids[start : start + 900]
            marks = ",".join("?" for _ in chunk)
            yield from connection.execute(
                f"SELECT * FROM validation_results WHERE {revision_clause} "
                f"AND obligation_uid IN ({marks}){order_clause}",
                (self.input_revision, *chunk),
            )

    def previous_results(
        self,
        *,
        obligation_uids: Iterable[str] | None = None,
        portable_build_context_ids: Iterable[str] | None = None,
    ) -> dict[str, list[ValidationResult]]:
        if not self.path.is_file():
            return {}
        uids: list[str] | None = None
        if obligation_uids is not None:
            uids = sorted({str(uid) for uid in obligation_uids if uid})
            if not uids:
                return {}
        results: dict[str, list[ValidationResult]] = {}
        with closing(_read_connection(self.path)) as connection:
            connection.execute("BEGIN")
            reader = PayloadReader(connection)
            if (
                connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'validation_results'"
                ).fetchone()
                is None
            ):
                # A killed new attempt may leave an SQLite file before schema creation.
                return {}
            has_diagnostics = "diagnostics_json" in {
                row[1] for row in connection.execute("PRAGMA table_info(validation_results)")
            }
            for row in self._query_rows(
                connection,
                revision_clause="input_revision = ?",
                order_clause="",
                uids=uids,
            ):
                diagnostics = (
                    _diagnostic_hashes(row["diagnostics_json"]) if has_diagnostics else {}
                )
                item = self._row_to_result(row, reader, diagnostics=diagnostics)
                if item is not None:
                    results.setdefault(item.key.obligation_uid, []).append(item)
            if self.validation_input_sha256 and has_diagnostics:
                portable_set = {
                    digest for digest in (portable_build_context_ids or ()) if _valid_sha256(digest)
                }
                for row in self._query_rows(
                    connection,
                    revision_clause="input_revision != ?",
                    order_clause=" ORDER BY updated_at DESC, rowid DESC",
                    uids=uids,
                ):
                    diagnostics = _diagnostic_hashes(row["diagnostics_json"])
                    if diagnostics.get("validation_input_sha256") != self.validation_input_sha256:
                        continue
                    if portable_set:
                        row_portable = diagnostics.get("portable_build_context_sha256", "")
                        if row_portable and row_portable not in portable_set:
                            continue
                    item = self._row_to_result(row, reader, diagnostics=diagnostics)
                    if item is not None:
                        results.setdefault(item.key.obligation_uid, []).append(item)
            if portable_build_context_ids and "portable_build_context_id" in {
                row[1] for row in connection.execute("PRAGMA table_info(validation_results)")
            }:
                portable_list = sorted(
                    {d for d in portable_build_context_ids if _valid_sha256(d)}
                )
                for start in range(0, len(portable_list), 450):
                    p_chunk = portable_list[start : start + 450]
                    p_marks = ",".join("?" for _ in p_chunk)
                    if uids is not None:
                        for u_start in range(0, len(uids), 450):
                            u_chunk = uids[u_start : u_start + 450]
                            u_marks = ",".join("?" for _ in u_chunk)
                            for row in connection.execute(
                                f"SELECT * FROM validation_results "
                                f"WHERE portable_build_context_id IN ({p_marks}) "
                                f"AND obligation_uid IN ({u_marks}) "
                                f"ORDER BY updated_at DESC, rowid DESC",
                                (*p_chunk, *u_chunk),
                            ):
                                diagnostics = (
                                    _diagnostic_hashes(row["diagnostics_json"]) if has_diagnostics else {}
                                )
                                item = self._row_to_result(row, reader, diagnostics=diagnostics)
                                if item is not None:
                                    results.setdefault(item.key.obligation_uid, []).append(item)
                    else:
                        for row in connection.execute(
                            f"SELECT * FROM validation_results "
                            f"WHERE portable_build_context_id IN ({p_marks}) "
                            f"ORDER BY updated_at DESC, rowid DESC",
                            tuple(p_chunk),
                        ):
                            diagnostics = (
                                _diagnostic_hashes(row["diagnostics_json"]) if has_diagnostics else {}
                            )
                            item = self._row_to_result(row, reader, diagnostics=diagnostics)
                            if item is not None:
                                results.setdefault(item.key.obligation_uid, []).append(item)
        return results

    @contextmanager
    def _write(self, *, initialize: bool = False) -> Iterator[sqlite3.Connection]:
        with self._fence(), closing(sqlite3.connect(self.path, timeout=5)) as connection:
            if initialize:
                connection.execute("PRAGMA journal_mode = WAL")
                connection.executescript(_SCHEMA)
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                if initialize:
                    _upgrade_schema(connection)
                yield connection

    def start(self, total: int, resumed: list[ValidationResult]) -> None:
        progress = dict(
            state="running",
            total=total,
            completed=0,
            resumed=0,
            pending=total,
            validated=0,
            needs_review=0,
            rejected=0,
            suppressed=0,
            deduplicated_alias=0,
            other=0,
        )
        self._commit(progress, resumed, initialize=True)

    def commit(self, results: list[ValidationResult]) -> None:
        if self.progress is None:
            raise ValueError("validation_progress_not_started")
        self._commit(dict(self.progress), results)

    def finish(self, *, drained: bool) -> None:
        if self.progress is None:
            return
        if drained and self.progress["pending"]:
            raise ValueError("validation_progress_not_drained")
        self._commit(dict(self.progress, state="completed" if drained else "interrupted"), [])

    def _commit(
        self, progress: dict[str, Any], results: list[ValidationResult], *, initialize: bool = False
    ) -> None:
        # The owner and scheduler use this module for progress without running
        # validation. Load the report adjudication dependencies only for a write.
        from ..reporting.acceptance import acceptance_for_issue

        progress["updated_at"] = datetime.now(timezone.utc).isoformat()
        if self.streaming_limits:
            progress["streaming_limits"] = dict(self.streaming_limits)
        if any(result.key.input_revision != self.input_revision for result in results):
            raise ValueError("validation_result_input_revision_mismatch")
        window = PayloadWindow(self._recent_payloads)
        field_keys = [window.observe(result.issue) for result in results]
        rows = [
            {
                **result.key._asdict(),
                "issue_id": issue_identity(result.issue),
                "validation_status": result.status,
                "disposition": result.disposition,
                "acceptance_state": acceptance_for_issue(
                    result.issue, {"schema_version": REPORT_SCHEMA_VERSION}
                )["state"],
                "severity": str(result.issue.get("severity") or result.issue.get("impact_level") or ""),
                "file": str(result.issue.get("file") or ""),
                "line": (
                    parse_location(result.issue.get("location"))
                    or parse_location(result.issue)
                    or {}
                ).get("start"),
                "function": str(result.issue.get("function") or ""),
                "category": str(result.issue.get("category") or ""),
                "suppressed": int(result.bucket == "suppressed"),
                "run_id": self.run_id,
                "updated_at": progress["updated_at"],
                "resolved_issue_json": pack_issue(result.issue, keys, window.parts),
                "stats_json": _pack_json(result.stats),
                "report_bucket": result.bucket,
                "resumed_run_id": self.run_id if initialize else "",
                "portable_build_context_id": _valid_sha256(
                    _diagnostic_hashes(result.diagnostics).get("portable_build_context_sha256", "")
                ),
                "diagnostics_json": json.dumps(
                    {
                        **_diagnostic_hashes(result.diagnostics),
                        **(
                            {"validation_input_sha256": self.validation_input_sha256}
                            if self.validation_input_sha256
                            else {}
                        ),
                    },
                    sort_keys=True,
                ),
                "initialize": initialize,
            }
            for result, keys in zip(results, field_keys)
        ]
        with self._write(initialize=initialize) as connection:
            save_parts(connection, window.parts)
            if initialize:
                connection.execute(
                    "UPDATE validation_results SET visible_run_id = '' WHERE visible_run_id = ?",
                    (self.run_id,),
                )
            # BEGIN IMMEDIATE keeps this update/insert pair atomic on SQLite 3.8.
            # Updating in place preserves the rowid order used by live reports.
            for row in rows:
                updated = connection.execute(
                    """UPDATE validation_results SET
                           issue_id=:issue_id, validation_status=:validation_status,
                           disposition=:disposition, acceptance_state=:acceptance_state,
                           severity=:severity, file=:file, line=:line, function=:function,
                           category=:category, suppressed=:suppressed,
                           producer_run_id=CASE
                               WHEN :initialize OR (visible_run_id=:run_id AND resumed_run_id=:run_id)
                               THEN producer_run_id ELSE :run_id END,
                           updated_at=:updated_at, resolved_issue_json=:resolved_issue_json,
                           stats_json=:stats_json, report_bucket=:report_bucket,
                           resumed_run_id=CASE WHEN visible_run_id=:run_id
                               THEN resumed_run_id ELSE :resumed_run_id END,
                           diagnostics_json=:diagnostics_json,
                           portable_build_context_id=:portable_build_context_id,
                           visible_run_id=:run_id
                       WHERE obligation_uid=:obligation_uid AND build_context_id=:build_context_id
                         AND evidence_hash=:evidence_hash AND decision_evidence_hash=:decision_evidence_hash
                         AND context_signature=:context_signature AND semantics_digest=:semantics_digest
                         AND input_revision=:input_revision AND model_identity=:model_identity""",
                    row,
                )
                if updated.rowcount == 0:
                    connection.execute(
                        """INSERT INTO validation_results (
                               obligation_uid, build_context_id, evidence_hash, decision_evidence_hash,
                               context_signature, semantics_digest, input_revision, model_identity,
                               issue_id, validation_status, disposition, acceptance_state, severity,
                               file, line, function, category, suppressed, producer_run_id, updated_at,
                               resolved_issue_json, stats_json, report_bucket, visible_run_id,
                               resumed_run_id, diagnostics_json, portable_build_context_id
                           ) VALUES (
                               :obligation_uid, :build_context_id, :evidence_hash, :decision_evidence_hash,
                               :context_signature, :semantics_digest, :input_revision, :model_identity,
                               :issue_id, :validation_status, :disposition, :acceptance_state, :severity,
                               :file, :line, :function, :category, :suppressed, :run_id, :updated_at,
                               :resolved_issue_json, :stats_json, :report_bucket, :run_id,
                               :resumed_run_id, :diagnostics_json, :portable_build_context_id
                           )""",
                        row,
                    )
            if progress["state"] != "running":
                prune_parts(connection)
            counts = connection.execute(
                """SELECT COUNT(*),
                       COALESCE(SUM(resumed_run_id = ?), 0),
                       COALESCE(SUM(suppressed = 1), 0),
                       COALESCE(SUM(suppressed = 0 AND disposition = 'deduplicated_alias'), 0),
                       COALESCE(SUM(suppressed = 0 AND disposition != 'deduplicated_alias'
                                    AND validation_status = 'validated'), 0),
                       COALESCE(SUM(suppressed = 0 AND disposition != 'deduplicated_alias'
                                    AND validation_status = 'needs_review'), 0),
                       COALESCE(SUM(suppressed = 0 AND disposition != 'deduplicated_alias'
                                    AND validation_status = 'rejected'), 0)
                   FROM validation_results WHERE visible_run_id = ? AND input_revision = ?""",
                (self.run_id, self.run_id, self.input_revision),
            ).fetchone()
            for name, value in zip(
                (
                    "completed",
                    "resumed",
                    "suppressed",
                    "deduplicated_alias",
                    "validated",
                    "needs_review",
                    "rejected",
                ),
                counts,
            ):
                progress[name] = value
            progress["other"] = _other_terminal_count(progress)
            progress["pending"] = progress["total"] - progress["completed"]
            if progress["pending"] < 0:
                raise ValueError("validation_progress_exceeds_total")
            connection.execute(
                """INSERT OR REPLACE INTO validation_progress (
                       singleton, job_id, run_id, input_revision, state, total_obligations,
                       completed_obligations, resumed_obligations, pending_obligations,
                       validated_count, needs_review_count, rejected_count, suppressed_count,
                       updated_at, deduplicated_alias_count, streaming_limits_json
                   ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    self.job_id,
                    self.run_id,
                    self.input_revision,
                    *(
                        progress[key]
                        for key in (
                            "state",
                            "total",
                            "completed",
                            "resumed",
                            "pending",
                            "validated",
                            "needs_review",
                            "rejected",
                            "suppressed",
                            "updated_at",
                            "deduplicated_alias",
                        )
                    ),
                    json.dumps(progress["streaming_limits"]) if "streaming_limits" in progress else None,
                ),
            )
        self.progress = progress
        self._report_progress({**progress, "active": None, "unit": UNIT})
        logger.info(
            "[validation-queue] progress completed=%d/%d pending=%d resumed=%d "
            "validated=%d needs_review=%d rejected=%d suppressed=%d "
            "deduplicated_alias=%d other=%d elapsed=%.2fs",
            progress["completed"],
            progress["total"],
            progress["pending"],
            progress["resumed"],
            progress["validated"],
            progress["needs_review"],
            progress["rejected"],
            progress["suppressed"],
            progress["deduplicated_alias"],
            progress["other"],
            time.monotonic() - self._started,
        )
