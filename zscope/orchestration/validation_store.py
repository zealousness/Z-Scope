"""Durable validation windows and a read-only snapshot for the current job attempt."""

from __future__ import annotations

from contextlib import AbstractContextManager, closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable, Iterator, NamedTuple
import zlib

from ..reporting.issue_markdown import issue_identity, parse_location
from ..reporting.schema import REPORT_SCHEMA_VERSION

logger = logging.getLogger(__name__)

FILENAME = "validation-state.sqlite3"
UNIT = "validation_obligations"
PARTIAL_ID_PREFIX = "partial:"
READ_ONLY_MESSAGE = "作业仍在验证中，请待验证完成生成正式报告后再提交反馈"
LIVE_JOB_STATUSES = frozenset(
    {"running", "stopping", "paused", "partial", "cancelled", "failed", "lost"}
)

# SQLite can mix legacy text and tagged BLOBs in these non-indexed TEXT
# columns. Keep each row self-contained for WAL snapshots and recovery.
_COMPRESSED_JSON = b"ZSJ1\0"
_COMPRESS_MIN_BYTES = 4096


def _pack_json(value: dict[str, Any]) -> str | bytes:
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if len(text) < _COMPRESS_MIN_BYTES // 4:
        return text
    raw = text.encode()
    if len(raw) >= _COMPRESS_MIN_BYTES:
        compressed = zlib.compress(raw, level=1)
        if len(compressed) + len(_COMPRESSED_JSON) < len(raw):
            return _COMPRESSED_JSON + compressed
    return text


def _unpack_json(value: str | bytes) -> Any:
    if isinstance(value, bytes) and value.startswith(_COMPRESSED_JSON):
        decoder = zlib.decompressobj()
        try:
            value = decoder.decompress(value[len(_COMPRESSED_JSON) :])
        except zlib.error as exc:
            raise ValueError("invalid compressed validation result") from exc
        if not decoder.eof or decoder.unused_data:
            raise ValueError("incomplete or trailing compressed validation data")
    return json.loads(value)


_SCHEMA = """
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
        if isinstance(name, str)
        and name.endswith("_sha256")
        and isinstance(digest, str)
        and len(digest) == 64
        and all(character in "0123456789abcdef" for character in digest)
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


def read_validation_snapshot(
    root: Path, job: dict[str, Any], *, include_issues: bool = False
) -> tuple[dict[str, Any] | None, list[tuple[str, dict[str, Any]]]]:
    """Read progress and its visible rows in the same WAL snapshot."""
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
            issues = []
            if include_issues:
                for item in connection.execute(
                    """SELECT report_bucket, resolved_issue_json, stats_json FROM validation_results
                       WHERE visible_run_id = ? AND input_revision = ? ORDER BY rowid""",
                    (job["run_id"], job["input_revision"]),
                ):
                    bucket = item["report_bucket"]
                    if bucket:
                        issue = _unpack_json(item["resolved_issue_json"])
                        if not isinstance(issue, dict):
                            return None, []
                        issues.append((bucket, issue))
                    stats = _unpack_json(item["stats_json"])
                    if isinstance(stats, dict):
                        issues.extend(
                            (child["bucket"], child["issue"])
                            for child in stats.get("_related_results", [])
                            if isinstance(child, dict) and isinstance(child.get("issue"), dict)
                        )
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
    ) -> None:
        self.path = validation_path(root, job_id)
        self.job_id = job_id
        self.run_id = run_id
        self.input_revision = input_revision
        self._fence = fence
        self._report_progress = report_progress
        self._started = time.monotonic()
        self.progress: dict[str, Any] | None = None
        self.streaming_limits: dict[str, Any] | None = None

    def previous_results(self) -> dict[str, list[ValidationResult]]:
        if not self.path.is_file():
            return {}
        results: dict[str, list[ValidationResult]] = {}
        with closing(_read_connection(self.path)) as connection:
            if (
                connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'validation_results'"
                ).fetchone()
                is None
            ):
                # A killed new attempt may leave an SQLite file before schema creation.
                return {}
            for row in connection.execute(
                "SELECT * FROM validation_results WHERE input_revision = ?", (self.input_revision,)
            ):
                key = ValidationKey(*(row[name] for name in ValidationKey._fields))
                if not key.reusable:
                    continue
                try:
                    issue = _unpack_json(row["resolved_issue_json"])
                    stats = _unpack_json(row["stats_json"])
                except (TypeError, ValueError):
                    continue
                if (
                    not isinstance(issue, dict)
                    or not isinstance(stats, dict)
                    or issue.get("obligation_uid") != key.obligation_uid
                    or not row["disposition"]
                    or row["disposition"] == "interrupted"
                ):
                    continue
                results.setdefault(key.obligation_uid, []).append(
                    ValidationResult(
                        key,
                        issue,
                        stats,
                        row["report_bucket"],
                        (
                            _diagnostic_hashes(row["diagnostics_json"])
                            if "diagnostics_json" in row.keys()
                            else {}
                        ),
                    )
                )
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
                "resolved_issue_json": _pack_json(result.issue),
                "stats_json": _pack_json(result.stats),
                "report_bucket": result.bucket,
                "resumed_run_id": self.run_id if initialize else "",
                "diagnostics_json": json.dumps(_diagnostic_hashes(result.diagnostics), sort_keys=True),
                "initialize": initialize,
            }
            for result in results
        ]
        with self._write(initialize=initialize) as connection:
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
                           diagnostics_json=:diagnostics_json, visible_run_id=:run_id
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
                               resumed_run_id, diagnostics_json
                           ) VALUES (
                               :obligation_uid, :build_context_id, :evidence_hash, :decision_evidence_hash,
                               :context_signature, :semantics_digest, :input_revision, :model_identity,
                               :issue_id, :validation_status, :disposition, :acceptance_state, :severity,
                               :file, :line, :function, :category, :suppressed, :run_id, :updated_at,
                               :resolved_issue_json, :stats_json, :report_bucket, :run_id,
                               :resumed_run_id, :diagnostics_json
                           )""",
                        row,
                    )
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
