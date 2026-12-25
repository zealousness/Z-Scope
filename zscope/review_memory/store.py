from __future__ import annotations

import json
import os
import sqlite3
import hashlib
import tempfile
import threading
from contextlib import closing, contextmanager
from itertools import groupby
from pathlib import Path, PureWindowsPath
from typing import Any, BinaryIO, Callable, Dict, Iterable, Iterator, List, Optional, TextIO

from .extractor import audited_record
from .identity import stable_id, utc_now
from .matcher import finding_tokens, pattern_tokens
from .schema import validate_pattern, validate_pattern_match, validate_review_record
from ..common.issue_identity import issue_build_context_id, same_build_context
from ..wiki.store.revision_store import resolve_project_state_root


_SUGGESTION_SQL = (
    "json_extract(pattern_json, '$.promotion_suggestion.target') "
    "IN ('wiki_constraint', 'project_semantics')"
)
_FINDING_KEYS = (
    ("dedup_key", "stable_fingerprint"),
    ("candidate_uid", "candidate_id", "issue_id"),
    ("id",),
)


def _lookup_terms(finding: dict[str, Any]) -> Iterator[tuple[str, str, str]]:
    build = issue_build_context_id(finding)
    for group in _FINDING_KEYS:
        for key in group:
            if finding.get(key):
                yield build, key, str(finding[key])


def _proposal_links(proposal: dict[str, Any]) -> Iterator[tuple[str, str]]:
    for origin in proposal.get("origin_review_ids", []):
        yield "origin", str(origin)
    subject = proposal.get("review_subject_id")
    if isinstance(subject, str) and subject:
        yield "subject", subject


def _last_event_hash(handle: BinaryIO) -> str:
    """Find the last nonempty JSONL event without rereading the audit history."""
    pos = handle.seek(0, os.SEEK_END)
    parts: list[bytes] = []
    while pos:
        size = min(8192, pos)
        pos -= size
        handle.seek(pos)
        block = handle.read(size)
        if not parts:
            block = block.rstrip()
            if not block:
                continue
        at = block.rfind(b"\n")
        parts.append(block[at + 1 :])
        if at >= 0:
            break
    if not parts:
        return ""
    try:
        return str(json.loads(b"".join(reversed(parts))).get("event_hash") or "")
    except json.JSONDecodeError:
        return ""


def _is_suggestion(pattern: dict[str, Any]) -> bool:
    return (pattern.get("promotion_suggestion") or {}).get("target") in {
        "wiki_constraint",
        "project_semantics",
    }


_SQLITE_PRAGMA_LOCK = threading.Lock()


class ReviewMemoryStore:
    """Project-local store; Review Memory is intentionally separate from Wiki state."""

    def __init__(self, project_root: Path, state_dir: str = ".zscope/review-memory", *,
                 baseline_store: Any = None) -> None:
        root = Path(project_root).resolve()
        relative = Path(state_dir)
        if not relative.parts or PureWindowsPath(state_dir).anchor or "\\" in state_dir or ".." in relative.parts:
            raise ValueError("review memory state_dir must be project-root relative")
        self.root = root
        self.baseline_store = baseline_store
        self.state = (root / relative).resolve()
        try:
            self.state.relative_to(root)
        except ValueError as exc:
            raise ValueError("review memory state_dir escapes project root") from exc
        self.records_dir = self._checked(self.state / "records")
        self.proposals_dir = self._checked(self.state / "proposals")
        self.audit_dir = self._checked(self.state / "audits")
        self.replays_dir = self._checked(self.state / "replays")
        self.exports_dir = self._checked(self.state / "exports")
        for directory in (self.records_dir, self.proposals_dir, self.audit_dir, self.replays_dir, self.exports_dir):
            directory.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path, timeout=30.0) as conn:
            conn.execute("PRAGMA busy_timeout=30000")
            try:
                with _SQLITE_PRAGMA_LOCK:
                    conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.OperationalError:
                pass
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS review_records (
                    review_id TEXT PRIMARY KEY, project_id TEXT NOT NULL,
                    status TEXT NOT NULL, record_json TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pattern_proposals (
                    pattern_id TEXT PRIMARY KEY, project_id TEXT NOT NULL,
                    status TEXT NOT NULL, pattern_json TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pattern_matches (
                    pattern_id TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    issue_identity_json TEXT NOT NULL,
                    match_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (pattern_id, scan_id, issue_identity_json)
                );
                CREATE TABLE IF NOT EXISTS knowledge_promotions (
                    pattern_id TEXT NOT NULL, destination TEXT NOT NULL, receipt_json TEXT NOT NULL,
                    PRIMARY KEY(pattern_id, destination)
                );
                CREATE TABLE IF NOT EXISTS extraction_jobs (
                    job_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    review_ids_json TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS review_record_keys (
                    build_context_id TEXT NOT NULL,
                    key_kind TEXT NOT NULL,
                    key_value TEXT NOT NULL,
                    review_id TEXT NOT NULL,
                    PRIMARY KEY (build_context_id, key_kind, key_value, review_id)
                );
                CREATE TABLE IF NOT EXISTS review_record_keys_indexed (
                    review_id TEXT PRIMARY KEY
                );
                CREATE INDEX IF NOT EXISTS idx_review_project ON review_records(project_id);
                CREATE INDEX IF NOT EXISTS idx_review_status_time ON review_records(status, created_at);
                CREATE INDEX IF NOT EXISTS idx_review_time ON review_records(created_at);
                CREATE INDEX IF NOT EXISTS idx_review_record_keys_review ON review_record_keys(review_id);
                CREATE INDEX IF NOT EXISTS idx_pattern_scope ON pattern_proposals(project_id, status);
                CREATE INDEX IF NOT EXISTS idx_pattern_updated ON pattern_proposals(updated_at DESC, pattern_id);
                CREATE INDEX IF NOT EXISTS idx_pattern_matches_scan ON pattern_matches(scan_id);
                CREATE INDEX IF NOT EXISTS idx_match_time ON pattern_matches(created_at);
                CREATE INDEX IF NOT EXISTS idx_job_time ON extraction_jobs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_job_status_created ON extraction_jobs(status, created_at);
                CREATE INDEX IF NOT EXISTS idx_job_status_reviews ON extraction_jobs(status, review_ids_json);
            """)
            self.fts_available = self._initialize_fts(conn)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _checked(self, path: Path) -> Path:
        return resolve_project_state_root(self.root, path.relative_to(self.root))

    @property
    def db_path(self) -> Path:
        return self._checked(self.state / "review-memory.db")

    @staticmethod
    def _initialize_fts(conn: sqlite3.Connection) -> bool:
        try:
            if conn.execute("SELECT 1 FROM sqlite_master WHERE name='patterns_fts'").fetchone():
                conn.execute("SELECT pattern_id FROM patterns_fts LIMIT 0")
                return True
            conn.execute("CREATE VIRTUAL TABLE IF NOT EXISTS patterns_fts USING fts5(pattern_id UNINDEXED, terms)")
        except sqlite3.OperationalError as exc:
            if "no such module" not in str(exc).lower():
                raise
            return False
        conn.execute("DELETE FROM patterns_fts")
        rows = conn.execute("SELECT pattern_json FROM pattern_proposals")
        for (raw,) in rows:
            proposal = json.loads(raw)
            conn.execute("INSERT INTO patterns_fts VALUES (?, ?)",
                         (proposal["pattern_id"], " ".join(sorted(pattern_tokens(proposal)))))
        return True

    def recall_scores(self, finding: Dict[str, Any], project_id: str) -> Dict[str, float]:
        terms = sorted(finding_tokens(finding))[:64]
        if not terms or not self.fts_available:
            return {}
        query = " OR ".join(f'"{term}"' for term in terms)
        with sqlite3.connect(self.db_path) as conn:
            try:
                rows = conn.execute(
                    "SELECT f.pattern_id, bm25(patterns_fts) FROM patterns_fts AS f "
                    "JOIN pattern_proposals AS p ON f.pattern_id=p.pattern_id "
                    "WHERE patterns_fts MATCH ? AND p.project_id=? AND p.status='advisory' "
                    "ORDER BY bm25(patterns_fts), f.pattern_id LIMIT 128",
                    (query, project_id),
                )
                return {pid: 1 / (rank + 1) for rank, (pid, _score) in enumerate(rows)}
            except sqlite3.OperationalError as exc:
                if "no such module" not in str(exc).lower():
                    raise
                return {}

    def _atomic_json(self, path: Path, value: Dict[str, Any]) -> None:
        path = self._checked(path)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="utf-8") as handle:
            temporary = Path(handle.name)
            try:
                json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.write("\n")
                handle.close()
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)

    def append_audit(self, event: str, payload: Dict[str, Any]) -> None:
        path = self._checked(self.audit_dir / "events.jsonl")
        with path.open("a+b") as handle:
            if os.name == "posix":
                import fcntl

                # Serialize the tail read and append across Web and CLI writers.
                fcntl.flock(handle, fcntl.LOCK_EX)
            previous_hash = _last_event_hash(handle)
            entry = {
                "schema_version": "zscope.review-memory-event.v1",
                "event": event,
                "at": utc_now(),
                "prev_hash": previous_hash,
                **payload,
            }
            canonical = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            entry["event_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if handle.seek(0, os.SEEK_END):
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":
                    handle.write(b"\n")
            handle.write((json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n").encode())

    def verify_audit_integrity(self) -> Dict[str, Any]:
        path = self._checked(self.audit_dir / "events.jsonl")
        previous_hash = ""
        count = 0
        if not path.exists():
            return {"valid": True, "events": 0, "last_hash": ""}
        with path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                entry = json.loads(line)
                event_hash = entry.pop("event_hash", None)
                if event_hash is None or entry.get("prev_hash", "") != previous_hash:
                    return {"valid": False, "events": count, "line": line_number, "last_hash": previous_hash}
                canonical = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                if event_hash != expected:
                    return {"valid": False, "events": count, "line": line_number, "last_hash": previous_hash}
                previous_hash = event_hash
                count += 1
        return {"valid": True, "events": count, "last_hash": previous_hash}

    def save_record(self, record: Dict[str, Any]) -> Dict[str, Any]:
        with closing(self._connect()) as conn:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                return self._save_record(conn, record)

    def save_feedback(
        self, record: Dict[str, Any], *, enqueue: bool
    ) -> tuple[Dict[str, Any], Optional[str]]:
        """Reuse a live event, or start a new one after a reversal, even in the same second."""
        validate_review_record(record)
        with closing(self._connect()) as conn:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                review_id = record["review_id"]
                while (existing := self._get_record(conn, review_id)) is not None:
                    if existing["status"] == "superseded":
                        review_id = stable_id("review", {"previous_review_id": review_id})
                        continue
                    if not (self.records_dir / f"{review_id}.json").is_file():
                        self._save_record(conn, existing)
                    job = conn.execute(
                        "SELECT job_id FROM extraction_jobs WHERE review_ids_json=? "
                        "AND status IN ('pending', 'running') LIMIT 1",
                        (json.dumps([review_id]),),
                    ).fetchone()
                    return existing, job[0] if job and existing["status"] == "pending_extraction" else None

                saved = self._save_record(conn, dict(record, review_id=review_id))
                job_id = self._create_extraction_job(conn, [review_id])["job_id"] if enqueue else None
                return saved, job_id

    def _save_record(self, conn: sqlite3.Connection, record: Dict[str, Any]) -> Dict[str, Any]:
        validate_review_record(record)
        record_path = self.records_dir / f"{record['review_id']}.json"
        indexed = self._get_record(conn, str(record["review_id"]))
        # SQLite is an index/cache of the JSON archive, not the archive's
        # authority.  If the JSON event was removed or lost, allow the next
        # Web feedback submission to recreate it instead of treating the
        # stale database row as an existing immutable event.
        record_file_missing = not record_path.is_file()
        existing = None if record_file_missing else indexed
        if existing is not None:
            immutable = ("project_id", "finding", "user_rebuttal", "source_context", "evidence_refs", "repository_identity", "created_at")
            if any(existing.get(key) != record.get(key) for key in immutable):
                raise ValueError("review record identity is immutable; create a new review event")
        # Re-submitting the same rebuttal is idempotent; retain the original
        # event timestamp while allowing mutable extraction fields to update.
        now = str((existing or {}).get("created_at") or record.get("created_at") or utc_now())
        record = dict(record, created_at=now)
        self._atomic_json(record_path, record)
        # BEGIN IMMEDIATE protects the lookup above. Update in place so rowid
        # still orders events created in the same second, even on SQLite 3.8.
        fields = (record["project_id"], record["status"], json.dumps(record, ensure_ascii=False), now)
        if indexed is None:
            conn.execute(
                "INSERT INTO review_records VALUES (?, ?, ?, ?, ?)",
                (record["review_id"], *fields),
            )
        else:
            conn.execute(
                "UPDATE review_records SET project_id=?, status=?, record_json=?, created_at=? "
                "WHERE review_id=?",
                (*fields, record["review_id"]),
            )
        if indexed is None or record_file_missing:
            self._write_record_keys(conn, str(record["review_id"]), record.get("finding"))
        elif not conn.execute(
            "SELECT 1 FROM review_record_keys_indexed WHERE review_id=?",
            (record["review_id"],),
        ).fetchone():
            self._write_record_keys(conn, str(record["review_id"]), record.get("finding"))
        self.append_audit("review_record_updated" if existing is not None else "review_record_created", {"review_id": record["review_id"], "project_id": record["project_id"], "recreated_missing_file": record_file_missing})
        return record

    @staticmethod
    def _write_record_keys(conn: sqlite3.Connection, review_id: str, finding: Any) -> None:
        conn.execute("DELETE FROM review_record_keys WHERE review_id=?", (review_id,))
        if isinstance(finding, dict):
            terms = list(dict.fromkeys(_lookup_terms(finding)))
            if terms:
                conn.executemany(
                    "INSERT OR IGNORE INTO review_record_keys "
                    "(build_context_id, key_kind, key_value, review_id) VALUES (?, ?, ?, ?)",
                    [(build, kind, value, review_id) for build, kind, value in terms],
                )
        conn.execute(
            "INSERT OR REPLACE INTO review_record_keys_indexed (review_id) VALUES (?)",
            (review_id,),
        )

    @classmethod
    def _sync_record_keys(cls, conn: sqlite3.Connection) -> None:
        unindexed = conn.execute(
            "SELECT r.review_id, r.record_json FROM review_records AS r "
            "LEFT JOIN review_record_keys_indexed AS idx ON idx.review_id = r.review_id "
            "WHERE idx.review_id IS NULL"
        ).fetchall()
        if not unindexed:
            return
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            for review_id, raw in unindexed:
                try:
                    original = json.loads(raw).get("finding")
                except (TypeError, ValueError, json.JSONDecodeError):
                    continue
                cls._write_record_keys(conn, str(review_id), original)

    def list_records(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        query = "SELECT record_json FROM review_records"
        args: tuple[str, ...] = ()
        if status:
            query += " WHERE status = ?"
            args = (status,)
        query += " ORDER BY created_at DESC, rowid DESC"
        with sqlite3.connect(self.db_path) as conn:
            return [json.loads(row[0]) for row in conn.execute(query, args)]

    def record_status_counts(self) -> dict[str, int]:
        with sqlite3.connect(self.db_path) as conn:
            return dict(conn.execute("SELECT status, COUNT(*) FROM review_records GROUP BY status"))

    def record_page(
        self, statuses: tuple[str, ...], offset: int, limit: int
    ) -> list[dict[str, Any]]:
        placeholders = ",".join("?" for _ in statuses)
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                f"SELECT record_json FROM review_records WHERE status IN ({placeholders}) "
                "ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                (*statuses, limit, offset),
            )
            return [json.loads(row[0]) for row in rows]

    def rebuttals(self, review_ids: Iterable[str]) -> dict[str, str]:
        keys = list(dict.fromkeys(review_ids))
        result = {}
        with sqlite3.connect(self.db_path) as conn:
            for start in range(0, len(keys), 500):
                batch = keys[start : start + 500]
                placeholders = ",".join("?" for _ in batch)
                for key, raw in conn.execute(
                    f"SELECT review_id, record_json FROM review_records WHERE review_id IN ({placeholders})",
                    batch,
                ):
                    text = json.loads(raw).get("user_rebuttal")
                    if text:
                        result[key] = str(text)[:1600]
        return result

    def save_proposal(
        self, proposal: Dict[str, Any], *, preserve_disabled: bool = False, publish: bool = True
    ) -> Dict[str, Any]:
        with closing(self._connect()) as conn:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                saved = self._save_proposal(conn, proposal, preserve_disabled=preserve_disabled)
        if publish:
            self._publish_active()
        return saved

    def save_extraction(
        self, record: Dict[str, Any], proposal: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Only publish an extraction if its input is still the current review."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not self._is_current_extraction(conn, record):
                return None
            saved = self._save_proposal(conn, proposal, preserve_disabled=True)
            self._save_record(conn, audited_record(record, saved))
        self._publish_active()
        return saved

    def fail_extraction(self, record: Dict[str, Any], error: str) -> bool:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not self._is_current_extraction(conn, record):
                return False
            failed = dict(
                record, status="proposal_failed", extraction_error=error, extraction_attempted_at=utc_now()
            )
            self._save_record(conn, failed)
            self.append_audit("extraction_failed", {"review_id": record["review_id"], "error": error})
            return True

    def _is_current_extraction(self, conn: sqlite3.Connection, record: Dict[str, Any]) -> bool:
        return (
            record["status"] not in {"superseded", "local_only"}
            and self._get_record(conn, record["review_id"]) == record
        )

    def _save_proposal(
        self, conn: sqlite3.Connection, proposal: Dict[str, Any], *, preserve_disabled: bool
    ) -> Dict[str, Any]:
        row = conn.execute(
            "SELECT pattern_json FROM pattern_proposals WHERE pattern_id=?",
            (proposal["pattern_id"],),
        ).fetchone()
        existing = json.loads(row[0]) if row else {}
        was_disabled = existing.get("status") == "disabled"
        proposal = dict(proposal)
        if existing.get("overturn_count"):
            proposal["overturn_count"] = max(
                int(existing["overturn_count"]), int(proposal.get("overturn_count", 0))
            )
        if preserve_disabled and was_disabled:
            proposal["status"] = "disabled"
        validate_pattern(proposal)
        now = str(proposal.get("updated_at") or utc_now())
        proposal.update(updated_at=now, created_at=proposal.get("created_at") or now)
        self._atomic_json(self.proposals_dir / f"{proposal['pattern_id']}.json", proposal)
        conn.execute("INSERT OR REPLACE INTO pattern_proposals VALUES (?, ?, ?, ?, ?)", (proposal["pattern_id"], proposal["project_id"], proposal["status"], json.dumps(proposal, ensure_ascii=False), now))
        if self.fts_available:
            conn.execute("DELETE FROM patterns_fts WHERE pattern_id=?", (proposal["pattern_id"],))
            conn.execute("INSERT INTO patterns_fts VALUES (?, ?)",
                         (proposal["pattern_id"], " ".join(sorted(pattern_tokens(proposal)))))
        self.append_audit("proposal_saved", {"pattern_id": proposal["pattern_id"], "status": proposal["status"]})
        if was_disabled and proposal["status"] == "advisory":
            self.append_audit("review_pattern_reenabled", {"pattern_id": proposal["pattern_id"]})
        return proposal

    def _publish_active(self) -> Dict[str, Any]:
        pattern_ids: list[str] = []

        def active() -> Iterator[dict[str, Any]]:
            for item in self._iter_proposals(status="advisory"):
                if item.get("status") == "advisory":
                    pattern_ids.append(str(item["pattern_id"]))
                    yield item

        digest = self._digest_proposals(active(), compact=True)
        pointer_path = self._checked(self.state / "active.json")
        revision = 0
        if pointer_path.exists():
            try:
                revision = int(json.loads(pointer_path.read_text(encoding="utf-8")).get("revision", 0))
            except (OSError, TypeError, ValueError, json.JSONDecodeError):
                revision = 0
        pointer = {
            "schema_version": "zscope.review-memory-active.v1",
            "revision": revision + 1,
            "digest": digest,
            "pattern_ids": pattern_ids,
            "updated_at": utc_now(),
        }
        self._atomic_json(pointer_path, pointer)
        return pointer

    def active_pointer(self) -> Dict[str, Any]:
        path = self._checked(self.state / "active.json")
        if not path.exists():
            return self._publish_active()
        pointer: Dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        return pointer

    def list_proposals(self, project_id: Optional[str] = None, status: Optional[str] = None) -> List[Dict[str, Any]]:
        return list(self._iter_proposals(project_id, status))

    def _iter_proposals(
        self, project_id: Optional[str] = None, status: Optional[str] = None
    ) -> Iterator[dict[str, Any]]:
        clauses, args = [], []
        if project_id:
            clauses.append("project_id = ?")
            args.append(project_id)
        if status:
            clauses.append("status = ?")
            args.append(status)
        query = "SELECT pattern_json FROM pattern_proposals"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY updated_at DESC, pattern_id"
        with closing(sqlite3.connect(self.db_path)) as conn:
            for (raw,) in conn.execute(query, args):
                yield json.loads(raw)

    def proposal_counts(self) -> tuple[int, int]:
        """Count both groups in one snapshot without retaining candidate snapshots."""
        with sqlite3.connect(self.db_path) as conn:
            try:
                total, suggestions = conn.execute(
                    "SELECT COUNT(*), COUNT(CASE WHEN "
                    + _SUGGESTION_SQL
                    + " THEN 1 END) FROM pattern_proposals"
                ).fetchone()
                return total, suggestions
            except sqlite3.OperationalError as exc:
                if "no such function: json_extract" not in str(exc):
                    raise
                total = suggestions = 0
                for (raw,) in conn.execute("SELECT pattern_json FROM pattern_proposals"):
                    total += 1
                    suggestions += _is_suggestion(json.loads(raw))
                return total, suggestions

    def proposal_page(
        self, offset: int, limit: int, *, suggestions: bool
    ) -> tuple[list[dict[str, Any]], int | None]:
        # Suggestions can be sparse. Select them before applying the page limit
        # and count only on the first page. Never sort the candidate snapshots.
        where = " WHERE " + _SUGGESTION_SQL if suggestions else ""
        with sqlite3.connect(self.db_path) as conn:
            try:
                total = (
                    conn.execute("SELECT COUNT(*) FROM pattern_proposals" + where).fetchone()[0]
                    if not offset
                    else None
                )
                rows = conn.execute(
                    "SELECT pattern_json FROM pattern_proposals"
                    + where
                    + " ORDER BY updated_at DESC, pattern_id LIMIT ? OFFSET ?",
                    (limit, offset),
                )
                return [json.loads(row[0]) for row in rows], total
            except sqlite3.OperationalError as exc:
                if "no such function: json_extract" not in str(exc):
                    raise
                # Older SQLite builds can omit the JSON extension.
                items = []
                matched = 0
                for (raw,) in conn.execute(
                    "SELECT pattern_json FROM pattern_proposals ORDER BY updated_at DESC, pattern_id"
                ):
                    candidate = json.loads(raw)
                    if not _is_suggestion(candidate):
                        continue
                    if offset <= matched < offset + limit:
                        items.append(candidate)
                    matched += 1
                    if offset and len(items) == limit:
                        break
                return items, matched if not offset else None

    def get_record(self, review_id: str) -> Optional[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            return self._get_record(conn, review_id)

    @staticmethod
    def _get_record(conn: sqlite3.Connection, review_id: str) -> Optional[Dict[str, Any]]:
        row = conn.execute("SELECT record_json FROM review_records WHERE review_id=?", (review_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def update_record(self, record: Dict[str, Any]) -> Dict[str, Any]:
        return self.save_record(record)

    @staticmethod
    def _finding_matches(record_finding: Dict[str, Any], finding: Dict[str, Any]) -> bool:
        """Match a feedback update to the immutable finding snapshot."""
        if not same_build_context(record_finding, finding):
            return False
        for keys in _FINDING_KEYS:
            comparable = [(record_finding[key], finding[key]) for key in keys
                          if record_finding.get(key) and finding.get(key)]
            if comparable:
                return any(str(left) == str(right) for left, right in comparable)
        return False

    @contextmanager
    def validation_batch(
        self, *, reason: str = "validated"
    ) -> Iterator[Callable[[dict[str, Any]], dict[str, Any]]]:
        """Index candidate IDs once per batch and still check each original snapshot.

        Keep only references to immutable identities. PRAGMA data_version on
        this same connection detects commits by other writers between items.
        Updating a record's status here cannot change its immutable finding.
        """
        conn: sqlite3.Connection | None = None
        version: int | None = None
        proposal_version: int | None = None
        links: dict[tuple[str, str], list[tuple[int, str]]] = {}

        def candidates(db: sqlite3.Connection, finding: dict[str, Any]) -> Iterator[dict[str, Any]]:
            nonlocal version
            current = db.execute("PRAGMA data_version").fetchone()[0]
            if version != current:
                self._sync_record_keys(db)
                version = db.execute("PRAGMA data_version").fetchone()[0]
            terms = list(dict.fromkeys(_lookup_terms(finding)))
            if not terms:
                return
            hit_ids: set[str] = set()
            for build, kind, value in terms:
                for (review_id,) in db.execute(
                    "SELECT review_id FROM review_record_keys "
                    "WHERE build_context_id=? AND key_kind=? AND key_value=?",
                    (build, kind, value),
                ):
                    hit_ids.add(str(review_id))
            if not hit_ids:
                return
            ordered = sorted(hit_ids)
            matched_rows: list[tuple[str, int, str]] = []
            for start in range(0, len(ordered), 500):
                batch = ordered[start : start + 500]
                placeholders = ",".join("?" for _ in batch)
                for created_at, rowid, raw in db.execute(
                    f"SELECT created_at, rowid, record_json FROM review_records "
                    f"WHERE review_id IN ({placeholders})",
                    batch,
                ):
                    matched_rows.append((str(created_at), int(rowid), str(raw)))
            matched_rows.sort(key=lambda item: (item[0], item[1]), reverse=True)
            for _, _, raw in matched_rows:
                yield json.loads(raw)

        def proposals(record: dict[str, Any]) -> Iterator[dict[str, Any]]:
            nonlocal proposal_version
            assert conn is not None
            current = conn.execute("PRAGMA data_version").fetchone()[0]
            if proposal_version != current:
                links.clear()
                proposal_version = None
                rows = conn.execute(
                    "SELECT pattern_id, pattern_json FROM pattern_proposals "
                    "ORDER BY updated_at DESC, pattern_id"
                )
                for rank, (key, raw) in enumerate(rows):
                    for link in _proposal_links(json.loads(raw)):
                        links.setdefault(link, []).append((rank, key))
                proposal_version = current
            targets = {("origin", str(record.get("review_id")))}
            subject = str(record.get("review_subject_id") or "")
            if subject:
                targets.add(("subject", subject))
            hits = {hit for term in targets for hit in links.get(term, ())}
            for _, key in sorted(hits):
                row = conn.execute(
                    "SELECT pattern_json FROM pattern_proposals WHERE pattern_id=?", (key,)
                ).fetchone()
                if row is not None:
                    proposal = json.loads(row[0])
                    if not targets.isdisjoint(_proposal_links(proposal)):
                        yield proposal

        def apply(finding: dict[str, Any]) -> dict[str, Any]:
            nonlocal conn
            if conn is None:
                conn = self._connect()
            return self._supersede(conn, finding, reason, candidates(conn, finding), proposals)

        try:
            yield apply
        finally:
            if conn is not None:
                conn.close()

    def supersede_for_finding(
        self, finding: Dict[str, Any], *, reason: str = "validated"
    ) -> Dict[str, Any]:
        """Expire rejected-memory artifacts after a later validation reversal.

        Review records remain immutable audit history; they are marked
        superseded and their derived proposals are deprecated so they cannot
        be projected as current advisory context.
        """
        with self.validation_batch(reason=reason) as apply:
            return apply(finding)

    def _supersede(
        self,
        conn: sqlite3.Connection,
        finding: dict[str, Any],
        reason: str,
        records: Iterable[dict[str, Any]],
        proposals: Callable[[dict[str, Any]], Iterator[dict[str, Any]]],
    ) -> dict[str, Any]:
        changed_records: List[str] = []
        changed_patterns: List[str] = []
        for record in records:
            snapshot = record.get("finding")
            if not isinstance(snapshot, dict) or not self._finding_matches(snapshot, finding):
                continue
            if record.get("status") != "superseded":
                updated = dict(
                    record, status="superseded", superseded_at=utc_now(), superseded_reason=reason
                )
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    self._save_record(conn, updated)
                changed_records.append(str(record["review_id"]))
            for proposal in proposals(record):
                if proposal.get("status") in {"deprecated", "disabled"}:
                    continue
                retired = dict(
                    proposal, status="deprecated", deprecated_at=utc_now(), deprecated_reason=reason
                )
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    self._save_proposal(conn, retired, preserve_disabled=False)
                changed_patterns.append(str(proposal["pattern_id"]))
        if changed_patterns:
            self._publish_active()
        if changed_records or changed_patterns:
            self.append_audit(
                "review_memory_superseded",
                {
                    "reason": reason,
                    "review_ids": changed_records,
                    "pattern_ids": changed_patterns,
                },
            )
        return {"review_ids": changed_records, "pattern_ids": changed_patterns}

    def record_overturn(self, finding: Dict[str, Any], *, pattern_id: str | None,
                        new_status: str, reason: str) -> Dict[str, Any]:
        """Record a human reversal and expire matching same-site feedback."""
        if new_status not in {"validated", "true_positive", "needs_review", "disabled"}:
            raise ValueError("invalid Review Memory overturn status")
        cleared = bool(self.baseline_store and self.baseline_store.clear_false_positive_baseline(finding))
        changed = 0
        pattern = self.get_proposal(pattern_id) if pattern_id else None
        metadata = finding.get("suppression_metadata") or {}
        match_id = pattern_id or metadata.get("verified_match_id")
        if match_id:
            matches = [
                match for match in self.list_matches(pattern_id=match_id)
                if match.get("injected") and self._finding_matches(match["issue_identity"], finding)
            ]
            scan_id = metadata.get("scan_id")
            selected = next((match for match in reversed(matches)
                             if not scan_id or match["scan_id"] == scan_id), None)
            if selected and not selected.get("overturned"):
                self.save_match(dict(selected, overturned=True, overturn_reason=reason,
                                     overturned_at=utc_now(), overturn_status=new_status))
                changed = 1
            if pattern and (changed or new_status == "disabled"):
                new_overturn_count = int(pattern.get("overturn_count", 0)) + changed
                disabled = new_overturn_count >= 2 or new_status == "disabled"
                pattern = self.save_proposal(dict(
                    pattern, overturn_count=new_overturn_count,
                    status="disabled" if disabled else pattern["status"],
                    updated_at=utc_now(),
                ))
                if disabled:
                    self.append_audit("review_pattern_disabled_by_overturn", {"pattern_id": pattern_id})
        superseded = self.supersede_for_finding(finding, reason=reason or new_status)
        result = {
            **superseded, "pattern_id": pattern_id, "overturned": True,
            "matches_overturned": changed, "baseline_cleared": cleared,
        }
        self.append_audit("review_memory_overturned", {**result, "new_status": new_status, "reason": reason})
        return result

    def promotions(
        self, pattern_id: str | None = None, *, page_ids: tuple[str, ...] | None = None
    ) -> dict[str, dict]:
        result: dict[str, dict] = {}
        query = "SELECT pattern_id, destination, receipt_json FROM knowledge_promotions"
        params: tuple[str, ...] = ()
        if pattern_id is not None:
            query += " WHERE pattern_id=?"
            params = (pattern_id,)
        elif page_ids is not None:
            if not page_ids:
                return result
            query += " WHERE pattern_id IN (" + ",".join("?" for _ in page_ids) + ")"
            params = page_ids
        with sqlite3.connect(self.db_path) as conn:
            for key, dest, raw in conn.execute(query, params):
                result.setdefault(key, {})[dest] = json.loads(raw)
        return result

    def record_promotion(self, key, destination, receipt):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO knowledge_promotions VALUES (?,?,?)",
                (key, destination, json.dumps(receipt, ensure_ascii=False)),
            )
        self.append_audit(
            "review_pattern_promoted", {"pattern_id": key, "destination": destination, **receipt}
        )

    def get_proposal(self, pattern_id: str) -> Optional[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute("SELECT pattern_json FROM pattern_proposals WHERE pattern_id=?", (pattern_id,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _digest_proposals(proposals: Iterable[dict[str, Any]], *, compact: bool) -> str:
        # Preserve the two existing on-disk JSON encodings and their exact digests.
        separators = (",", ":") if compact else (", ", ": ")
        digest = hashlib.sha256(b"[")
        for index, item in enumerate(proposals):
            if index:
                digest.update(separators[0].encode())
            digest.update(
                json.dumps(item, ensure_ascii=False, sort_keys=True, separators=separators).encode()
            )
        digest.update(b"]")
        return digest.hexdigest()

    def proposal_digest(self, project_id: Optional[str] = None) -> str:
        return self._digest_proposals(self._iter_proposals(project_id), compact=False)

    def export_json(self) -> Dict[str, Any]:
        return {
            "schema_version": "zscope.review-memory-export.v1",
            "records": self.list_records(),
            "proposals": self.list_proposals(),
            "promotions": self.promotions(),
            "matches": self.list_matches(),
            "jobs": self.list_extraction_jobs(),
            "active": self.active_pointer(),
            "audit_integrity": self.verify_audit_integrity(),
        }

    @staticmethod
    def _listing(conn: sqlite3.Connection) -> dict[str, Any]:
        from ..reporting.json_stream import streaming_array

        return {
            "records": streaming_array(
                json.loads(raw)
                for (raw,) in conn.execute(
                    "SELECT record_json FROM review_records ORDER BY created_at DESC, rowid DESC"
                )
            ),
            "proposals": streaming_array(
                json.loads(raw)
                for (raw,) in conn.execute(
                    "SELECT pattern_json FROM pattern_proposals ORDER BY updated_at DESC, pattern_id"
                )
            ),
            "jobs": streaming_array(ReviewMemoryStore._extraction_jobs(conn)),
        }

    def write_listing(self, stream: TextIO) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("BEGIN")
            json.dump(self._listing(conn), stream, ensure_ascii=False, indent=2)
            stream.write("\n")

    def write_export(self, output: Path) -> None:
        """Export all tables from one read transaction, keeping only current rows in memory."""
        from ..reporting.json_io import write_json_atomic
        from ..reporting.json_stream import streaming_array, streaming_object

        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("BEGIN")
            listing = self._listing(conn)
            receipts = conn.execute(
                "SELECT pattern_id, destination, receipt_json FROM knowledge_promotions "
                "ORDER BY pattern_id, destination"
            )
            payload = {
                "schema_version": "zscope.review-memory-export.v1",
                "records": listing["records"],
                "proposals": listing["proposals"],
                "promotions": streaming_object(
                    (pattern, {dest: json.loads(raw) for _, dest, raw in group})
                    for pattern, group in groupby(receipts, key=lambda row: row[0])
                ),
                "matches": streaming_array(
                    json.loads(raw)
                    for (raw,) in conn.execute(
                        "SELECT match_json FROM pattern_matches ORDER BY created_at, rowid"
                    )
                ),
                "jobs": listing["jobs"],
                "active": self.active_pointer(),
                "audit_integrity": self.verify_audit_integrity(),
            }
            write_json_atomic(output, payload)

    def set_proposal_status(
        self, pattern_id: str, status: str, *, publish: bool = True
    ) -> Dict[str, Any]:
        proposal = self.get_proposal(pattern_id)
        if proposal is None:
            raise KeyError(pattern_id)
        proposal = dict(proposal, status=status, updated_at=utc_now())
        return self.save_proposal(proposal, publish=publish)

    def save_match(self, match: Dict[str, Any]) -> Dict[str, Any]:
        validate_pattern_match(match)
        saved = dict(match, created_at=match.get("created_at") or utc_now())
        identity_json = json.dumps(saved["issue_identity"], ensure_ascii=False, sort_keys=True)
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    "INSERT OR REPLACE INTO pattern_matches VALUES (?, ?, ?, ?, ?)",
                    (
                        saved["pattern_id"],
                        saved["scan_id"],
                        identity_json,
                        json.dumps(saved, ensure_ascii=False),
                        saved["created_at"],
                    ),
                )
        replay_path = self._checked(self.replays_dir / f"{saved['scan_id']}.jsonl")
        with replay_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(saved, ensure_ascii=False, sort_keys=True) + "\n")
        self.append_audit(
            "pattern_match_recorded",
            {"pattern_id": saved["pattern_id"], "scan_id": saved["scan_id"]},
        )
        return saved

    def list_matches(
        self, *, scan_id: Optional[str] = None, pattern_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        clauses, args = [], []
        if scan_id:
            clauses.append("scan_id = ?")
            args.append(scan_id)
        if pattern_id:
            clauses.append("pattern_id = ?")
            args.append(pattern_id)
        query = "SELECT match_json FROM pattern_matches"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at, rowid"
        with sqlite3.connect(self.db_path) as conn:
            return [json.loads(row[0]) for row in conn.execute(query, args)]

    def create_extraction_job(self, review_ids: List[str]) -> Dict[str, Any]:
        with sqlite3.connect(self.db_path) as conn:
            return self._create_extraction_job(conn, review_ids)

    def _create_extraction_job(
        self, conn: sqlite3.Connection, review_ids: List[str]
    ) -> Dict[str, Any]:
        job_id = hashlib.sha256(
            json.dumps({"reviews": review_ids, "at": utc_now()}, sort_keys=True).encode("utf-8")
        ).hexdigest()[:24]
        now = utc_now()
        job = {
            "schema_version": "zscope.review-memory-operation.v1",
            "operation": "extraction_job",
            "job_id": f"job_{job_id}",
            "status": "pending",
            "review_ids": list(review_ids),
            "attempts": 0,
            "error": "",
            "created_at": now,
            "updated_at": now,
        }
        conn.execute(
            "INSERT INTO extraction_jobs VALUES (?, ?, ?, ?, ?, ?, ?)",
            (job["job_id"], job["status"], json.dumps(job["review_ids"]), 0, "", now, now),
        )
        self.append_audit("extraction_job_created", {"job_id": job["job_id"], "review_count": len(review_ids)})
        return job

    def update_extraction_job(self, job: Dict[str, Any], *, status: str, error: str = "") -> Dict[str, Any]:
        updated = dict(job, status=status, error=error, attempts=int(job.get("attempts", 0)) + (1 if status == "running" else 0), updated_at=utc_now())
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "UPDATE extraction_jobs SET status=?, attempts=?, error=?, updated_at=? WHERE job_id=?",
                (updated["status"], updated["attempts"], updated["error"], updated["updated_at"], updated["job_id"]),
            )
        self.append_audit("extraction_job_updated", {"job_id": updated["job_id"], "status": status, "error": error})
        return updated

    def claim_extraction_job(self) -> Dict[str, Any] | None:
        """Atomically claim one pending job."""
        now = utc_now()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT job_id, status, review_ids_json, attempts, error, created_at, updated_at "
                "FROM extraction_jobs WHERE status = 'pending' ORDER BY created_at LIMIT 1"
            ).fetchone()
            if row is None:
                conn.commit()
                return None
            job_id = row[0]
            conn.execute(
                "UPDATE extraction_jobs SET status='running', attempts=attempts+1, updated_at=? WHERE job_id=?",
                (now, job_id),
            )
            conn.commit()
        job = {
            "schema_version": "zscope.review-memory-operation.v1",
            "operation": "extraction_job", "job_id": row[0], "status": "running",
            "review_ids": json.loads(row[2]), "attempts": int(row[3]) + 1,
            "error": row[4], "created_at": row[5], "updated_at": now,
        }
        self.append_audit("extraction_job_claimed", {"job_id": job_id})
        return job

    def recover_extraction_jobs(self) -> int:
        """Return jobs left running by a stopped worker to the queue."""
        with sqlite3.connect(self.db_path) as conn:
            result = conn.execute(
                "UPDATE extraction_jobs SET status='pending', updated_at=? WHERE status='running'",
                (utc_now(),),
            )
        return int(result.rowcount)

    def list_extraction_jobs(self) -> List[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            return list(self._extraction_jobs(conn))

    @staticmethod
    def _extraction_jobs(conn: sqlite3.Connection) -> Iterable[dict[str, Any]]:
        for row in conn.execute(
            "SELECT job_id, status, review_ids_json, attempts, error, created_at, updated_at "
            "FROM extraction_jobs ORDER BY created_at DESC"
        ):
            yield {
                "schema_version": "zscope.review-memory-operation.v1",
                "operation": "extraction_job",
                "job_id": row[0],
                "status": row[1],
                "review_ids": json.loads(row[2]),
                "attempts": row[3],
                "error": row[4],
                "created_at": row[5],
                "updated_at": row[6],
            }

    def mark_source_drift(self, current_fingerprints: set[str]) -> List[str]:
        stale: List[str] = []
        for proposal in self.list_proposals():
            fingerprints = {str(item) for item in proposal.get("source_fingerprints", []) if item}
            if fingerprints and not fingerprints.intersection(current_fingerprints):
                if proposal.get("status") == "advisory":
                    self.set_proposal_status(
                        str(proposal["pattern_id"]), "stale", publish=False
                    )
                    self.append_audit("proposal_staled", {"pattern_id": proposal["pattern_id"]})
                    stale.append(str(proposal["pattern_id"]))
        if stale:
            self._publish_active()
        return stale
