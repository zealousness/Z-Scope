"""
User configuration store for Z-SCOPE.
Manages external function descriptions, paired functions, function pointer targets,
function design intent, false positives, and config warnings.
"""

from contextlib import closing, contextmanager
from functools import partial
import json
import logging
import sqlite3
import threading
from types import SimpleNamespace
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, cast

from ..common.issue_identity import (
    baseline_storage_key,
    ensure_source_context_fingerprint,
    issue_build_context_id,
    same_build_context,
    source_context_fingerprints_compatible,
    stable_issue_fingerprint,
)
from .user_config_workbook import UserConfigWorkbook
from .project_semantics import ProjectSemanticsStore

logger = logging.getLogger(__name__)
_SQLITE_PRAGMA_LOCK = threading.Lock()


class UserConfigStore:
    """Project-semantics facade with SQLite state for scan metadata.

    XLSX is retained only as a legacy/migration backend.  Public v3 execution
    passes ``zscope.semantics.yaml`` and all interface reads then come from the
    reviewed YAML authority.
    """

    def __init__(self, user_config_path: Path, *, project_root: Path | None = None):
        self._project_root = project_root
        raw_path = self._project_path(Path(user_config_path))
        self.project_semantics: ProjectSemanticsStore | None = None
        self.workbook: Any
        if raw_path.suffix.lower() in {".yaml", ".yml"}:
            if raw_path.exists() and not raw_path.is_file():
                raise ValueError("project semantics path must be a YAML file")
            from ..common.layout import resolve_existing_or_new

            self.project_semantics = ProjectSemanticsStore(raw_path)
            self.db_dir = self._project_path(
                resolve_existing_or_new(raw_path.parent, ".zscope/snapshots", ".zscope_snapshots")
            )
            self.workbook = SimpleNamespace(path=raw_path)
            self.db_dir.mkdir(parents=True, exist_ok=True)
            self.db_path = self.db_dir / "user_config.state.db"
            self._init_db()
            return
        if raw_path.suffix.lower() == ".xlsx":
            if raw_path.exists() and raw_path.is_dir():
                raise ValueError("user_config path must be an .xlsx workbook or a directory.")
            self.db_dir = raw_path.parent
            workbook_path = raw_path
        else:
            if raw_path.suffix and not raw_path.exists():
                raise ValueError("user_config path must be an .xlsx workbook or a directory.")
            if raw_path.exists() and raw_path.is_file():
                raise ValueError("user_config path must be an .xlsx workbook or a directory.")
            self.db_dir = raw_path
            workbook_path = self.db_dir / "user_config.xlsx"
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.workbook = UserConfigWorkbook(workbook_path)
        self.db_path = workbook_path.with_suffix(".state.db")
        self._init_db()

    def _project_path(self, path: Path) -> Path:
        if self._project_root is None:
            return path
        from ..wiki.store.revision_store import resolve_project_state_root

        return resolve_project_state_root(self._project_root, path.relative_to(self._project_root))

    def _connect(self) -> sqlite3.Connection:
        self._project_path(self.db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            try:
                with _SQLITE_PRAGMA_LOCK:
                    conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.OperationalError as exc:
                logger.debug("Unable to enable WAL for user config state DB %s: %s", self.db_path, exc)
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS config_warnings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    warning_type TEXT NOT NULL,
                    context TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS finding_suppressions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    func_name TEXT NOT NULL DEFAULT '',
                    location TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT '',
                    scope TEXT NOT NULL DEFAULT '',
                    rule TEXT NOT NULL DEFAULT '',
                    reason TEXT DEFAULT '',
                    note TEXT DEFAULT '',
                    expires_at DATETIME DEFAULT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(func_name, location, category)
                );

                CREATE TABLE IF NOT EXISTS finding_baselines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dedup_key TEXT NOT NULL UNIQUE,
                    stable_fingerprint TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'accepted',
                    issue_json TEXT NOT NULL DEFAULT '{}',
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
            """)
            self._ensure_column(
                conn, "finding_baselines", "stable_fingerprint", "TEXT NOT NULL DEFAULT ''"
            )
            from .protocol_feedback import initialize

            initialize(conn)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_finding_baselines_stable_fingerprint "
                "ON finding_baselines(stable_fingerprint)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_finding_baselines_stable_updated "
                "ON finding_baselines(stable_fingerprint, updated_at DESC, id DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_finding_baselines_status_updated "
                "ON finding_baselines(status, updated_at DESC, id DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_config_warnings_created "
                "ON config_warnings(created_at DESC)"
            )
            conn.commit()
        finally:
            conn.close()

    # ── Business Premise Feedback ──

    def get_protocol_answers(self, keys: List[str]) -> Dict[str, Dict[str, Any]]:
        from .protocol_feedback import latest

        conn = self._connect()
        try:
            return cast(Dict[str, Dict[str, Any]], latest(conn, keys))
        finally:
            conn.close()

    def protocol_answer_revisions(self, keys: List[str]) -> Dict[str, int]:
        rows = self.get_protocol_answers(keys)
        return {key: int(rows.get(key, {}).get("revision", 0)) for key in keys}

    def save_protocol_answers(self, updates: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        from .protocol_feedback import save

        conn = self._connect()
        try:
            return cast(Dict[str, Dict[str, Any]], save(conn, updates))
        finally:
            conn.close()

    # ── External Functions ──

    def upsert_external_function(
        self,
        func_name: str,
        description: str,
        library: str = "",
        memory_behavior: Optional[Dict] = None,
        concurrency_behavior: Optional[Dict] = None,
        return_semantics: str = "",
    ) -> None:
        if self.project_semantics is not None:
            raise ValueError("edit zscope.semantics.yaml or use primitive discovery")
        self.workbook.upsert_external_function(
            func_name,
            description,
            library=library,
            memory_behavior=memory_behavior,
            concurrency_behavior=concurrency_behavior,
            return_semantics=return_semantics,
        )

    def get_external_function(self, func_name: str) -> Optional[Dict[str, Any]]:
        for item in self.list_external_functions():
            if item.get("func_name") == func_name:
                return item
        return None

    def list_external_functions(self) -> List[Dict[str, Any]]:
        if self.project_semantics is not None:
            return self.project_semantics.list_external_functions()
        return cast(List[Dict[str, Any]], self.workbook.list_external_functions())

    def delete_external_function(self, func_name: str) -> None:
        if self.project_semantics is not None:
            raise ValueError("edit zscope.semantics.yaml directly")
        self.workbook.delete_external_function(func_name)

    # ── Paired Functions ──

    def upsert_paired_function(
        self, category: str, acquire_func: str, release_func: str, description: str = ""
    ) -> None:
        if self.project_semantics is not None:
            raise ValueError("edit interface pairs in zscope.semantics.yaml directly")
        self.workbook.upsert_paired_function(category, acquire_func, release_func, description)

    def list_paired_functions(self, category: Optional[str] = None) -> List[Dict[str, Any]]:
        if self.project_semantics is not None:
            return self.project_semantics.list_paired_functions(category)
        return cast(List[Dict[str, Any]], self.workbook.list_paired_functions(category))

    def delete_paired_function(self, id: int) -> None:
        if self.project_semantics is not None:
            raise ValueError("edit interface pairs in zscope.semantics.yaml directly")
        self.workbook.delete_paired_function(id)

    # ── Function Pointer Targets ──

    def upsert_pointer_target(
        self, pointer_location: str, scope: str, target_functions: List[str], context: str = ""
    ) -> None:
        if self.project_semantics is not None:
            raise ValueError("edit function_pointer_bindings in zscope.semantics.yaml directly")
        self.workbook.upsert_pointer_target(pointer_location, scope, target_functions, context)

    def get_pointer_targets(
        self, pointer_location: Optional[str] = None, context: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        if self.project_semantics is not None:
            return self.project_semantics.get_pointer_targets(pointer_location, context)
        rows = self.workbook.list_pointer_targets()
        if pointer_location:
            rows = [row for row in rows if row.get("pointer_location") == pointer_location]
        if context:
            rows = [row for row in rows if row.get("context") == context]
        return cast(List[Dict[str, Any]], rows)

    def delete_pointer_target(self, id: int) -> None:
        if self.project_semantics is not None:
            raise ValueError("edit function_pointer_bindings in zscope.semantics.yaml directly")
        self.workbook.delete_pointer_target(id)

    # ── Function Intent ──

    def list_dispatchers(self) -> List[Dict[str, Any]]:
        if self.project_semantics is not None:
            return self.project_semantics.list_dispatchers()
        return cast(List[Dict[str, Any]], self.workbook.list_dispatchers())

    def list_module_lifecycle(self) -> List[Dict[str, Any]]:
        if self.project_semantics is not None:
            return []
        return cast(List[Dict[str, Any]], self.workbook.list_module_lifecycle())

    def upsert_function_intent(
        self,
        func_name: str,
        file_path: str = "",
        caller_constraints: Optional[Dict] = None,
        concurrency_group: str = "",
        concurrent_with: Optional[List[str]] = None,
        notes: str = "",
    ) -> None:
        if self.project_semantics is not None:
            raise ValueError("function intents belong to LLM Wiki, not project semantics")
        self.workbook.upsert_function_intent(
            func_name,
            file_path=file_path,
            caller_constraints=caller_constraints,
            concurrency_group=concurrency_group,
            concurrent_with=concurrent_with,
            notes=notes,
        )

    def get_function_intent(
        self, func_name: str, file_path: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        if self.project_semantics is not None:
            return None
        return cast(
            Optional[Dict[str, Any]],
            self.workbook.get_function_intent(func_name, file_path),
        )

    def list_function_intents(self) -> List[Dict[str, Any]]:
        if self.project_semantics is not None:
            return []
        return cast(List[Dict[str, Any]], self.workbook.list_function_intents())

    def delete_function_intent(self, func_name: str, file_path: str = "") -> None:
        if self.project_semantics is not None:
            raise ValueError("function intents belong to LLM Wiki, not project semantics")
        self.workbook.delete_function_intent(func_name, file_path)

    # ── Config Warnings ──

    def add_config_warning(self, warning_type: str, context: str, message: str) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """INSERT INTO config_warnings (warning_type, context, message)
                   VALUES (?, ?, ?)""",
                (warning_type, context, message),
            )
            conn.commit()
        finally:
            conn.close()

    def list_config_warnings(self) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM config_warnings ORDER BY created_at DESC").fetchall()
            return [self._row_to_dict(r) for r in rows]
        finally:
            conn.close()

    def clear_config_warnings(self) -> None:
        conn = self._connect()
        try:
            conn.execute("DELETE FROM config_warnings")
            conn.commit()
        finally:
            conn.close()

    # False-positive suppressions and baselines

    def add_false_positive_suppression(
        self,
        func_name: str = "",
        location: str = "",
        category: str = "",
        reason: str = "",
        scope: str = "",
        rule: str = "",
        note: str = "",
        expires_at: str = "",
    ) -> None:
        """Persist a false-positive suppression.

        Empty fields act as wildcards during lookup, so callers can suppress by
        exact location, whole function/category, or category-only.
        """
        conn = self._connect()
        try:
            conn.execute(
                """INSERT OR REPLACE INTO finding_suppressions
                   (func_name, location, category, scope, rule, reason, note, expires_at, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''), CURRENT_TIMESTAMP)""",
                (
                    self._normalize_key(func_name),
                    self._normalize_key(location),
                    self._normalize_key(category),
                    self._normalize_key(scope),
                    self._normalize_key(rule),
                    reason,
                    note,
                    expires_at,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def is_false_positive(self, func_name: str, location: str, category: str) -> bool:
        """Return whether a finding is marked as a false positive."""
        func = self._normalize_key(func_name)
        loc = self._normalize_key(location)
        cat = self._normalize_key(category)
        conn = self._connect()
        try:
            rows = conn.execute(
                """SELECT func_name, location, category FROM finding_suppressions
                   WHERE (func_name = '' OR func_name = ?)
                     AND (location = '' OR location = ?)
                     AND (category = '' OR category = ?)
                     AND (expires_at IS NULL OR expires_at = '' OR expires_at > CURRENT_TIMESTAMP)""",
                (func, loc, cat),
            ).fetchall()
            return bool(rows)
        finally:
            conn.close()

    def upsert_finding_baseline(
        self, dedup_key: str, status: str, issue: Optional[Dict[str, Any]] = None
    ) -> None:
        with self.baseline_writer() as write:
            write(dedup_key, status, issue)

    @contextmanager
    def baseline_writer(
        self,
    ) -> Iterator[Callable[[str, str, Optional[Dict[str, Any]]], None]]:
        """Reuse a connection for imports, without holding a lock between reviews."""
        with closing(self._connect()) as conn:
            yield partial(self._write_baseline, conn)

    def _write_baseline(
        self,
        conn: sqlite3.Connection,
        dedup_key: str,
        status: str,
        issue: Optional[Dict[str, Any]],
    ) -> None:
        issue_payload = dict(issue or {})
        fingerprint = stable_issue_fingerprint(issue_payload)
        if fingerprint:
            issue_payload.setdefault("stable_fingerprint", fingerprint)
        ensure_source_context_fingerprint(issue_payload)
        original = self._normalize_key(dedup_key)
        key = baseline_storage_key(issue_payload, original)
        payload = json.dumps(issue_payload, ensure_ascii=False)
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            if key != original or not issue_build_context_id(issue_payload):
                # Older clients could save a named build under the bare key.
                # Move only that legacy row, in the same transaction as the
                # new write. Never replace another build's review.
                old = conn.execute(
                    "SELECT id, issue_json FROM finding_baselines WHERE dedup_key = ?",
                    (original,),
                ).fetchone()
                if old:
                    previous = self._parse_json_value(old["issue_json"], {})
                    if isinstance(previous, dict):
                        scoped = baseline_storage_key(previous, original)
                        if scoped != original:
                            conn.execute(
                                "UPDATE OR IGNORE finding_baselines SET dedup_key=? WHERE id=?",
                                (scoped, old["id"]),
                            )
            conn.execute(
                """INSERT OR REPLACE INTO finding_baselines
                   (dedup_key, stable_fingerprint, status, issue_json, updated_at)
                   VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)""",
                (key, fingerprint, status, payload),
            )

    def list_false_positive_baselines(
        self, *, limit: int | None = None, offset: int = 0
    ) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            return [
                self._row_to_dict(row)
                for row in conn.execute(
                    "SELECT * FROM finding_baselines WHERE status IN ('false_positive','suppressed') "
                    "ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?",
                    (-1 if limit is None else limit, offset),
                )
            ]
        finally:
            conn.close()

    def get_finding_baseline(self, dedup_key: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM finding_baselines WHERE dedup_key = ?",
                (self._normalize_key(dedup_key),),
            ).fetchone()
            return self._row_to_dict(row) if row else None
        finally:
            conn.close()

    def get_baseline_for_edit(self, dedup_key: str, build: str) -> Optional[Dict[str, Any]]:
        """Resolve a dashboard key, including links saved before build scoping."""
        original = self._normalize_key(dedup_key)
        scoped = baseline_storage_key({"build_context_id": build}, original)
        with closing(self._connect()) as conn:
            for key in dict.fromkeys((scoped, original)):
                row = conn.execute(
                    "SELECT * FROM finding_baselines WHERE dedup_key = ?", (key,)
                ).fetchone()
                if row:
                    return self._row_to_dict(row)
            # Keep a stale build distinct from a missing record without
            # loading the other builds' payloads or matching wildcard keys.
            prefix = original + "|build="
            if conn.execute(
                "SELECT 1 FROM finding_baselines WHERE dedup_key >= ? AND dedup_key < ? "
                "AND length(dedup_key) = ? LIMIT 1",
                (prefix, prefix + "g", len(prefix) + 64),
            ).fetchone():
                raise ValueError("基线构建身份已变化")
        return None

    def get_finding_baseline_for_issue(
        self,
        issue: Dict[str, Any],
        dedup_key: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Find a build-bound baseline and identify code drift."""
        def classify(row: Dict[str, Any], strategy: str) -> Optional[Dict[str, Any]]:
            previous = self._parse_json_value(str(row.get("issue_json") or ""), {})
            if not isinstance(previous, dict) or not same_build_context(issue, previous):
                return None
            def dependency_hashes(item: Dict[str, Any]) -> Any:
                return item.get("dependency_code_hash") or sorted(
                    str(value) for value in (item.get("decision_fact_slice") or {}).get("dependency_code_hashes", [])
                )
            drift = (not source_context_fingerprints_compatible(issue, previous)
                     or dependency_hashes(issue) != dependency_hashes(previous))
            if drift and row.get("status") not in {"false_positive", "suppressed"}:
                return None
            return dict(row, match_strategy=strategy, drift_detected=drift, baseline_id=row.get("id"),
                        user_rebuttal=str(previous.get("user_rebuttal") or ""))

        exact_key = dedup_key or str((issue or {}).get("dedup_key") or "")
        conn = self._connect()
        try:
            if exact_key:
                original = self._normalize_key(exact_key)
                for key in dict.fromkeys((baseline_storage_key(issue, original), original)):
                    row = conn.execute(
                        "SELECT * FROM finding_baselines WHERE dedup_key = ?",
                        (key,),
                    ).fetchone()
                    if row is not None and (matched := classify(self._row_to_dict(row), "dedup_key")):
                        return matched

            fingerprint = stable_issue_fingerprint(issue or {})
            if not fingerprint:
                return None

            rows = conn.execute(
                """SELECT * FROM finding_baselines
                   WHERE stable_fingerprint = ?
                   ORDER BY updated_at DESC, id DESC
                   """,
                (fingerprint,),
            ).fetchall()
            for row in rows:
                if matched := classify(self._row_to_dict(row), "stable_fingerprint"):
                    return matched

            rows = conn.execute("""SELECT * FROM finding_baselines
                   WHERE stable_fingerprint = ''
                   ORDER BY updated_at DESC, id DESC""").fetchall()
            for old_row in rows:
                old_issue = self._parse_json_value(old_row["issue_json"], {})
                old_fingerprint = stable_issue_fingerprint(old_issue)
                if (
                    old_fingerprint
                    and old_fingerprint == fingerprint
                    and (matched := classify(self._row_to_dict(old_row), "backfilled_stable_fingerprint"))
                ):
                    conn.execute(
                        "UPDATE finding_baselines SET stable_fingerprint = ? WHERE id = ?",
                        (fingerprint, old_row["id"]),
                    )
                    conn.commit()
                    matched["stable_fingerprint"] = fingerprint
                    return matched
            return None
        finally:
            conn.close()

    def clear_false_positive_baseline(self, issue: Dict[str, Any]) -> bool:
        exact = self._normalize_key(str(issue.get("dedup_key") or ""))
        scoped = baseline_storage_key(issue, exact)
        fingerprint = stable_issue_fingerprint(issue)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT id, dedup_key, stable_fingerprint, issue_json FROM finding_baselines "
                "WHERE status IN ('false_positive', 'suppressed') "
                "AND (dedup_key IN (?, ?) OR stable_fingerprint=? OR stable_fingerprint='')",
                (scoped, exact, fingerprint),
            ).fetchall()
            matches: List[int] = []
            for row in rows:
                previous = self._parse_json_value(row["issue_json"], {})
                if not isinstance(previous, dict) or not same_build_context(issue, previous):
                    continue
                old_fingerprint = row["stable_fingerprint"] or stable_issue_fingerprint(previous)
                if not (
                    (exact and row["dedup_key"] in (scoped, exact))
                    or (fingerprint and old_fingerprint == fingerprint)
                ):
                    continue
                matches.append(row["id"])
                if not issue_build_context_id(issue) and previous.get("location") and previous.get("function"):
                    category = previous.get("defect_class") or previous.get("subcategory") or previous.get("category") or ""
                    conn.execute(
                        "DELETE FROM finding_suppressions WHERE func_name=? AND location=? AND category=? AND scope='finding'",
                        tuple(self._normalize_key(str(value)) for value in (previous["function"], previous["location"], category)),
                    )
            conn.executemany("DELETE FROM finding_baselines WHERE id=?", [(key,) for key in matches])
            return bool(matches)

    # ── Context Injection Helpers ──

    def get_paired_functions_context(self) -> str:
        """Format paired functions as context string for agent prompts."""
        pairs = self.list_paired_functions()
        if not pairs:
            return ""
        lines = ["[用户配置的配对函数]"]
        by_cat: Dict[str, list] = {}
        for p in pairs:
            by_cat.setdefault(p["category"], []).append(p)
        for cat, items in by_cat.items():
            lines.append(f"  类别: {cat}")
            for it in items:
                lines.append(
                    f"    {it['acquire_func']} <-> {it['release_func']}"
                    + (f"  ({it['description']})" if it.get("description") else "")
                )
        return "\n".join(lines)

    def get_pointer_targets_context(self) -> str:
        """Format user-provided function pointer targets as context string."""
        targets = self.get_pointer_targets()
        if not targets:
            return ""
        lines = ["[用户配置的函数指针指向]"]
        for target in targets:
            funcs = target.get("target_functions", "[]")
            if isinstance(funcs, str):
                try:
                    funcs = json.loads(funcs)
                except json.JSONDecodeError:
                    funcs = [funcs]
            lines.append(
                f"  {target['pointer_location']} -> {', '.join(funcs)}"
                + (f"  (scope: {target['scope']})" if target.get("scope") else "")
                + (f"  ({target['context']})" if target.get("context") else "")
            )
        return "\n".join(lines)

    def get_function_intent_context(self, func_name: str, file_path: Optional[str] = None) -> str:
        """Format function intent as context string for agent prompts."""
        intent = self.get_function_intent(func_name, file_path)
        if not intent:
            return ""
        lines = [f"[函数设计意图: {func_name}]"]
        if intent.get("intents"):
            lines.append(f"  用户补充: {intent['intents']}")
            return "\n".join(lines)
        constraints = intent.get("caller_constraints", "{}")
        if isinstance(constraints, str):
            constraints = self._parse_json_value(constraints, {})
        if constraints:
            lines.append(f"  调用者约束: {json.dumps(constraints, ensure_ascii=False)}")
        if intent.get("concurrency_group"):
            lines.append(f"  并发组: {intent['concurrency_group']}")
        concurrent = intent.get("concurrent_with", "[]")
        if isinstance(concurrent, str):
            concurrent = self._parse_json_value(concurrent, [])
        if concurrent:
            lines.append(f"  与以下组存在并发: {', '.join(concurrent)}")
        if intent.get("notes"):
            lines.append(f"  备注: {intent['notes']}")
        return "\n".join(lines)

    # ── Helper ──

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        return dict(row)

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    @staticmethod
    def _normalize_key(value: str) -> str:
        return str(value or "").replace("\\", "/").strip().lower()

    @staticmethod
    def _parse_json_value(value: str, default: Any) -> Any:
        if not value:
            return default
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return default
