"""Automatic, idempotent migration from legacy ``.zscope*`` dirs into ``.zscope/``.

Runs safely when opening a project for write operations. Skips silently when
another process holds the project activity lock or when running read-only.
Never deletes conflicting user data: colliding entries stay in place and are
logged for manual inspection.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .layout import (
    DEFAULT_SEMANTICS_DIR_REL,
    DEFAULT_SNAPSHOTS_REL,
    LEGACY_PROJECT_DIRS,
    bc_cache_dir,
    compile_commands_dir,
    ensure_project_state_dir,
    env_file,
    jobs_dir,
    joern_cache_dir,
    knowledge_dir,
    link_targets_dir,
    project_state_dir,
    read_project_meta,
    semantics_dir,
    snapshots_dir,
    svf_cache_dir,
    write_project_meta,
    acceptance_dir,
    conversations_dir,
    interface_scans_dir,
)

logger = logging.getLogger(__name__)


def _sqlite_row_count(db_path: Path, tables: Sequence[str]) -> Optional[int]:
    if not db_path.is_file():
        return None
    try:
        with closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
            existing = {
                str(row[0])
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            total = 0
            for table in tables:
                if table in existing:
                    row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
                    total += int(row[0]) if row else 0
            return total
    except sqlite3.Error:
        return None


def _checkpoint_sqlite(db_path: Path) -> None:
    if not db_path.is_file():
        return
    try:
        with closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        pass


def _remove_sqlite_bundle(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        Path(str(db_path) + suffix).unlink(missing_ok=True)


def _prepare_db_dir_migration(
    source: Path, destination: Path, db_name: str, tables: Sequence[str]
) -> bool:
    """Resolve empty-DB shadowing before merging a SQLite-backed directory.

    Returns False when both source and destination hold real rows so callers
    keep the source directory and its sibling artifacts intact instead of
    splitting them across two databases.
    """
    src_db = source / db_name
    dst_db = destination / db_name
    if not src_db.is_file() or not dst_db.is_file():
        if src_db.is_file():
            _checkpoint_sqlite(src_db)
        return True
    src_rows = _sqlite_row_count(src_db, tables)
    dst_rows = _sqlite_row_count(dst_db, tables)
    if dst_rows == 0 and (src_rows is None or src_rows > 0):
        _checkpoint_sqlite(src_db)
        _remove_sqlite_bundle(dst_db)
        return True
    if src_rows == 0:
        return True
    logger.warning(
        "Skipping migration of %s because both source (%s rows) and destination (%s rows) %s contain data.",
        source,
        src_rows,
        dst_rows,
        db_name,
    )
    return False


def _replace_prefix_in_json(raw: Any, old_prefix: str, new_prefix: str) -> Any:
    if isinstance(raw, str):
        if raw.startswith(old_prefix):
            return new_prefix + raw[len(old_prefix) :]
        return raw
    if isinstance(raw, list):
        return [_replace_prefix_in_json(item, old_prefix, new_prefix) for item in raw]
    if isinstance(raw, dict):
        return {k: _replace_prefix_in_json(v, old_prefix, new_prefix) for k, v in raw.items()}
    return raw


def _rewrite_jobs_db_paths(root: Path) -> None:
    """Rewrite legacy ``<root>/.zscope_jobs/`` paths persisted inside ``jobs.db``."""
    db_path = jobs_dir(root) / "jobs.db"
    if not db_path.is_file():
        return
    old_prefix = str((root / ".zscope_jobs").resolve()).rstrip("/") + "/"
    new_prefix = str(jobs_dir(root).resolve()).rstrip("/") + "/"
    if old_prefix == new_prefix:
        return
    try:
        with closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
            tables = {
                str(row[0])
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            changed = False
            conn.execute("BEGIN")
            if "jobs" in tables:
                rows = conn.execute(
                    "SELECT job_id, run_dir, report_json, artifacts_json FROM jobs"
                ).fetchall()
                for job_id, run_dir, report_raw, artifacts_raw in rows:
                    new_run_dir = (
                        new_prefix + run_dir[len(old_prefix) :]
                        if isinstance(run_dir, str) and run_dir.startswith(old_prefix)
                        else run_dir
                    )
                    new_report_raw = report_raw
                    if isinstance(report_raw, str) and old_prefix in report_raw:
                        try:
                            parsed = json.loads(report_raw)
                            rewritten = _replace_prefix_in_json(parsed, old_prefix, new_prefix)
                            new_report_raw = json.dumps(rewritten, sort_keys=True)
                        except ValueError:
                            pass
                    new_artifacts_raw = artifacts_raw
                    if isinstance(artifacts_raw, str) and old_prefix in artifacts_raw:
                        try:
                            parsed = json.loads(artifacts_raw)
                            rewritten = _replace_prefix_in_json(parsed, old_prefix, new_prefix)
                            new_artifacts_raw = json.dumps(rewritten, sort_keys=True)
                        except ValueError:
                            pass
                    if (
                        new_run_dir != run_dir
                        or new_report_raw != report_raw
                        or new_artifacts_raw != artifacts_raw
                    ):
                        conn.execute(
                            "UPDATE jobs SET run_dir = ?, report_json = ?, artifacts_json = ? "
                            "WHERE job_id = ?",
                            (new_run_dir, new_report_raw, new_artifacts_raw, job_id),
                        )
                        changed = True
            if "attempts" in tables:
                cur = conn.execute(
                    "UPDATE attempts SET report_path = ? || substr(report_path, ?) "
                    "WHERE report_path LIKE ? || '%'",
                    (new_prefix, len(old_prefix) + 1, old_prefix),
                )
                changed = changed or bool(cur.rowcount)
            if "bound_event_receipts" in tables:
                cur = conn.execute(
                    "UPDATE bound_event_receipts SET run_dir = ? || substr(run_dir, ?) "
                    "WHERE run_dir LIKE ? || '%'",
                    (new_prefix, len(old_prefix) + 1, old_prefix),
                )
                changed = changed or bool(cur.rowcount)
            if changed:
                conn.commit()
            else:
                conn.rollback()
    except sqlite3.Error as exc:
        logger.debug("Skipping jobs.db path rewrite under %s: %s", root, exc)


def _move_or_merge(source: Path, destination: Path, moved: List[str]) -> None:
    if not source.exists() or source.is_symlink():
        return
    if not destination.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(source), str(destination))
        moved.append(f"{source.name} -> {destination}")
        return
    if not source.is_dir() or not destination.is_dir():
        return
    for child in sorted(source.iterdir()):
        target = destination / child.name
        if target.exists():
            if child.is_dir() and target.is_dir() and not child.is_symlink():
                _move_or_merge(child, target, moved)
            continue
        shutil.move(str(child), str(target))
        moved.append(f"{child} -> {target}")
    try:
        if not any(source.iterdir()):
            source.rmdir()
    except OSError:
        pass


def _migrate_legacy_env(project_root: Path, config_path: Optional[Path], moved: List[str]) -> None:
    if config_path is None:
        return
    target = env_file(project_root)
    if target.exists():
        return
    from ..config.project_env import legacy_env_path

    old = legacy_env_path(config_path)
    if not old.is_file():
        return
    try:
        data = old.read_bytes()
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        moved.append(f"{old} -> {target}")
    except OSError as exc:
        logger.debug("Skipping legacy env migration from %s: %s", old, exc)


def _has_legacy_entries(project_root: Path, compile_commands_path: Optional[Path]) -> bool:
    for name in LEGACY_PROJECT_DIRS:
        if (project_root / name).exists():
            return True
    for child in project_root.glob(".zscope_svf*"):
        if child.is_dir() and not child.is_symlink():
            return True
    if compile_commands_path is not None:
        legacy_db_dir = Path(compile_commands_path).resolve().parent / ".zscope-compile-commands"
        if legacy_db_dir.exists():
            return True
    return False


def _try_acquire_migration_lock(project_root: Path) -> Optional[int]:
    """Acquire a non-blocking lock without disturbing active scans or tasks."""
    if sys.platform != "linux":
        return -1
    import fcntl

    lock_dir = semantics_dir(project_root)
    legacy_lock = project_root / ".zscope_snapshots" / "semantics" / "activity.lock"
    check_path = legacy_lock if legacy_lock.exists() else lock_dir / "activity.lock"
    check_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(check_path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        os.close(fd)
        return None


def _release_migration_lock(fd: int) -> None:
    if fd < 0:
        return
    try:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _rewrite_semantics_evidence_refs(project_root: Path, semantics_yaml: Optional[Path]) -> None:
    """Update legacy ``.zscope_snapshots/semantics/`` evidence_ref prefixes in-place."""
    candidates: List[Path] = []
    if semantics_yaml is not None and semantics_yaml.is_file():
        candidates.append(semantics_yaml)
    else:
        default_yaml = project_root / "zscope.semantics.yaml"
        if default_yaml.is_file():
            candidates.append(default_yaml)
    old_prefix = f"{DEFAULT_SNAPSHOTS_REL}/semantics/"
    legacy_prefix = ".zscope_snapshots/semantics/"
    new_prefix = f"{DEFAULT_SEMANTICS_DIR_REL}/"
    for path in candidates:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if legacy_prefix not in text and old_prefix not in text:
            continue
        updated = text.replace(legacy_prefix, new_prefix).replace(old_prefix, new_prefix)
        if updated != text:
            tmp = path.with_name(f".{path.name}.migrate.tmp")
            try:
                tmp.write_text(updated, encoding="utf-8", newline="\n")
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)


def migrate_legacy_layout(
    project_root: Path,
    *,
    config_path: Optional[Path] = None,
    compile_commands_path: Optional[Path] = None,
    semantics_yaml: Optional[Path] = None,
) -> Dict[str, object]:
    """Migrate any legacy ``.zscope*`` dirs under ``project_root`` into ``.zscope/``.

    Returns a summary dict with ``migrated`` (bool), ``moved`` (list[str]), and
    ``skipped_reason`` (str). Safe to call repeatedly.
    """
    root = Path(project_root).resolve()
    if not root.is_dir():
        return {"migrated": False, "moved": [], "skipped_reason": "project_root_missing"}
    # Fast exit when nothing legacy exists and env file is already handled.
    has_legacy = _has_legacy_entries(root, compile_commands_path)
    if not has_legacy:
        if config_path is not None and not env_file(root).exists():
            moved_env: List[str] = []
            _migrate_legacy_env(root, config_path, moved_env)
            if moved_env:
                logger.info("已自动将旧版项目模型凭据迁移到 .zscope/env。")
                return {"migrated": True, "moved": moved_env, "skipped_reason": ""}
        return {"migrated": False, "moved": [], "skipped_reason": ""}

    lock_fd = _try_acquire_migration_lock(root)
    if lock_fd is None:
        return {"migrated": False, "moved": [], "skipped_reason": "project_busy"}
    moved: List[str] = []
    try:
        ensure_project_state_dir(root)
        # 1. Semantics MUST move before snapshots so it lands in .zscope/semantics/.
        _move_or_merge(root / ".zscope_snapshots" / "semantics", semantics_dir(root), moved)
        # 2. Core directories (resolve SQLite empty-DB shadowing before moving).
        db_backed = {
            ".zscope_snapshots": ("snapshots.db", ("snapshots", "validation_cache", "user_config")),
            ".zscope_jobs": ("jobs.db", ("jobs", "attempts", "events", "requests")),
            ".zscope_knowledge": ("code_knowledge.db", ("translation_units", "functions", "compilation_instances")),
        }
        mappings: List[Tuple[Path, Path]] = [
            (root / ".zscope_snapshots", snapshots_dir(root)),
            (root / ".zscope_knowledge", knowledge_dir(root)),
            (root / ".zscope_jobs", jobs_dir(root)),
            (root / ".zscope_acceptance", acceptance_dir(root)),
            (root / ".zscope_conversations", conversations_dir(root)),
            (root / ".zscope_interface_scans", interface_scans_dir(root)),
            (root / ".zscope-link-targets", link_targets_dir(root)),
            (root / ".zscope_bc", bc_cache_dir(root)),
            (root / ".zscope_svf_cache", svf_cache_dir(root, "saber")),
            (root / ".zscope_joern", joern_cache_dir(root)),
        ]
        for source, destination in mappings:
            db_spec = db_backed.get(source.name)
            if db_spec is not None and not _prepare_db_dir_migration(
                source, destination, db_spec[0], db_spec[1]
            ):
                continue
            _move_or_merge(source, destination, moved)
        _rewrite_jobs_db_paths(root)
        # 3. Dynamic .zscope_svf<group_suffix> directories.
        for child in sorted(root.glob(".zscope_svf*")):
            if not child.is_dir() or child.is_symlink():
                continue
            suffix = child.name.removeprefix(".zscope_svf")
            target_name = "default" if not suffix else f"group{suffix}"
            _move_or_merge(child, svf_cache_dir(root, target_name), moved)
        # 4. Compile commands managed dirs (at DB dir and/or project root).
        if compile_commands_path is not None:
            resolved_db = Path(compile_commands_path).resolve()
            dest = compile_commands_dir(resolved_db, root)
            _move_or_merge(resolved_db.parent / ".zscope-compile-commands", dest, moved)
            _move_or_merge(root / ".zscope-compile-commands", dest, moved)
        elif (root / ".zscope-compile-commands").exists():
            _move_or_merge(
                root / ".zscope-compile-commands",
                project_state_dir(root) / "compile-commands" / "legacy",
                moved,
            )
        # 5. Legacy per-user env file -> .zscope/env.
        _migrate_legacy_env(root, config_path, moved)
        # 6. Keep semantics evidence_ref consistent.
        _rewrite_semantics_evidence_refs(root, semantics_yaml)
        if moved:
            meta = read_project_meta(root)
            history = list(meta.get("migrated_from_legacy") or [])
            history.append({"count": len(moved)})
            write_project_meta(root, {"migrated_from_legacy": history[-10:]})
            logger.info(
                "已自动将旧版 .zscope* 目录整理到 .zscope/（共迁移 %d 项）。",
                len(moved),
            )
        return {"migrated": bool(moved), "moved": moved, "skipped_reason": ""}
    finally:
        _release_migration_lock(lock_fd)
