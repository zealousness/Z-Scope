"""Automatic, idempotent migration from legacy ``.zscope*`` dirs into ``.zscope/``.

Runs safely when opening a project for write operations. Skips silently when
another process holds the project activity lock or when running read-only.
Never deletes conflicting user data: colliding entries stay in place and are
logged for manual inspection.
"""

from __future__ import annotations

import logging
import os
import shutil
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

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
        # 2. Core directories.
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
            _move_or_merge(source, destination, moved)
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
