"""Beginner-friendly export/import of Z-SCOPE project state (``.zscope.tar.gz``).

Packing bundles ``zscope.yaml``, configured project semantics YAML, and the
reusable contents of ``.zscope/`` while skipping rebuildable bloat unless
requested. SQLite databases are snapshotted via the SQLite Online Backup API so
committed WAL rows are never lost. Default archives are written under
``.zscope/exports/`` so exporting never alters project source fingerprints.
Credentials (``.zscope/env``) are included by default so copying between
trusted hosts just works, and can be omitted via ``include_secrets=False``.

Unpacking extracts into a same-filesystem staging directory, validates archive
safety (rejecting absolute paths, ``..``, symlinks, hardlinks, and device
nodes) and verifies every file checksum BEFORE replacing any existing file in
the destination directory, rolling back on publish error.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import stat
import tarfile
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from .layout import (
    ensure_project_state_dir,
    meta_file,
    project_state_dir,
    read_project_meta,
    record_project_origin,
)
from .layout_migrate import migrate_legacy_layout

PACK_MANIFEST = ".zscope-pack-manifest.json"
PACK_SCHEMA = "zscope.project-pack.v1"

# Skip volatile locks, temporary files, and huge rebuildable caches by default.
_SKIP_SUFFIXES = (".lock", ".tmp", "-wal", "-shm", "-journal")
_SKIP_NAMES = frozenset({"activity.lock"})
_CACHE_DIRS = frozenset({"bc", "svf", "joern", "stat"})
_SQLITE_MAGIC = b"SQLite format 3\x00"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_regular_file(path: Path) -> bool:
    try:
        st = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _is_sqlite_database(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(len(_SQLITE_MAGIC)) == _SQLITE_MAGIC
    except OSError:
        return False


def _snapshot_sqlite_database(source: Path, destination: Path) -> Path:
    """Create a self-contained SQLite backup including all committed WAL pages."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    with (
        closing(sqlite3.connect(str(source), timeout=30.0)) as src_conn,
        closing(sqlite3.connect(str(destination))) as dst_conn,
    ):
        src_conn.backup(dst_conn)
        dst_conn.commit()
    return destination


def _configured_semantics_file(cfg: Path, root: Path) -> Tuple[Optional[Path], List[str]]:
    """Read ``project.semantics_file`` from YAML without requiring live env secrets."""
    warnings: List[str] = []
    try:
        parsed = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None, warnings
    if not isinstance(parsed, dict):
        return None, warnings
    project = parsed.get("project")
    if not isinstance(project, dict):
        return None, warnings
    raw_sem = project.get("semantics_file")
    if not isinstance(raw_sem, str) or not raw_sem.strip():
        return None, warnings
    candidate = Path(raw_sem.strip())
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve()
    except OSError:
        return None, warnings
    if not resolved.is_file():
        return None, warnings
    try:
        resolved.relative_to(root)
    except ValueError:
        warnings.append(
            f"配置的语义文件位于工程目录外，无法随项目包导出：{raw_sem.strip()}"
        )
        return None, warnings
    if not _is_regular_file(resolved):
        return None, warnings
    return resolved, warnings


def _should_skip(rel_posix: str, *, include_secrets: bool, include_cache: bool) -> bool:
    parts = rel_posix.split("/")
    name = parts[-1]
    if name in _SKIP_NAMES or any(name.endswith(sfx) for sfx in _SKIP_SUFFIXES):
        return True
    if len(parts) >= 2 and parts[0] == ".zscope" and parts[1] == "exports":
        return True
    if not include_secrets and rel_posix == ".zscope/env":
        return True
    if not include_cache and len(parts) >= 3 and parts[0] == ".zscope" and parts[1] == "cache":
        if parts[2] in _CACHE_DIRS:
            return True
    return False


def _validate_member(member: tarfile.TarInfo) -> str:
    if member.issym() or member.islnk() or member.isdev() or member.isfifo():
        raise ValueError(f"压缩包包含不安全的链接或特殊文件：{member.name}")
    name = member.name.replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    if not name or name.startswith("/") or name.startswith("..") or "/../" in f"/{name}/":
        raise ValueError(f"压缩包包含非法路径：{member.name}")
    return name


def pack_project(
    config_path: Path,
    output_path: Optional[Path] = None,
    *,
    include_secrets: bool = True,
    include_cache: bool = False,
) -> Dict[str, Any]:
    """Export ``zscope.yaml``, semantics YAML, and ``.zscope/`` into one archive."""
    cfg = Path(config_path).resolve()
    if not cfg.is_file():
        raise FileNotFoundError(f"未找到配置文件：{cfg}")
    root = cfg.parent
    configured_sem, warnings = _configured_semantics_file(cfg, root)
    migrate_legacy_layout(root, config_path=cfg, semantics_yaml=configured_sem)
    ensure_project_state_dir(root)
    record_project_origin(root)
    if output_path is None:
        output_path = project_state_dir(root) / "exports" / f"{root.name}.zscope.tar.gz"
    else:
        output_path = Path(output_path).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    files: List[Tuple[Path, str]] = [(cfg, cfg.name)]
    seen_rel = {cfg.name}
    if configured_sem is not None:
        sem_rel = configured_sem.relative_to(root).as_posix()
        if sem_rel not in seen_rel:
            files.append((configured_sem, sem_rel))
            seen_rel.add(sem_rel)
    default_sem = root / "zscope.semantics.yaml"
    if _is_regular_file(default_sem) and default_sem.name not in seen_rel:
        files.append((default_sem, default_sem.name))
        seen_rel.add(default_sem.name)
    state = project_state_dir(root)
    if state.is_dir():
        for dirpath, dirnames, filenames in os.walk(state, followlinks=False):
            dirnames.sort()
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                if not _is_regular_file(full):
                    continue
                if full.resolve() == output_path:
                    continue
                rel = full.relative_to(root).as_posix()
                if rel in seen_rel:
                    continue
                if _should_skip(rel, include_secrets=include_secrets, include_cache=include_cache):
                    continue
                files.append((full, rel))
                seen_rel.add(rel)
    manifest_files: Dict[str, str] = {}
    has_secrets = False
    tmp = output_path.with_name(f".{output_path.name}.{os.getpid()}.tmp")
    with tempfile.TemporaryDirectory(prefix=".zscope-pack-db-") as db_stage_raw:
        db_stage = Path(db_stage_raw)
        try:
            with tarfile.open(tmp, "w:gz") as archive:
                for idx, (full, rel) in enumerate(files):
                    if rel == ".zscope/env":
                        has_secrets = True
                    source_path = full
                    if _is_sqlite_database(full):
                        source_path = _snapshot_sqlite_database(full, db_stage / f"{idx}.sqlite")
                    manifest_files[rel] = _sha256_file(source_path)
                    info = archive.gettarinfo(str(source_path), arcname=rel)
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    with source_path.open("rb") as handle:
                        archive.addfile(info, handle)
                manifest = {
                    "schema": PACK_SCHEMA,
                    "config_name": cfg.name,
                    "origin_root": str(root),
                    "has_secrets": has_secrets,
                    "includes_cache": include_cache,
                    "file_count": len(manifest_files),
                    "files": manifest_files,
                }
                raw_manifest = (
                    json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
                ).encode("utf-8")
                m_info = tarfile.TarInfo(name=PACK_MANIFEST)
                m_info.size = len(raw_manifest)
                m_info.mode = 0o644
                archive.addfile(m_info, io.BytesIO(raw_manifest))
            os.replace(tmp, output_path)
        finally:
            tmp.unlink(missing_ok=True)
    return {
        "archive": str(output_path),
        "size_bytes": output_path.stat().st_size,
        "file_count": len(manifest_files),
        "has_secrets": has_secrets,
        "includes_cache": include_cache,
        "warnings": warnings,
    }


def unpack_project(archive_path: Path, destination: Path) -> Dict[str, Any]:
    """Safely extract a project pack into ``destination`` and verify checksums atomically."""
    arc = Path(archive_path).resolve()
    if not arc.is_file():
        raise FileNotFoundError(f"未找到项目包：{arc}")
    dest = Path(destination).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    extracted: List[str] = []
    staged_dirs: List[str] = []
    manifest: Optional[Dict[str, Any]] = None
    staging = Path(tempfile.mkdtemp(prefix=f".zscope-unpack-{os.getpid()}-", dir=dest))
    backup = Path(tempfile.mkdtemp(prefix=f".zscope-backup-{os.getpid()}-", dir=dest))
    try:
        # Phase 1: Extract and verify entirely inside the staging directory.
        with tarfile.open(arc, "r:gz") as archive:
            members = archive.getmembers()
            for member in members:
                rel = _validate_member(member)
                if member.isdir():
                    target_dir = (staging / rel).resolve()
                    try:
                        target_dir.relative_to(staging)
                    except ValueError as exc:
                        raise ValueError(f"压缩包路径越界：{rel}") from exc
                    target_dir.mkdir(parents=True, exist_ok=True)
                    staged_dirs.append(rel)
                    continue
                if not member.isfile():
                    continue
                stream = archive.extractfile(member)
                if stream is None:
                    continue
                data = stream.read()
                if rel == PACK_MANIFEST:
                    parsed = json.loads(data.decode("utf-8"))
                    if not isinstance(parsed, dict) or parsed.get("schema") != PACK_SCHEMA:
                        raise ValueError("不支持的项目包格式")
                    manifest = parsed
                    continue
                staged_file = (staging / rel).resolve()
                try:
                    staged_file.relative_to(staging)
                except ValueError as exc:
                    raise ValueError(f"压缩包路径越界：{rel}") from exc
                # Also validate final destination path before writing anywhere.
                final_target = (dest / rel).resolve()
                try:
                    final_target.relative_to(dest)
                except ValueError as exc:
                    raise ValueError(f"压缩包路径越界：{rel}") from exc
                staged_file.parent.mkdir(parents=True, exist_ok=True)
                mode = 0o600 if rel == ".zscope/env" else 0o644
                fd = os.open(str(staged_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
                with os.fdopen(fd, "wb") as out:
                    out.write(data)
                extracted.append(rel)
        if manifest is not None:
            expected = manifest.get("files") or {}
            for rel, expected_sha in expected.items():
                staged_path = (staging / str(rel)).resolve()
                try:
                    staged_path.relative_to(staging)
                except ValueError as exc:
                    raise ValueError(f"项目包清单包含非法路径：{rel}") from exc
                if not staged_path.is_file():
                    raise ValueError(f"项目包校验失败：缺少文件 {rel}")
                if _sha256_file(staged_path) != str(expected_sha):
                    raise ValueError(f"项目包校验失败：文件摘要不匹配 {rel}")
        # Phase 2: Publish verified staged files into destination with rollback.
        replaced: List[Tuple[Path, Optional[Path]]] = []
        try:
            for rel_dir in staged_dirs:
                (dest / rel_dir).mkdir(parents=True, exist_ok=True)
            for rel in extracted:
                src = staging / rel
                dst = dest / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                saved_old: Optional[Path] = None
                if dst.exists() or dst.is_symlink():
                    saved_old = backup / rel
                    saved_old.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(dst, saved_old)
                os.replace(src, dst)
                replaced.append((dst, saved_old))
        except BaseException:
            for dst, saved_old in reversed(replaced):
                try:
                    if saved_old is not None and saved_old.exists():
                        os.replace(saved_old, dst)
                    else:
                        dst.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        shutil.rmtree(backup, ignore_errors=True)
    ensure_project_state_dir(dest)
    config_name = str((manifest or {}).get("config_name") or "zscope.yaml")
    config_path = dest / config_name
    has_env = (dest / ".zscope" / "env").is_file()
    messages: List[str] = [f"已导入 {len(extracted)} 个文件到 {dest}。"]
    if not has_env:
        messages.append("提示：该包未包含 API 密钥，启动扫描前请在 Web 设置页填入或设置环境变量。")
    if meta_file(dest).is_file():
        old_origin = str(read_project_meta(dest).get("origin_root") or "")
        if old_origin and old_origin != str(dest):
            messages.append("已检测到项目目录变化，首次运行时会自动适配编译数据库并复用未变更内容。")
    return {
        "destination": str(dest),
        "config_path": str(config_path),
        "extracted_count": len(extracted),
        "has_secrets": has_env,
        "messages": messages,
    }
