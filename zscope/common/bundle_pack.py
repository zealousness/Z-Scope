"""Beginner-friendly export/import of Z-SCOPE project state (``.zscope.tar.gz``).

Packing bundles ``zscope.yaml``, optional ``zscope.semantics.yaml``, and the
reusable contents of ``.zscope/`` while skipping rebuildable bloat unless
requested. Credentials (``.zscope/env``) are included by default so copying
between trusted hosts just works, and can be omitted via
``include_secrets=False``.

Unpacking validates archive safety (rejecting absolute paths, ``..``,
symlinks, hardlinks, and device nodes), restores files into the target
directory, ensures ``.zscope/.gitignore``, migrates any legacy directories,
and prepares a plain-Chinese readiness summary.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
from pathlib import Path
from typing import Any, Dict, List, Optional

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


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _should_skip(rel_posix: str, *, include_secrets: bool, include_cache: bool) -> bool:
    parts = rel_posix.split("/")
    name = parts[-1]
    if name in _SKIP_NAMES or any(name.endswith(sfx) for sfx in _SKIP_SUFFIXES):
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
    migrate_legacy_layout(root, config_path=cfg)
    ensure_project_state_dir(root)
    record_project_origin(root)
    if output_path is None:
        output_path = root / f"{root.name}.zscope.tar.gz"
    else:
        output_path = Path(output_path).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    files: List[tuple[Path, str]] = [(cfg, cfg.name)]
    default_sem = root / "zscope.semantics.yaml"
    if default_sem.is_file() and default_sem != cfg:
        files.append((default_sem, default_sem.name))
    state = project_state_dir(root)
    if state.is_dir():
        for dirpath, dirnames, filenames in os.walk(state, followlinks=False):
            dirnames.sort()
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                if full.is_symlink() or not full.is_file():
                    continue
                rel = full.relative_to(root).as_posix()
                if _should_skip(rel, include_secrets=include_secrets, include_cache=include_cache):
                    continue
                files.append((full, rel))
    manifest_files: Dict[str, str] = {}
    has_secrets = False
    tmp = output_path.with_name(f".{output_path.name}.{os.getpid()}.tmp")
    try:
        with tarfile.open(tmp, "w:gz") as archive:
            for full, rel in files:
                if rel == ".zscope/env":
                    has_secrets = True
                manifest_files[rel] = _sha256_file(full)
                info = archive.gettarinfo(str(full), arcname=rel)
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                with full.open("rb") as handle:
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
            raw_manifest = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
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
    }


def unpack_project(archive_path: Path, destination: Path) -> Dict[str, Any]:
    """Safely extract a project pack into ``destination`` and verify checksums."""
    arc = Path(archive_path).resolve()
    if not arc.is_file():
        raise FileNotFoundError(f"未找到项目包：{arc}")
    dest = Path(destination).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    extracted: List[str] = []
    manifest: Optional[Dict[str, Any]] = None
    with tarfile.open(arc, "r:gz") as archive:
        members = archive.getmembers()
        for member in members:
            rel = _validate_member(member)
            if member.isdir():
                (dest / rel).mkdir(parents=True, exist_ok=True)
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
            target = (dest / rel).resolve()
            try:
                target.relative_to(dest)
            except ValueError as exc:
                raise ValueError(f"压缩包路径越界：{rel}") from exc
            target.parent.mkdir(parents=True, exist_ok=True)
            mode = 0o600 if rel == ".zscope/env" else 0o644
            fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(fd, "wb") as out:
                out.write(data)
            extracted.append(rel)
    if manifest is not None:
        expected = manifest.get("files") or {}
        for rel, expected_sha in expected.items():
            file_path = dest / str(rel)
            if not file_path.is_file():
                raise ValueError(f"项目包校验失败：缺少文件 {rel}")
            if _sha256_file(file_path) != str(expected_sha):
                raise ValueError(f"项目包校验失败：文件摘要不匹配 {rel}")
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
