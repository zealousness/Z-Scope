"""Input fingerprinting for scan jobs.

Every attempt binds the real inputs it ran against: the saved config bytes,
the effective scan depth, declared build/entry inputs and a streamed source
manifest.  Resume recomputes the fingerprint; any change revokes the previous
attempt's binding and is recorded with the components that changed.

The manifest hashes ``(path, size, mtime_ns)`` tuples — content changes that
preserve size and mtime are not detected, which is the documented limit of
mtime-based invalidation (same trade-off as existing index caches).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat as stat_module
from pathlib import Path
from typing import AbstractSet, Any, Dict, List, Mapping, Optional

from .models import JobError

_HASH_CHUNK = 1024 * 1024
_DISCOVERED_ENTRY_FUNCTIONS_FILENAME = "entry_functions_list.json"
# Product report artifacts are outputs, not source inputs. In particular a
# first-window report must not invalidate the next window's input identity.
_GENERATED_REPORTS = frozenset(
    f"{stem}{suffix}"
    for stem in ("report", "zscope_batch_report", "zscope_report")
    for suffix in (".json", ".md", ".timings.json")
)
_GENERATED_TASK_REPORT = re.compile(
    r"(report|zscope_batch_report)_([A-Za-z0-9][A-Za-z0-9._-]{0,119})"
)
from ...common.layout import IGNORED_PROJECT_DIRS

_SKIPPED_DIRS = IGNORED_PROJECT_DIRS | frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
    }
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_HASH_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _portable_path(path: Path, project_root: Path) -> str:
    from ...common.portable import normalize_bundle_path

    bundled = normalize_bundle_path(path)
    if bundled.startswith("bundle:"):
        return bundled
    try:
        return path.resolve().relative_to(project_root.resolve()).as_posix()
    except (OSError, ValueError):
        return str(path).replace("\\", "/")


def _file_component(
    path: Optional[Path], *, project_root: Optional[Path] = None
) -> Optional[Dict[str, Any]]:
    if path is None:
        return None
    label = _portable_path(path, project_root) if project_root is not None else str(path)
    try:
        if not path.exists():
            return {"path": label, "exists": False}
    except OSError:
        return {"path": label, "exists": False}
    component: Dict[str, Any] = {
        "path": label,
        "exists": True,
    }
    if path.is_file():
        try:
            component["size"] = path.stat().st_size
            component["sha256"] = _sha256_file(path)
        except OSError:
            component["sha256"] = None
    return component


def _database_component(
    path: Optional[Path], *, project_root: Optional[Path] = None
) -> Optional[Dict[str, Any]]:
    component = _file_component(path, project_root=project_root)
    if path is None or not component or not component.get("sha256"):
        return component
    from ...retrieval.compile_commands_prepare import (
        LEGACY_MANAGED_DIRECTORY,
        managed_dir_for,
    )

    managed = managed_dir_for(path, project_root)
    marker = managed / "effective" / (component["sha256"] + ".json")
    if not marker.is_file():
        legacy = path.resolve().parent / LEGACY_MANAGED_DIRECTORY
        legacy_marker = legacy / "effective" / (component["sha256"] + ".json")
        if legacy_marker.is_file():
            managed, marker = legacy, legacy_marker
    if marker.is_file():
        record = json.loads(marker.read_bytes())
        original = record["original_digest"]
        backup = managed / "original" / (original + ".json")
        if backup.is_file() and _sha256_file(backup) == original:
            orig_size = (record.get("original_stat") or {}).get("size", component.get("size"))
            return {**component, "size": orig_size, "sha256": original}
    return component


def _report_has_task_slug(path: Path, slug: str) -> bool:
    """Recognize root task metadata in either format emitted by the report writer.

    Shared storage puts the root map last, so only its suffix needs reading.
    Legacy reports are scanned in bounded chunks using their two-space root
    indentation. Evidence strings escape newlines and cannot impersonate a key.
    """
    with path.open("rb") as stream:
        header = stream.read(256)
        if header.startswith(b'{"storage_schema":"zscope.shared-json.v1",'):
            root = re.search(rb'"root":\["ref","([0-9a-f]{64})"\]', header)
            if root is None:
                return False
            marker = b'"' + root[1] + b'":'
            end = stream.seek(0, os.SEEK_END)
            tail = b""
            chunk_size = 8192
            # A large evidence object is before this map and is never decoded.
            while end:
                start = max(0, end - chunk_size)
                stream.seek(start)
                tail = stream.read(end - start) + tail
                position = tail.find(marker)
                if position >= 0:
                    node, _ = json.JSONDecoder().raw_decode(
                        tail[position + len(marker):].decode("utf-8")
                    )
                    from ...reporting.shared_objects import node_digest

                    if node_digest(node) != root[1].decode("ascii") or node[0] != "map":
                        return False
                    value = dict(node[1]).get("task_slug")
                    return value in (["value", slug], ["ref", node_digest(["value", slug])])
                end = start
                chunk_size *= 2
            return False
        if not header.startswith(b"{\n"):
            return False
        pattern = re.compile(
            rb'\n  "task_slug": "' + re.escape(slug.encode("ascii")) + rb'"[,\n]'
        )
        if pattern.search(header):
            return True
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, size - 64 * 1024))
        if pattern.search(stream.read(64 * 1024)):
            return True
        stream.seek(0)
        overlap = b""
        while chunk := stream.read(64 * 1024):
            text = overlap + chunk
            if pattern.search(text):
                return True
            # A root task line is shorter than this, including the longest slug.
            overlap = text[-256:]
        return False


def _generated_task_report(path: Path, verified: Dict[Path, bool]) -> bool:
    # The task name alone is insufficient evidence that a project file is an output.
    for suffix in (".timings.json", ".json", ".md"):
        if not path.name.endswith(suffix):
            continue
        stem = path.name.removesuffix(suffix)
        match = _GENERATED_TASK_REPORT.fullmatch(stem)
        if match is None:
            continue
        if path.is_symlink():
            return False
        json_path = path.with_name(stem + ".json")
        if json_path not in verified:
            if json_path.is_symlink() or not json_path.is_file():
                verified[json_path] = False
                continue
            try:
                verified[json_path] = _report_has_task_slug(json_path, match[2])
            except (OSError, ValueError, TypeError, KeyError, IndexError):
                verified[json_path] = False
        if verified[json_path]:
            return True
    return False


def _source_manifest(
    source_root: Path,
    database: Optional[Dict[str, Any]] = None,
    *,
    skip_root_files: AbstractSet[str] = frozenset(),
) -> Dict[str, Any]:
    from ...retrieval.portable_identity import LocalContentHashCache

    digest = hashlib.sha256()
    entries = 0
    errors: List[str] = []
    verified_task_reports: Dict[Path, bool] = {}
    db_rel = str(database.get("path") or "") if database else ""
    try:
        with LocalContentHashCache(source_root) as sha_cache:
            for dirpath, dirnames, filenames in os.walk(source_root, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d not in _SKIPPED_DIRS)
                directory = Path(dirpath)
                for name in sorted(filenames):
                    full = directory / name
                    if directory == source_root and (
                        name in _GENERATED_REPORTS
                        or (name in skip_root_files and not full.is_symlink())
                        or _generated_task_report(full, verified_task_reports)
                    ):
                        continue
                    try:
                        stat = full.stat()
                    except OSError:
                        continue
                    if not stat_module.S_ISREG(stat.st_mode):
                        continue
                    try:
                        rel = full.relative_to(source_root).as_posix()
                    except ValueError:
                        rel = str(full)
                    if db_rel and rel == db_rel and database and database.get("sha256"):
                        size = database.get("size", stat.st_size)
                        file_sha = str(database["sha256"])
                    else:
                        size = stat.st_size
                        file_sha = sha_cache.digest(full, rel, stat) or "unreadable"
                    digest.update(f"{rel}\0{size}\0{file_sha}\n".encode("utf-8", "replace"))
                    entries += 1
    except OSError as exc:  # pragma: no cover - defensive
        errors.append(str(exc))
    return {
        "root": ".",
        "entries": entries,
        # Preserve input revisions for projects whose previous manifest was complete.
        "capped": False,
        "sha256": digest.hexdigest(),
        "errors": errors,
    }


def _tool_components(tool_paths: List[Path]) -> Dict[str, Any]:
    from ...common.portable import normalize_bundle_path

    tools: Dict[str, Any] = {}
    for path in tool_paths:
        key = normalize_bundle_path(path)
        try:
            stat = path.stat()
        except OSError:
            tools[key] = {"exists": False}
            continue
        entry: Dict[str, Any] = {
            "exists": True,
            "is_dir": path.is_dir(),
        }
        if path.is_file():
            entry["size"] = stat.st_size
            try:
                entry["sha256"] = _sha256_file(path)
            except OSError:
                entry["sha256"] = None
        tools[key] = entry
    return tools


def compute_input_fingerprint(
    config_path: Path,
    *,
    scan_depth: Optional[str],
) -> Dict[str, Any]:
    """Compute the fingerprint over the saved config and resolved inputs."""

    from ...config.config import ConfigLoader

    config_file = Path(config_path)
    if not config_file.is_file():
        raise JobError(
            "config_unavailable",
            f"saved config does not exist: {config_file}",
            status_code=503,
        )
    try:
        config_sha = _sha256_file(config_file)
    except OSError as exc:
        raise JobError(
            "config_unavailable",
            f"saved config is not readable: {config_file}: {exc}",
            status_code=503,
        ) from exc
    try:
        config = ConfigLoader.load(str(config_file), scan_depth=scan_depth, read_only=True)
    except JobError:
        raise
    except Exception as exc:
        raise JobError(
            "config_unavailable",
            f"saved config failed to load: {type(exc).__name__}: {exc}",
            status_code=503,
        ) from exc

    project = config.project
    project_root = Path(project.project_root)
    source_root = project_root

    compile_commands = getattr(project, "compile_commands_path", None)
    entry_list_path: Optional[Path] = None
    entry_functions_list = getattr(project, "entry_functions_list", None)
    if isinstance(entry_functions_list, Path):
        entry_list_path = entry_functions_list
    elif isinstance(entry_functions_list, str) and entry_functions_list.strip():
        candidate = Path(entry_functions_list)
        entry_list_path = candidate if candidate.is_absolute() else project_root / candidate
    user_config_file = getattr(project, "user_config_file", None)

    tool_paths: List[Path] = []
    tools = getattr(config.indexing, "tools", None)
    for attr in ("clangd", "clang_indexer", "gclang", "get_bc", "llvm_link", "svf_bin_dir"):
        value = getattr(tools, attr, None) if tools is not None else None
        if isinstance(value, str) and value.strip():
            tool_paths.append(Path(value))
    java_tools = getattr(config.indexing, "java", None)
    joern = getattr(java_tools, "joern", None) if java_tools is not None else None
    joern_command = getattr(joern, "command", None) if joern is not None else None
    if isinstance(joern_command, str) and joern_command.strip():
        tool_paths.append(Path(joern_command.split()[0]))

    entry_discovery_enabled = bool(
        getattr(getattr(project, "entry_discovery", None), "enabled", False)
    )
    skip_root: set[str] = set()
    if entry_list_path is None and entry_discovery_enabled:
        skip_root.add(_DISCOVERED_ENTRY_FUNCTIONS_FILENAME)
    resolved_config = config_file.resolve()
    if resolved_config.parent == source_root.resolve():
        # ``config_file.sha256`` already tracks the saved config bytes in
        # ``input_revision``; excluding it from ``source_manifest`` prevents
        # config-only edits (such as ``rules.disabled_ids`` or comments) from
        # masquerading as source changes inside ``validation_input_sha256``.
        skip_root.add(resolved_config.name)
    skip_root_files: AbstractSet[str] = frozenset(skip_root)
    database = _database_component(
        Path(compile_commands) if compile_commands else None, project_root=project_root
    )
    components: Dict[str, Any] = {
        "config_file": {
            "path": _portable_path(config_file, project_root),
            "sha256": config_sha,
        },
        "scan_depth": scan_depth or config.scan.depth,
        "project": {
            "root": ".",
            "project_id": getattr(project, "project_id", None) or project_root.name,
            "language": getattr(project, "language", None),
            "source_root": ".",
        },
        "compile_commands": database,
        "entry_functions_list": _file_component(entry_list_path, project_root=project_root),
        "project_semantics": _file_component(
            getattr(project, "semantics_file", None), project_root=project_root
        ),
        "user_config_file": _file_component(
            Path(user_config_file) if isinstance(user_config_file, (str, Path)) else None,
            project_root=project_root,
        ),
        "tools": _tool_components(tool_paths),
        "source_manifest": _source_manifest(
            source_root, database, skip_root_files=skip_root_files
        ),
    }
    canonical = json.dumps(components, sort_keys=True, ensure_ascii=False, default=str)
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "sha256": fingerprint,
        "components": components,
        "project_root": str(project_root),
        "project_id": components["project"]["project_id"],
        "config_sha256": config_sha,
    }


def validation_input_sha256(
    components: Mapping[str, Any], *, config: Any = None
) -> str:
    """Digest program/build inputs that invalidate Validator verdicts, ignoring raw config bytes.

    Pure rule selection (``rules.enabled_ids``/``rules.disabled_ids``), scheduling
    windows, comments and formatting mutate ``config_file.sha256`` (and therefore
    ``input_revision``) without altering unaffected obligations. Source files,
    compilation databases, tools, semantics, scan depth and semantic indexing
    options remain bound here.
    """

    payload: Dict[str, Any] = {
        key: value for key, value in components.items() if key != "config_file"
    }
    if config is not None:
        indexing = getattr(config, "indexing", None)
        if indexing is not None:
            payload["indexing_semantic"] = {
                name: getattr(indexing, name, None)
                for name in (
                    "backend",
                    "compile_flags",
                    "svf_scope",
                    "svf_fallback",
                    "svf_entry_depth",
                    "svf_max_selected_tus",
                    "svf_always_include",
                    "svf_symbol_closure",
                    "svf_groups_config",
                    "java_structure_frontend",
                    "java_signal_backends",
                    "lazy_bitcode",
                )
            }
        project = getattr(config, "project", None)
        if project is not None:
            payload["project_filters"] = {
                "include_paths": sorted(
                    str(value) for value in (getattr(project, "include_paths", None) or [])
                ),
                "exclude_paths": sorted(
                    str(value) for value in (getattr(project, "exclude_paths", None) or [])
                ),
            }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def diff_components(old: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    """Return the dotted names of fingerprint components that changed."""

    changed: List[str] = []

    def _compare(prefix: str, left: Any, right: Any) -> None:
        if isinstance(left, dict) and isinstance(right, dict):
            keys = set(left) | set(right)
            for key in sorted(keys):
                _compare(f"{prefix}.{key}" if prefix else key, left.get(key), right.get(key))
            return
        if left != right:
            changed.append(prefix)

    _compare("", old, new)
    return changed
