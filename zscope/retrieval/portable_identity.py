"""Portable content-bound identities and safe compile_commands relocation.

Runtime proof authority continues to use the local ``BuildContext`` and its
``build_context_id``. This module adds a deterministic companion identity
(``portable_build_context_id``) where paths inside the project root become
``<PROJECT_ROOT>/...`` and paths inside the portable bundle become
``bundle:...``. Macro values (``-D`` / ``-U``) are never rewritten; any TU
whose macro embeds the absolute project path is marked non-portable
(fail-closed).
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import posixpath
import shlex
import socket
import sqlite3
import stat as stat_module
import tempfile
from contextlib import closing
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from ..common.layout import (
    compile_commands_dir,
    stat_cache_dir,
)
from ..common.portable import bundle_root, normalize_bundle_path

PROJECT_ROOT_TOKEN = "<PROJECT_ROOT>"
PORTABLE_SCHEMA = "zscope.portable-build-context.v1"

_PATH_FLAGS_WITH_ARG = frozenset(
    {
        "-I",
        "-isystem",
        "-iquote",
        "-idirafter",
        "-iprefix",
        "-iwithprefix",
        "-iwithprefixbefore",
        "-include",
        "-imacros",
        "-isysroot",
        "--sysroot",
        "-o",
        "-MF",
        "-MT",
        "-MQ",
        "-MJ",
        "-B",
        "-L",
    }
)
_ATTACHED_PATH_PREFIXES = (
    "--sysroot=",
    "-isysroot=",
    "-I",
    "-isystem",
    "-iquote",
    "-idirafter",
    "-o",
    "-MF",
    "-MT",
    "-MQ",
    "-MJ",
    "-B",
    "-L",
)
_MACRO_FLAGS_WITH_ARG = frozenset({"-D", "-U"})


def _digest_json(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _host_id() -> str:
    boot = ""
    boot_path = Path("/proc/sys/kernel/random/boot_id")
    try:
        if boot_path.is_file():
            boot = boot_path.read_text(encoding="utf-8").strip()
    except OSError:
        boot = ""
    return f"{platform.system()}:{socket.gethostname()}:{boot}"


class LocalContentHashCache:
    """Host-local stat -> SHA-256 accelerator; never trusted across hosts."""

    def __init__(self, project_root: Path) -> None:
        self.project_root = Path(project_root)
        self.db_path = stat_cache_dir(self.project_root) / "content_sha.sqlite3"
        self.host_id = _host_id()
        self._conn: Optional[sqlite3.Connection] = None
        self._dirty = False

    def _open(self) -> Optional[sqlite3.Connection]:
        if self._conn is not None:
            return self._conn
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=5.0)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS file_sha (
                    host_id TEXT NOT NULL,
                    rel_path TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    dev INTEGER NOT NULL,
                    ino INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    PRIMARY KEY (host_id, rel_path)
                )
                """
            )
            self._conn = conn
            return conn
        except sqlite3.Error:
            return None

    def digest(self, path: Path, rel_path: str, stat_result: os.stat_result) -> Optional[str]:
        if not stat_module.S_ISREG(stat_result.st_mode):
            return None
        conn = self._open()
        key = (
            self.host_id,
            rel_path,
            int(stat_result.st_size),
            int(stat_result.st_mtime_ns),
            int(getattr(stat_result, "st_dev", 0)),
            int(getattr(stat_result, "st_ino", 0)),
        )
        if conn is not None:
            try:
                row = conn.execute(
                    "SELECT size, mtime_ns, dev, ino, sha256 FROM file_sha "
                    "WHERE host_id = ? AND rel_path = ?",
                    (key[0], key[1]),
                ).fetchone()
                if row and tuple(row[:4]) == key[2:]:
                    return str(row[4])
            except sqlite3.Error:
                pass
        try:
            sha = _file_sha256(path)
        except OSError:
            return None
        if conn is not None:
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO file_sha "
                    "(host_id, rel_path, size, mtime_ns, dev, ino, sha256) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (*key, sha),
                )
                self._dirty = True
            except sqlite3.Error:
                pass
        return sha

    def close(self) -> None:
        if self._conn is not None:
            try:
                if self._dirty:
                    self._conn.commit()
            except sqlite3.Error:
                pass
            finally:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None
                self._dirty = False

    def __enter__(self) -> "LocalContentHashCache":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def _lexical_posix(value: str) -> str:
    return posixpath.normpath(value.replace("\\", "/"))


def _inside_root_rel(raw_path: str, root: Path, *, check_symlink_escape: Optional[Path] = None) -> Optional[str]:
    """Return POSIX relative path when ``raw_path`` lies strictly under ``root``."""
    if not raw_path:
        return None
    normalized_raw = _lexical_posix(raw_path)
    root_posix = _lexical_posix(str(root))
    if not normalized_raw.startswith("/") or not root_posix.startswith("/"):
        return None
    try:
        rel = PurePosixPath(normalized_raw).relative_to(PurePosixPath(root_posix)).as_posix()
    except ValueError:
        return None
    if rel == ".." or rel.startswith("../"):
        return None
    if check_symlink_escape is not None:
        base_resolved = check_symlink_escape.resolve()
        candidate = base_resolved if rel == "." else base_resolved / rel
        if candidate.exists() or candidate.is_symlink():
            try:
                candidate.resolve().relative_to(base_resolved)
            except ValueError:
                return None
    return rel


def portable_path_token(raw_path: str | Path, project_root: Optional[Path] = None) -> str:
    """Normalize a path into ``bundle:<rel>``, ``<PROJECT_ROOT>/<rel>``, or POSIX path."""
    text = str(raw_path or "")
    if not text:
        return ""
    if text.startswith(("bundle:", PROJECT_ROOT_TOKEN)):
        return text
    bundled = normalize_bundle_path(text)
    if bundled.startswith("bundle:"):
        return bundled
    if project_root is not None:
        root = Path(project_root).resolve()
        try:
            resolved = Path(text).resolve()
            rel = resolved.relative_to(root).as_posix()
            return PROJECT_ROOT_TOKEN if rel == "." else f"{PROJECT_ROOT_TOKEN}/{rel}"
        except (OSError, ValueError):
            pass
    return text.replace("\\", "/")


def portable_executable_identity(identity: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize a tool identity dict so moving the portable bundle keeps it equal."""
    if not isinstance(identity, Mapping):
        return {}
    result: Dict[str, Any] = dict(identity)
    root = bundle_root()
    for key in ("path", "invocation_path"):
        if isinstance(result.get(key), str) and result[key]:
            result[key] = normalize_bundle_path(result[key])
    libs = identity.get("shared_libraries")
    if isinstance(libs, Mapping):
        normalized_libs: Dict[str, str] = {}
        for lib_path, sha in libs.items():
            lib_str = str(lib_path)
            if root is not None:
                bundled = normalize_bundle_path(lib_str)
                if bundled.startswith("bundle:"):
                    normalized_libs[bundled] = str(sha)
                    continue
            if lib_str.startswith("/"):
                normalized_libs[f"syslib:{Path(lib_str).name}"] = str(sha)
            else:
                normalized_libs[lib_str] = str(sha)
        result["shared_libraries"] = normalized_libs
    return result


def _normalize_arg_value(
    value: str, origin_root: Path, *, check_target_root: Optional[Path] = None
) -> Tuple[str, bool]:
    rel = _inside_root_rel(value, origin_root, check_symlink_escape=check_target_root)
    if rel is not None:
        return (PROJECT_ROOT_TOKEN if rel == "." else f"{PROJECT_ROOT_TOKEN}/{rel}"), True
    bundled = normalize_bundle_path(value)
    if bundled.startswith("bundle:"):
        return bundled, True
    return value, False


def _replace_root_value(
    value: str, origin_root: Path, target_root: Path
) -> Tuple[str, bool]:
    rel = _inside_root_rel(value, origin_root, check_symlink_escape=target_root)
    if rel is None:
        return value, False
    dest = target_root if rel == "." else target_root / rel
    return str(dest), True


def _is_macro_embedding_root(flag: str, value: str, root: Path) -> bool:
    if flag not in _MACRO_FLAGS_WITH_ARG:
        return False
    root_text = _lexical_posix(str(root)).rstrip("/")
    return bool(root_text and root_text in value.replace("\\", "/"))


def _split_attached_path(arg: str) -> Optional[Tuple[str, str]]:
    for prefix in _ATTACHED_PATH_PREFIXES:
        if arg.startswith(prefix) and len(arg) > len(prefix):
            return prefix, arg[len(prefix) :]
    return None


def _relocate_arguments(
    arguments: Sequence[str],
    origin_root: Path,
    target_root: Path,
    *,
    rsp_out_dir: Optional[Path],
    base_dir: Optional[Path] = None,
    seen_rsp: frozenset[str] = frozenset(),
) -> Tuple[List[str], int, List[str]]:
    """Relocate path arguments strictly inside ``origin_root``; never touch ``-D``/``-U``."""
    out: List[str] = []
    changed = 0
    non_portable: List[str] = []
    idx = 0
    while idx < len(arguments):
        arg = str(arguments[idx])
        if arg in _MACRO_FLAGS_WITH_ARG and idx + 1 < len(arguments):
            val = str(arguments[idx + 1])
            if _is_macro_embedding_root(arg, val, origin_root):
                non_portable.append("macro_embeds_origin_root")
            out.extend([arg, val])
            idx += 2
            continue
        if (arg.startswith("-D") or arg.startswith("-U")) and len(arg) > 2:
            if _is_macro_embedding_root(arg[:2], arg[2:], origin_root):
                non_portable.append("macro_embeds_origin_root")
            out.append(arg)
            idx += 1
            continue
        if arg.startswith("@") and len(arg) > 1:
            raw_rsp = arg[1:]
            new_rsp, did_change = _replace_root_value(raw_rsp, origin_root, target_root)
            is_relative_rsp = not Path(raw_rsp).is_absolute()
            rsp_path: Optional[Path] = None
            if did_change:
                rsp_path = Path(new_rsp)
            elif is_relative_rsp:
                candidate_base = base_dir if base_dir is not None else target_root
                try:
                    candidate_rsp = (candidate_base / raw_rsp).resolve()
                    candidate_rsp.relative_to(target_root.resolve())
                    rsp_path = candidate_rsp
                except (OSError, ValueError):
                    rsp_path = None
            if (
                rsp_path is not None
                and rsp_out_dir is not None
                and rsp_path.is_file()
            ):
                key = str(rsp_path.resolve())
                if key not in seen_rsp:
                    try:
                        tokens = shlex.split(rsp_path.read_text(encoding="utf-8"))
                        inner, inner_changed, inner_np = _relocate_arguments(
                            tokens,
                            origin_root,
                            target_root,
                            rsp_out_dir=rsp_out_dir,
                            base_dir=base_dir if base_dir is not None else rsp_path.parent,
                            seen_rsp=seen_rsp | {key},
                        )
                        non_portable.extend(inner_np)
                        if inner_changed:
                            rsp_out_dir.mkdir(parents=True, exist_ok=True)
                            payload = "\n".join(shlex.quote(tok) for tok in inner) + "\n"
                            rsp_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]
                            dest_rsp = rsp_out_dir / f"{rsp_hash}.rsp"
                            if not dest_rsp.exists():
                                dest_rsp.write_text(payload, encoding="utf-8", newline="\n")
                            out.append("@" + str(dest_rsp))
                            changed += 1 + inner_changed
                            idx += 1
                            continue
                    except (OSError, ValueError):
                        non_portable.append("response_file_unreadable")
            if did_change:
                changed += 1
            out.append("@" + new_rsp)
            idx += 1
            continue
        if arg in _PATH_FLAGS_WITH_ARG and idx + 1 < len(arguments):
            new_val, did_change = _replace_root_value(str(arguments[idx + 1]), origin_root, target_root)
            if did_change:
                changed += 1
            out.extend([arg, new_val])
            idx += 2
            continue
        attached = _split_attached_path(arg)
        if attached is not None:
            prefix, value = attached
            new_val, did_change = _replace_root_value(value, origin_root, target_root)
            if did_change:
                changed += 1
                out.append(prefix + new_val)
                idx += 1
                continue
        if arg.startswith("/"):
            new_val, did_change = _replace_root_value(arg, origin_root, target_root)
            if did_change:
                changed += 1
            out.append(new_val)
            idx += 1
            continue
        out.append(arg)
        idx += 1
    return out, changed, sorted(set(non_portable))


def _normalize_arguments_portable(
    arguments: Sequence[str], project_root: Path
) -> Tuple[List[str], bool]:
    """Normalize compiler args for ``portable_command_identity``; return ``(args, portable_ok)``."""
    out: List[str] = []
    portable_ok = True
    idx = 0
    resolved_root = project_root.resolve()
    while idx < len(arguments):
        arg = str(arguments[idx])
        if arg in _MACRO_FLAGS_WITH_ARG and idx + 1 < len(arguments):
            val = str(arguments[idx + 1])
            if _is_macro_embedding_root(arg, val, resolved_root):
                portable_ok = False
            out.extend([arg, val])
            idx += 2
            continue
        if (arg.startswith("-D") or arg.startswith("-U")) and len(arg) > 2:
            if _is_macro_embedding_root(arg[:2], arg[2:], resolved_root):
                portable_ok = False
            out.append(arg)
            idx += 1
            continue
        if arg.startswith("@") and len(arg) > 1:
            norm, _ = _normalize_arg_value(arg[1:], resolved_root, check_target_root=resolved_root)
            out.append("@" + norm)
            idx += 1
            continue
        if arg in _PATH_FLAGS_WITH_ARG and idx + 1 < len(arguments):
            norm, _ = _normalize_arg_value(
                str(arguments[idx + 1]), resolved_root, check_target_root=resolved_root
            )
            out.extend([arg, norm])
            idx += 2
            continue
        attached = _split_attached_path(arg)
        if attached is not None:
            prefix, value = attached
            norm, _ = _normalize_arg_value(value, resolved_root, check_target_root=resolved_root)
            out.append(prefix + norm)
            idx += 1
            continue
        if arg.startswith("/"):
            norm, _ = _normalize_arg_value(arg, resolved_root, check_target_root=resolved_root)
            out.append(norm)
            idx += 1
            continue
        out.append(arg)
        idx += 1
    return out, portable_ok


def portable_command_identity(
    command: Mapping[str, Any], project_root: Path
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Return ``(normalized_command_identity, '')`` or ``(None, reason)`` if non-portable."""
    root = Path(project_root).resolve()
    source = str(command.get("source") or "")
    directory = str(command.get("directory") or "")
    arguments = command.get("arguments")
    if not source or not isinstance(arguments, list):
        return None, "missing_command_fields"
    norm_args, ok = _normalize_arguments_portable(arguments, root)
    if not ok:
        return None, "macro_embeds_project_root"
    responses: Dict[str, str] = {}
    for rsp_path, rsp_digest in (command.get("response_files") or {}).items():
        responses[portable_path_token(str(rsp_path), root)] = str(rsp_digest)
    env: Dict[str, str] = {}
    for key, val in (command.get("environment") or {}).items():
        env[str(key)] = os.pathsep.join(
            portable_path_token(part, root) for part in str(val).split(os.pathsep) if part
        )
    return (
        {
            "directory": portable_path_token(directory, root),
            "source": portable_path_token(source, root),
            "arguments": norm_args,
            "response_files": responses,
            "environment": env,
        },
        "",
    )


def _normalize_nested_keys(value: Any, project_root: Path) -> Any:
    if isinstance(value, Mapping):
        return {
            portable_path_token(str(k), project_root): _normalize_nested_keys(v, project_root)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_normalize_nested_keys(item, project_root) for item in value]
    if isinstance(value, str) and value.startswith("/"):
        return portable_path_token(value, project_root)
    return value


def portable_build_context_id(
    context: Mapping[str, Any], project_root: Path
) -> str:
    """Compute a relocatable content-bound build identity; returns ``''`` if unportable."""
    if not isinstance(context, Mapping) or context.get("dependencies_complete") is not True:
        return ""
    command = context.get("command")
    tool = context.get("tool")
    dependencies = context.get("dependencies")
    if (
        not isinstance(command, Mapping)
        or not isinstance(tool, Mapping)
        or not isinstance(dependencies, Mapping)
    ):
        return ""
    root = Path(project_root).resolve()
    portable_cmd, reason = portable_command_identity(command, root)
    if portable_cmd is None or reason:
        return ""
    portable_deps = {
        portable_path_token(str(path), root): str(digest)
        for path, digest in sorted(dependencies.items())
    }
    manifest: Dict[str, Any] = {
        "schema": PORTABLE_SCHEMA,
        "command": portable_cmd,
        "tool": portable_executable_identity(tool),
        "dependencies": portable_deps,
        "dependencies_complete": True,
        "target": dict(context.get("target") or {}),
        "link_target": (
            _normalize_nested_keys(context["link_target"], root)
            if context.get("link_target")
            else None
        ),
    }
    if context.get("include_probes") is not None:
        manifest["include_probes"] = _normalize_nested_keys(context["include_probes"], root)
    if context.get("include_lookups") is not None:
        manifest["include_lookups"] = _normalize_nested_keys(context["include_lookups"], root)
    return _digest_json(manifest)


def infer_origin_root(rows: Sequence[Mapping[str, Any]], current_root: Path) -> Optional[Path]:
    """Safely infer the old absolute project root from compile_commands entries.

    Only returns a candidate when every checked source file matches an existing
    file at the same relative location under ``current_root`` and all rows agree.
    """
    target = Path(current_root).resolve()
    candidates: Dict[str, int] = {}
    checked = 0
    for row in rows:
        raw_file = str(row.get("file") or "")
        raw_dir = str(row.get("directory") or "")
        if not raw_file.startswith("/"):
            if raw_dir.startswith("/"):
                raw_file = _lexical_posix(raw_dir + "/" + raw_file)
            else:
                continue
        norm_file = _lexical_posix(raw_file)
        if _inside_root_rel(norm_file, target) is not None:
            return None  # Already points inside current_root.
        parts = PurePosixPath(norm_file).parts
        matched_roots: List[str] = []
        for split in range(len(parts) - 1, 1, -1):
            rel = PurePosixPath(*parts[split:]).as_posix()
            if (target / rel).is_file():
                prefix = str(PurePosixPath(*parts[:split]))
                matched_roots.append(prefix)
        if not matched_roots:
            continue
        checked += 1
        for prefix in matched_roots:
            candidates[prefix] = candidates.get(prefix, 0) + 1
    if not checked or not candidates:
        return None
    full_matches = [prefix for prefix, count in candidates.items() if count == checked]
    if len(full_matches) == 1:
        return Path(full_matches[0])
    return None


def relocate_compile_commands(
    database_path: Path,
    project_root: Path,
    *,
    origin_root: Optional[Path] = None,
) -> Tuple[Path, Dict[str, Any]]:
    """Produce a relocated compile_commands copy when moving a project directory.

    The user's original ``database_path`` is never modified. If entries are
    already local or relocation would be ambiguous, returns ``(database_path, report)``.
    """
    db_path = Path(database_path).resolve()
    target = Path(project_root).resolve()
    report: Dict[str, Any] = {
        "relocated": False,
        "origin_root": "",
        "relocated_entries": 0,
        "non_portable_entries": 0,
        "reasons": [],
    }
    if not db_path.is_file():
        report["reasons"].append("database_missing")
        return db_path, report
    try:
        rows = json.loads(db_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        report["reasons"].append("database_unreadable")
        return db_path, report
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        report["reasons"].append("database_invalid")
        return db_path, report
    if not rows:
        return db_path, report
    try:
        source_sha = _file_sha256(db_path)
    except OSError:
        report["reasons"].append("database_unreadable")
        return db_path, report
    managed = compile_commands_dir(db_path, target)
    origin_meta = managed / "relocated" / "origin.json"
    chosen_origin = Path(origin_root).resolve() if origin_root is not None else None
    if chosen_origin is None or chosen_origin == target:
        if origin_meta.is_file():
            try:
                saved_meta = json.loads(origin_meta.read_text(encoding="utf-8"))
                saved_origin = str(saved_meta.get("origin_root") or "").strip()
                if (
                    isinstance(saved_meta, dict)
                    and saved_meta.get("source_sha256") == source_sha
                    and saved_meta.get("target_root") == str(target)
                    and saved_origin
                ):
                    candidate_origin = Path(saved_origin).resolve()
                    if candidate_origin != target:
                        chosen_origin = candidate_origin
            except (OSError, ValueError):
                pass
    if chosen_origin is None or chosen_origin == target:
        inferred = infer_origin_root(rows, target)
        if inferred is None:
            return db_path, report
        chosen_origin = inferred
    if chosen_origin == target:
        return db_path, report
    rsp_dir = managed / "relocated" / "rsp"
    relocated_rows: List[Dict[str, Any]] = []
    relocated_count = 0
    non_portable_count = 0
    reasons: set[str] = set()
    for row in rows:
        new_row = dict(row)
        row_changed = False
        for key in ("directory", "file"):
            if isinstance(row.get(key), str):
                replaced, did_change = _replace_root_value(row[key], chosen_origin, target)
                if did_change:
                    new_row[key] = replaced
                    row_changed = True
        row_dir_raw = new_row.get("directory")
        row_base = (
            Path(row_dir_raw)
            if isinstance(row_dir_raw, str) and row_dir_raw.strip()
            else target
        )
        if isinstance(row.get("arguments"), list):
            new_args, arg_changed, row_np = _relocate_arguments(
                row["arguments"], chosen_origin, target, rsp_out_dir=rsp_dir, base_dir=row_base
            )
            if arg_changed:
                new_row["arguments"] = new_args
                row_changed = True
            if row_np:
                non_portable_count += 1
                reasons.update(row_np)
        elif isinstance(row.get("command"), str) and row["command"].strip():
            try:
                tokens = shlex.split(row["command"])
                new_args, arg_changed, row_np = _relocate_arguments(
                    tokens, chosen_origin, target, rsp_out_dir=rsp_dir, base_dir=row_base
                )
                if arg_changed:
                    new_row["command"] = " ".join(shlex.quote(tok) for tok in new_args)
                    row_changed = True
                if row_np:
                    non_portable_count += 1
                    reasons.update(row_np)
            except ValueError:
                non_portable_count += 1
                reasons.add("command_unparseable")
        if row_changed:
            relocated_count += 1
        relocated_rows.append(new_row)
    report.update(
        origin_root=str(chosen_origin),
        relocated_entries=relocated_count,
        non_portable_entries=non_portable_count,
        reasons=sorted(reasons),
    )
    if relocated_count == 0:
        return db_path, report
    payload = json.dumps(relocated_rows, ensure_ascii=False, indent=2) + "\n"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]
    out_dir = managed / "relocated"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{digest}.json"
    if not out_path.exists():
        fd, tmp_name = tempfile.mkstemp(prefix=".reloc-", dir=out_dir)
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, out_path)
        finally:
            tmp.unlink(missing_ok=True)
    origin_meta = out_dir / "origin.json"
    origin_payload = (
        json.dumps(
            {
                "origin_root": str(chosen_origin),
                "target_root": str(target),
                "source_database": str(db_path),
                "source_sha256": source_sha,
                "relocated_database": str(out_path),
                "relocated_entries": relocated_count,
                "non_portable_entries": non_portable_count,
                "reasons": sorted(reasons),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    )
    fd, tmp_meta = tempfile.mkstemp(prefix=".origin-", dir=out_dir)
    tmp_meta_path = Path(tmp_meta)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(origin_payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_meta_path, origin_meta)
    finally:
        tmp_meta_path.unlink(missing_ok=True)
    report["relocated"] = True
    return out_path, report
