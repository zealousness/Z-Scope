"""Bounded, project-locked source access shared by search and read tools.

No index, subprocess, model or persistent cache is used here. On POSIX every
component is opened relative to a pinned directory descriptor with NOFOLLOW.
On platforms without that primitive we fail closed rather than claim race safety.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from threading import Event, Lock, RLock
from typing import Any, Callable

from ..common.cancellation import current_cancellation_token
from ..common.io_timing import record_io_timing
from ..retrieval.indexing_identity import _FS_IO_GATE
from .contracts import invalid_request, page_result, tool_result
from .symbols import project_relative_path_error

_PRIVATE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".codex",
    ".claude",
    ".ssh",
    ".aws",
    ".azure",
    ".zscope",
    ".zscope_snapshots",
    ".zscope_knowledge",
    ".zscope-compile-commands",
    ".zscope-link-targets",
    ".zscope_conversations",
    ".zscope_jobs",
    ".zscope_bc",
    ".zscope_svf",
    ".zscope_svf_cache",
    ".zscope_acceptance",
    ".zscope_interface_scans",
    ".zscope_joern",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "node_modules",
    ".venv",
    "venv",
    "benchmark-artifacts",
    "release-evidence",
    "handoffs",
    "ground_truth",
    "review-memory",
}
_PRIVATE_NAMES = {
    "agents.md",
    "agent.md",
    "claude.md",
    "gemini.md",
    "skill.md",
    "answer.md",
    "answers.md",
    "ground_truth.md",
    "ground_truth.json",
    "ground-truth.md",
    "ground-truth.json",
    "credentials",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "report.json",
    "report.md",
    "zscope_batch_report.json",
    "zscope_batch_report.md",
}
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")
_SECRET = re.compile(
    r"""(?ix)(?P<prefix>\b(?:api[_-]?key|password|secret|access_token)["']?\s*[:=]\s*)"""
    r"""(?P<quote>["'])(?!\$\{)(?P<value>[^"'\r\n]+)(?P=quote)"""
)
_TOKEN = re.compile(
    r"\bsk-[A-Za-z0-9_-]{12,}|(?im:^\s*authorization\s*[:=]\s*(?:bearer|basic)\s+\S+)"
)

_CONCLUSION_KEYS = {
    "findings",
    "ground_truth",
    "report_views",
    "candidate_ledger",
    "verdict",
    "user_rebuttal",
    "suspicious_points",
    "review_hints",
    "validation_reasoning",
    "policy_disposition",
    "model_verdict",
}
_CONCLUSION_KEY_RE = re.compile(
    r'(?m)(?:^|[\{\[,])\s*["\']?(?:'
    + "|".join(sorted(_CONCLUSION_KEYS))
    + r')["\']?\s*:'
)
_CONCLUSION_SUFFIXES = {".json", ".jsonl", ".yaml", ".yml", ".md"}
_FORBIDDEN_SUFFIXES = (
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".sarif",
    ".db",
    ".sqlite",
    ".sqlite3",
)
_FORBIDDEN_NAME_WORDS = (
    "ground_truth",
    "ground-truth",
    "scan-report",
    "batch-report",
    "model_trace",
    "model-trace",
)
_REDACTED_MARKER = "[REDACTED]"
# Yield low-priority corpus scans between directories/batches when high-priority
# context_input_status / read_code bursts are waiting on _FS_IO_GATE.
_SCAN_SLICE_SECONDS = 0.015


class _FifoScanOwner:
    """Strict-FIFO cancellable bounded-concurrency gate for corpus scans."""

    def __init__(self, max_concurrent: int = 1) -> None:
        self._max_concurrent = max(1, int(max_concurrent))
        self._lock = Lock()
        self._active = 0
        self._waiters: deque[Event] = deque()

    def acquire(self) -> None:
        token = current_cancellation_token()
        if token is not None:
            token.raise_if_cancelled()
        with self._lock:
            if self._active < self._max_concurrent and not self._waiters:
                self._active += 1
                return
            my_turn = Event()
            self._waiters.append(my_turn)
        try:
            while not my_turn.wait(0.05):
                token = current_cancellation_token()
                if token is not None:
                    token.raise_if_cancelled()
        except BaseException:
            handoff = False
            with self._lock:
                try:
                    self._waiters.remove(my_turn)
                except ValueError:
                    # Slot was already handed to us right before cancellation.
                    handoff = my_turn.is_set()
            if handoff:
                self.release()
            raise

    def release(self) -> None:
        with self._lock:
            if self._waiters:
                next_turn = self._waiters.popleft()
                next_turn.set()
            else:
                self._active = max(0, self._active - 1)


_SCAN_OWNER = _FifoScanOwner(max_concurrent=1)


def _acquire_scan_gate() -> None:
    while True:
        token = current_cancellation_token()
        if token is not None:
            token.raise_if_cancelled()
        if _FS_IO_GATE.acquire_low(timeout=0.05):
            return


def _redact_text(text: str) -> str:
    if text.isascii():
        lower = text.lower()
        if (
            "password" in lower
            or "secret" in lower
            or "access_token" in lower
            or "api_key" in lower
            or "api-key" in lower
            or "apikey" in lower
        ):
            text = _SECRET.sub(r"\g<prefix>\g<quote>[REDACTED]\g<quote>", text)
        if "sk-" in text or "authorization" in lower:
            text = _TOKEN.sub("[REDACTED]", text)
        return text
    text = _SECRET.sub(r"\g<prefix>\g<quote>[REDACTED]\g<quote>", text)
    return _TOKEN.sub("[REDACTED]", text)


def _may_overlap_redacted(query: str) -> bool:
    """True if replacing any text span with '[REDACTED]' could create a match for query."""
    if not query:
        return False
    marker = _REDACTED_MARKER
    if query in marker or marker in query:
        return True
    limit = min(len(query), len(marker))
    for size in range(1, limit):
        if query.startswith(marker[-size:]) or query.endswith(marker[:size]):
            return True
    return False


def _path_suffix_lower(relative: str) -> str:
    slash = relative.rfind("/")
    dot = relative.rfind(".")
    if dot <= slash + 1:
        return ""
    return relative[dot:].lower()


@dataclass(frozen=True)
class SearchLimits:
    entries: int = 20000
    files: int = 10000
    file_bytes: int = 2 * 1024 * 1024
    total_bytes: int = 64 * 1024 * 1024
    matches: int = 5000
    seconds: float = 5.0
    views: int = 4
    view_seconds: float = 300.0


class SourceAccessError(Exception):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def file_identity(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def source_lines(text: str) -> list[str]:
    """Split physical CR/LF source lines, retaining their original terminators."""
    # The final empty EOF match is not a physical source line.
    return re.findall(r"[^\r\n]*(?:\r\n|\r|\n|$)", text)[:-1]


class ProjectSourceAccess:
    def __init__(self, root: Path, *, excluded: Any = (), limits: SearchLimits | None = None):
        self.root = Path(root).resolve()
        self.excluded = tuple((self.root / p).resolve() for p in (excluded or ()))
        self._excluded_cache_key: Any = None
        self._excluded_rel: tuple[str, ...] = ()
        try:
            root_stat = self.root.stat()
            self._root_identity: tuple[int, int] | None = (root_stat.st_dev, root_stat.st_ino)
        except OSError:
            self._root_identity = None
        self.limits = limits or SearchLimits()
        self._views: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = RLock()

    def clear_views(self) -> None:
        with self._lock:
            self._views.clear()

    def _excluded_prefixes(self) -> tuple[str, ...]:
        excluded = self.excluded
        if excluded != self._excluded_cache_key:
            prefixes: list[str] = []
            for item in excluded:
                try:
                    rel = Path(item).relative_to(self.root).as_posix()
                    prefixes.append("" if rel == "." else rel)
                except ValueError:
                    pass
            self._excluded_rel = tuple(prefixes)
            self._excluded_cache_key = excluded
        return self._excluded_rel

    @classmethod
    def for_index(cls, index: Any) -> ProjectSourceAccess | None:
        root = getattr(index, "project_root", None)
        return (
            cls(Path(root), excluded=getattr(index, "exclude_paths", ()))
            if isinstance(root, (str, Path))
            else None
        )

    def allowed(self, relative: str) -> bool:
        if project_relative_path_error(relative):
            return False
        norm = relative.replace("\\", "/")
        parts = tuple(part for part in norm.split("/") if part and part != ".")
        if not parts:
            return not any(prefix == "" for prefix in self._excluded_prefixes())
        low_parts = [part.lower() for part in parts]
        name = low_parts[-1]
        if _PRIVATE_DIRS.intersection(low_parts) or name in _PRIVATE_NAMES:
            return False
        if (
            name == ".env"
            or name.startswith(".env.")
            or name.endswith(_FORBIDDEN_SUFFIXES)
        ):
            return False
        if any(word in name for word in _FORBIDDEN_NAME_WORDS):
            return False
        excluded_prefixes = self._excluded_prefixes()
        if excluded_prefixes:
            rel_norm = "/".join(parts)
            for prefix in excluded_prefixes:
                if prefix == "" or rel_norm == prefix or rel_norm.startswith(prefix + "/"):
                    return False
        return True

    def relative_source(self, value: Any) -> str:
        """Normalize an index location to an allowed project-relative path."""
        path = Path(str(value or "").replace("\\", "/"))
        if path.is_absolute():
            try:
                path = path.relative_to(self.root)
            except ValueError:
                return ""
        relative = path.as_posix()
        return relative if relative != "." and self.allowed(relative) else ""

    def _open(self, relative: str, *, directory: bool = False) -> int:
        if relative and not self.allowed(relative):
            raise SourceAccessError("corpus_denied")
        if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
            raise SourceAccessError("secure_read_unavailable")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(self.root, flags | os.O_DIRECTORY)
        try:
            root_stat = os.fstat(fd)
            if (root_stat.st_dev, root_stat.st_ino) != self._root_identity:
                raise SourceAccessError("project_root_changed")
            parts = PurePosixPath(relative.replace("\\", "/")).parts if relative else ()
            for i, part in enumerate(parts):
                child = os.open(
                    part,
                    flags | (os.O_DIRECTORY if directory or i < len(parts) - 1 else 0),
                    dir_fd=fd,
                )
                os.close(fd)
                fd = child
            return fd
        except BaseException:
            os.close(fd)
            raise

    def identity(self, relative: str, *, directory: bool = False) -> tuple[int, ...]:
        try:
            fd = self._open(relative, directory=directory)
            try:
                return file_identity(os.fstat(fd))
            finally:
                os.close(fd)
        except OSError:
            raise SourceAccessError("file_unavailable") from None

    def read(
        self, relative: str, *, max_bytes: int | None = None
    ) -> tuple[str, str, tuple[int, ...]]:
        limit = self.limits.file_bytes if max_bytes is None else max_bytes
        try:
            fd = self._open(relative)
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode):
                    raise SourceAccessError("not_regular_file")
                if before.st_size > limit:
                    raise SourceAccessError("file_byte_budget")
                raw = stream.read(limit + 1)
                after = os.fstat(stream.fileno())
                if len(raw) > limit:
                    raise SourceAccessError("file_byte_budget")
                if file_identity(before) != file_identity(after):
                    raise SourceAccessError("source_changed")
            if self.identity(relative) != file_identity(after):
                raise SourceAccessError("source_changed")
        except OSError:
            raise SourceAccessError("file_unavailable") from None
        if b"\x00" in raw:
            raise SourceAccessError("binary_file")
        try:
            text = raw[3:].decode("utf-8") if raw.startswith(b"\xef\xbb\xbf") else raw.decode("utf-8")
        except UnicodeDecodeError:
            raise SourceAccessError("invalid_utf8") from None
        if "PRIVATE KEY-----" in text and _PRIVATE_KEY.search(text):
            raise SourceAccessError("sensitive_content")
        text = _SECRET.sub(r"\g<prefix>\g<quote>[REDACTED]\g<quote>", text)
        text = _TOKEN.sub("[REDACTED]", text)
        suffix = _path_suffix_lower(relative.replace("\\", "/"))
        if suffix in _CONCLUSION_SUFFIXES:
            # Typed serialization keys, not ordinary words in source code.
            if _CONCLUSION_KEY_RE.search(text):
                raise SourceAccessError("conclusion_artifact")
            if suffix == ".json":
                try:
                    obj = json.loads(text)
                    if isinstance(obj, dict) and _CONCLUSION_KEYS.intersection(obj):
                        raise SourceAccessError("conclusion_artifact")
                except (ValueError, RecursionError):
                    pass
        return text, hashlib.sha256(raw).hexdigest(), file_identity(after)

    def snippet(self, relative: str, start: int, end: int, max_lines: int) -> dict[str, Any] | None:
        text, revision, _ = self.read(relative)
        lines = source_lines(text)
        if start > len(lines):
            return None
        stop = min(len(lines), end, start + max_lines - 1)
        return {
            "file": relative.replace("\\", "/"),
            "start_line": start,
            "end_line": stop,
            "code": "".join(
                f"{i} | {line}" for i, line in enumerate(lines[start - 1 : stop], start)
            ),
            "total_lines": len(lines),
            "truncated": stop < min(end, len(lines)),
            "revision": revision,
        }

    def search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return self._search(arguments)

    def _search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        scope = str(arguments["scope"])
        query = str(arguments["query"])
        prefix = PurePosixPath(
            str(arguments.get("path_prefix") or "").replace("\\", "/")
        ).as_posix()
        prefix = "" if prefix == "." else prefix
        identity = (scope, query, prefix, tuple(map(str, self.excluded)))
        offset, limit = int(arguments.get("offset", 0)), int(arguments.get("limit", 20))
        view_id = arguments.get("view_id")
        if view_id:
            view = self._views.get(view_id)
            if (
                view is None
                or view["query"] != identity
                or time.monotonic() - view["created"] > self.limits.view_seconds
                or not self._unchanged(view)
            ):
                self._views.pop(view_id, None)
                return invalid_request(
                    code="search_view_expired",
                    path="view_id",
                    message="Search view changed or expired; restart with offset=0 and no view_id.",
                )
        else:
            if offset:
                return invalid_request(
                    code="search_view_required",
                    path="view_id",
                    message="Continue text/files searches with the returned view_id.",
                )
            holding_owner = False
            holding_gate = False
            io_wait_s = 0.0

            def acquire_gate() -> None:
                nonlocal io_wait_s
                started = time.monotonic()
                try:
                    _acquire_scan_gate()
                finally:
                    elapsed = time.monotonic() - started
                    io_wait_s += elapsed
                    record_io_timing("search_io_wait_s", elapsed)

            def yield_gate() -> None:
                nonlocal holding_gate
                _FS_IO_GATE.release_low()
                holding_gate = False
                acquire_gate()
                holding_gate = True

            try:
                started = time.monotonic()
                try:
                    _SCAN_OWNER.acquire()
                finally:
                    record_io_timing("search_owner_wait_s", time.monotonic() - started)
                holding_owner = True
                acquire_gate()
                holding_gate = True
                started = time.monotonic()
                initial_io_wait_s = io_wait_s
                try:
                    view = self._scan(scope, query, prefix, yield_gate=yield_gate)
                finally:
                    record_io_timing(
                        "search_exec_s",
                        time.monotonic() - started - (io_wait_s - initial_io_wait_s),
                    )
            finally:
                if holding_gate:
                    _FS_IO_GATE.release_low()
                if holding_owner:
                    _SCAN_OWNER.release()
            view["query"] = identity
            view["created"] = time.monotonic()
            view_id = hashlib.sha256(
                repr((identity, view["watched"], view["created"])).encode()
            ).hexdigest()
            self._views[view_id] = view
            while len(self._views) > self.limits.views:
                self._views.popitem(last=False)
        matches = view["matches"]
        selected = matches[offset : offset + limit]
        missing = sorted(view["missing"])
        return tool_result(
            status="partial" if missing else ("ok" if matches else "not_found"),
            data={"symbols": [], "scope": scope, "matches": selected, "view_id": view_id},
            providers=["project_text"],
            missing=missing,
            coverage_details={
                "corpus_complete": not missing,
                "scanned_files": view["files"],
                "scanned_bytes": view["bytes"],
                "visited_entries": view["entries"],
                "last_scanned_path": view["last"],
                "excluded_count": view["excluded"],
                "result_total_is_corpus_total": not missing,
            },
            page=page_result(offset, limit, len(selected), len(matches)),
            next_actions=(
                [
                    "Narrow path_prefix or query and restart; paging these matches does not resume corpus scanning."
                ]
                if missing
                else []
            ),
        )

    def _can_use_fast_dirfd(self) -> bool:
        return (
            type(self)._open is ProjectSourceAccess._open
            and "_open" not in self.__dict__
            and type(self).read is ProjectSourceAccess.read
            and "read" not in self.__dict__
            and type(self).identity is ProjectSourceAccess.identity
            and "identity" not in self.__dict__
            and os.open in os.supports_dir_fd
            and hasattr(os, "O_NOFOLLOW")
        )

    def _unchanged(self, view: dict[str, Any]) -> bool:
        if self._can_use_fast_dirfd() and os.stat in os.supports_dir_fd and os.stat in os.supports_follow_symlinks:
            by_dir: dict[str, list[tuple[str, tuple[int, ...]]]] = {}
            dir_expected: dict[str, tuple[int, ...]] = {}
            for path, is_dir, expected in view["watched"]:
                if is_dir:
                    dir_expected[path] = expected
                    by_dir.setdefault(path, [])
                else:
                    slash = path.rfind("/")
                    parent = path[:slash] if slash >= 0 else ""
                    name = path[slash + 1 :] if slash >= 0 else path
                    by_dir.setdefault(parent, []).append((name, expected))
            try:
                for directory, children in by_dir.items():
                    fd = self._open(directory, directory=True)
                    try:
                        expected_dir = dir_expected.get(directory)
                        if expected_dir is not None and file_identity(os.fstat(fd)) != expected_dir:
                            return False
                        for name, expected_file in children:
                            if file_identity(
                                os.stat(name, dir_fd=fd, follow_symlinks=False)
                            ) != expected_file:
                                return False
                    finally:
                        os.close(fd)
                return True
            except (OSError, SourceAccessError):
                return False
        try:
            return all(
                self.identity(path, directory=is_dir) == expected
                for path, is_dir, expected in view["watched"]
            )
        except SourceAccessError:
            return False

    def _scan_read_file_fd(
        self,
        dir_fd: int,
        name: str,
        relative: str,
        *,
        scope: str,
        query: str,
        may_overlap_redacted: bool,
        view: dict[str, Any],
    ) -> tuple[str | None, bytes | None]:
        """Read and policy-check one file directly from its verified parent dir_fd.

        Returns ``(text_for_matching_or_None, raw_bytes_or_None)``. When ``scope == 'text'``
        and ``query`` cannot match even after secret redaction, skips regex redaction and
        line splitting while preserving exact exclusion/missing/byte-budget accounting.
        """
        file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            file_fd = os.open(name, file_flags, dir_fd=dir_fd)
        except OSError:
            raise SourceAccessError("file_unavailable") from None
        try:
            before_stat = os.fstat(file_fd)
            before_id = file_identity(before_stat)
            view["watched"].append((relative, False, before_id))
            remaining = min(self.limits.file_bytes, self.limits.total_bytes - view["bytes"])
            # Charge attempted bytes too, including rejected files.
            view["bytes"] += min(before_stat.st_size, remaining)
            if not stat.S_ISREG(before_stat.st_mode):
                raise SourceAccessError("not_regular_file")
            if before_stat.st_size > remaining:
                raise SourceAccessError("file_byte_budget")
            read_limit = remaining + 1
            exact_cap = min(before_stat.st_size + 1, read_limit)
            first_chunk_size = 4096 if exact_cap > 4096 else exact_cap
            chunk = os.read(file_fd, first_chunk_size)
            if b"\x00" in chunk:
                after_stat = os.fstat(file_fd)
                if before_id != file_identity(after_stat):
                    raise SourceAccessError("source_changed")
                raise SourceAccessError("binary_file")
            if not chunk or (exact_cap <= 4096 and len(chunk) < first_chunk_size):
                raw = chunk
            else:
                chunks = [chunk]
                total = len(chunk)
                while total < read_limit:
                    hint = before_stat.st_size - total + 1
                    step = min(65536, read_limit - total)
                    if 0 < hint < step:
                        step = hint
                    more = os.read(file_fd, step)
                    if not more:
                        break
                    chunks.append(more)
                    total += len(more)
                raw = chunks[0] if len(chunks) == 1 else b"".join(chunks)
            after_stat = os.fstat(file_fd)
            if len(raw) > remaining:
                raise SourceAccessError("file_byte_budget")
            if before_id != file_identity(after_stat):
                raise SourceAccessError("source_changed")
        except OSError:
            raise SourceAccessError("file_unavailable") from None
        finally:
            os.close(file_fd)
        if b"\x00" in raw:
            raise SourceAccessError("binary_file")
        try:
            text = raw[3:].decode("utf-8") if raw.startswith(b"\xef\xbb\xbf") else raw.decode("utf-8")
        except UnicodeDecodeError:
            raise SourceAccessError("invalid_utf8") from None
        if "PRIVATE KEY-----" in text and _PRIVATE_KEY.search(text):
            raise SourceAccessError("sensitive_content")
        suffix = _path_suffix_lower(relative)
        if suffix in _CONCLUSION_SUFFIXES:
            if _CONCLUSION_KEY_RE.search(text):
                raise SourceAccessError("conclusion_artifact")
            if suffix == ".json":
                try:
                    obj = json.loads(text)
                    if isinstance(obj, dict) and _CONCLUSION_KEYS.intersection(obj):
                        raise SourceAccessError("conclusion_artifact")
                except (ValueError, RecursionError):
                    pass
        if scope == "files":
            return None, raw if query in relative else None
        if query not in text and not may_overlap_redacted:
            return None, None
        text = _redact_text(text)
        if query not in text:
            return None, None
        return text, raw

    def _scan(
        self,
        scope: str,
        query: str,
        prefix: str,
        *,
        yield_gate: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        view: dict[str, Any] = {
            "matches": [],
            "watched": [],
            "missing": set(),
            "files": 0,
            "bytes": 0,
            "entries": 0,
            "last": "",
            "excluded": 0,
        }
        deadline = time.monotonic() + self.limits.seconds
        slice_started = time.monotonic()
        stack = [""]
        stop = False
        fast_dirfd = self._can_use_fast_dirfd()
        fast_allowed = (
            type(self).allowed is ProjectSourceAccess.allowed
            and "allowed" not in self.__dict__
        )
        excluded_prefixes = self._excluded_prefixes()
        root_excluded = "" in excluded_prefixes
        excluded_exact = frozenset(p for p in excluded_prefixes if p)
        excluded_slash = tuple(p + "/" for p in excluded_prefixes if p)
        may_overlap_redacted = scope == "text" and _may_overlap_redacted(query)
        single_line_query = bool(query) and "\n" not in query and "\r" not in query
        while stack and not stop:
            token = current_cancellation_token()
            if token is not None:
                token.raise_if_cancelled()
            if (
                yield_gate is not None
                and _FS_IO_GATE.has_high_waiters()
                and time.monotonic() - slice_started >= _SCAN_SLICE_SECONDS
            ):
                paused = time.monotonic()
                yield_gate()
                now = time.monotonic()
                deadline += now - paused
                slice_started = now
            directory = stack.pop()
            try:
                fd = self._open(directory, directory=True)
            except (OSError, SourceAccessError):
                view["missing"].add("directory_unavailable")
                continue
            try:
                try:
                    view["watched"].append((directory, True, file_identity(os.fstat(fd))))
                    names = []
                    with os.scandir(fd) as entries:
                        for entry in entries:
                            view["entries"] += 1
                            if view["entries"] > self.limits.entries or time.monotonic() > deadline:
                                view["missing"].add(
                                    "entry_budget"
                                    if view["entries"] > self.limits.entries
                                    else "time_budget"
                                )
                                stop = True
                                break
                            names.append(
                                (
                                    entry.name,
                                    entry.is_dir(follow_symlinks=False),
                                    entry.is_symlink(),
                                )
                            )
                except (OSError, SourceAccessError):
                    view["missing"].add("directory_unavailable")
                    continue
                for child_idx, (name, is_dir, is_link) in enumerate(sorted(names)):
                    if token is not None:
                        token.raise_if_cancelled()
                    if (
                        yield_gate is not None
                        and (child_idx & 63) == 63
                        and _FS_IO_GATE.has_high_waiters()
                        and time.monotonic() - slice_started >= _SCAN_SLICE_SECONDS
                    ):
                        paused = time.monotonic()
                        yield_gate()
                        now = time.monotonic()
                        deadline += now - paused
                        slice_started = now
                    relative = f"{directory}/{name}" if directory else name
                    if fast_allowed:
                        if root_excluded:
                            view["excluded"] += 1
                            continue
                        if (
                            not name
                            or name in {".", ".."}
                            or "\x00" in name
                            or "\\" in name
                            or "/" in name
                            or (not directory and len(name) >= 2 and name[1] == ":")
                        ):
                            is_allowed = self.allowed(relative)
                        else:
                            low = name.lower()
                            if (
                                low in _PRIVATE_DIRS
                                or low in _PRIVATE_NAMES
                                or low == ".env"
                                or low.startswith(".env.")
                                or low.endswith(_FORBIDDEN_SUFFIXES)
                                or (
                                    ("_" in low or "-" in low)
                                    and any(word in low for word in _FORBIDDEN_NAME_WORDS)
                                )
                                or (
                                    excluded_exact
                                    and (
                                        relative in excluded_exact
                                        or relative.startswith(excluded_slash)
                                    )
                                )
                            ):
                                is_allowed = False
                            else:
                                is_allowed = True
                    else:
                        is_allowed = self.allowed(relative)
                    if not is_allowed:
                        view["excluded"] += 1
                        continue
                    if prefix and not (
                        relative == prefix
                        or relative.startswith(prefix + "/")
                        or (is_dir and prefix.startswith(relative + "/"))
                    ):
                        continue
                    if is_link:
                        view["missing"].add("symlink_excluded")
                        continue
                    if is_dir:
                        stack.append(relative)
                        continue
                    if (
                        view["files"] >= self.limits.files
                        or view["bytes"] >= self.limits.total_bytes
                        or time.monotonic() > deadline
                    ):
                        reason = (
                            "file_budget"
                            if view["files"] >= self.limits.files
                            else (
                                "byte_budget"
                                if view["bytes"] >= self.limits.total_bytes
                                else "time_budget"
                            )
                        )
                        view["missing"].add(reason)
                        stop = True
                        break
                    view["files"] += 1
                    view["last"] = relative
                    revision: str | None = None
                    raw_for_revision: bytes | None = None
                    text: str | None = None
                    try:
                        if fast_dirfd:
                            text, raw_for_revision = self._scan_read_file_fd(
                                fd,
                                name,
                                relative,
                                scope=scope,
                                query=query,
                                may_overlap_redacted=may_overlap_redacted,
                                view=view,
                            )
                        else:
                            before = self.identity(relative)
                            view["watched"].append((relative, False, before))
                            remaining = min(
                                self.limits.file_bytes, self.limits.total_bytes - view["bytes"]
                            )
                            # Charge attempted bytes too, including rejected files.
                            view["bytes"] += min(before[3], remaining)
                            text, revision, _ = self.read(relative, max_bytes=remaining)
                    except SourceAccessError as exc:
                        if exc.reason in {
                            "sensitive_content",
                            "conclusion_artifact",
                            "corpus_denied",
                            "binary_file",
                        }:
                            view["excluded"] += 1
                        else:
                            view["missing"].add(exc.reason)
                        continue
                    rows: list[tuple[int | None, int | None, str]] = (
                        [(None, None, relative)] if scope == "files" and query in relative else []
                    )
                    if scope == "text" and text is not None and query in text:
                        if single_line_query and "\r" not in text:
                            pos = text.find(query)
                            line_no = 1
                            counted_to = 0
                            max_allowed = self.limits.matches - len(view["matches"])
                            while pos >= 0 and len(rows) < max_allowed:
                                line_no += text.count("\n", counted_to, pos)
                                counted_to = pos
                                line_start = text.rfind("\n", 0, pos) + 1
                                line_end = text.find("\n", pos)
                                value = (
                                    text[line_start:]
                                    if line_end < 0
                                    else text[line_start:line_end]
                                )
                                column = pos - line_start
                                begin = max(0, column - 100)
                                rows.append((line_no, column + 1, value[begin : begin + 512]))
                                if line_end < 0:
                                    break
                                pos = text.find(query, line_end + 1)
                                if time.monotonic() > deadline:
                                    view["missing"].add("time_budget")
                                    stop = True
                                    break
                        else:
                            for line, value in enumerate(source_lines(text), 1):
                                value = value.rstrip("\r\n")
                                column = value.find(query)
                                if column >= 0:
                                    begin = max(0, column - 100)
                                    rows.append((line, column + 1, value[begin : begin + 512]))
                                    if len(rows) + len(view["matches"]) >= self.limits.matches:
                                        break
                                if time.monotonic() > deadline:
                                    view["missing"].add("time_budget")
                                    stop = True
                                    break
                    if rows:
                        if revision is None:
                            assert raw_for_revision is not None
                            revision = hashlib.sha256(raw_for_revision).hexdigest()
                        for hit_line, hit_column, snippet in rows:
                            view["matches"].append(
                                {
                                    "file": relative,
                                    "line": hit_line,
                                    "column": hit_column,
                                    "text": snippet,
                                    "revision": revision,
                                }
                            )
                    if len(view["matches"]) >= self.limits.matches:
                        view["missing"].add("match_budget")
                        stop = True
                        break
            finally:
                os.close(fd)
        view["matches"].sort(key=lambda row: (row["file"], row["line"] or 0, row["column"] or 0))
        if not self._unchanged(view):
            view["matches"] = []
            view["missing"].add("source_changed")
        return view
