"""Content identities shared by native indexing and LLVM builds.

Paths, commands and dependencies are facts; a missing dependency manifest must
never be interpreted as an unchanged translation unit.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import threading
import time
import uuid
from concurrent.futures import Future
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, NoReturn, Optional, Sequence, Tuple

CLANG_ENVIRONMENT_KEYS = (
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "OBJC_INCLUDE_PATH",
    "SDKROOT",
    "INCLUDE",
    "MACOSX_DEPLOYMENT_TARGET",
    "GCC_EXEC_PREFIX",
    "COMPILER_PATH",
)
BITCODE_ENVIRONMENT_KEYS = (
    "LIBRARY_PATH",
    "LLVM_COMPILER_PATH",
    "LLVM_CC_NAME",
    "LLVM_CXX_NAME",
    "LLVM_COMPILER",
    "GLLVM_OPTIONS",
)


def digest_json(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    ).hexdigest()


def file_digest(path: Path | str) -> str:
    try:
        with open(path, "rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()
    except OSError:
        return "missing"


def environment_identity() -> Dict[str, str]:
    return {key: os.environ[key] for key in CLANG_ENVIRONMENT_KEYS if key in os.environ}


def bitcode_environment(environment: Mapping[str, str]) -> Dict[str, str]:
    return {key: environment[key] for key in BITCODE_ENVIRONMENT_KEYS if key in environment}


def executable_identity(
    command: str, environment: Optional[Dict[str, str]] = None
) -> Dict[str, Any]:
    from ..common.portable import bundled_executable

    resolved = shutil.which(command, path=environment.get("PATH") if environment else None)
    if not resolved and Path(command).is_file():
        resolved = str(Path(command).resolve())
    invocation = resolved
    payload = bundled_executable(resolved) if resolved else None
    if payload is not None:
        resolved = str(payload)
    identity: Dict[str, Any] = {
        "path": str(Path(resolved).resolve()) if resolved else command,
        "sha256": file_digest(Path(resolved)) if resolved else "missing",
    }
    if payload is not None and invocation:
        identity.update(invocation_path=invocation, launcher_sha256=file_digest(Path(invocation)))
    if resolved and os.name == "posix":
        # A replaced libclang/LLVM/SVF changes semantics even if the driver is
        # unchanged. Callers memoize this only for the current validation run.
        libraries: Dict[str, str] = {}
        try:
            result = subprocess.run(
                ["ldd", resolved], capture_output=True, text=True, timeout=10, env=environment
            )
            for line in result.stdout.splitlines():
                match = re.search(r"(?:=>\s*|^\s*)(/.+?)\s+\(0x[0-9a-fA-F]+\)", line)
                if match:
                    path = Path(match.group(1)).resolve()
                    libraries[str(path)] = file_digest(path)
                elif "not found" in line:
                    libraries[line.strip()] = "missing"
            identity["shared_libraries"] = libraries
        except (OSError, subprocess.SubprocessError):
            # Without loader provenance, avoid reuse across validation runs.
            identity["unverified_loader_run"] = os.urandom(16).hex()
    return identity


def tool_major(command: str, environment: Optional[Dict[str, str]] = None) -> Optional[int]:
    try:
        result = subprocess.run(
            [command, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env=environment,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(
        r"(?:clang|LLVM) version\s+(\d+)", result.stdout + result.stderr, re.IGNORECASE
    )
    return int(match.group(1)) if result.returncode == 0 and match else None


def command_arguments(row: Mapping[str, Any]) -> List[str]:
    if isinstance(row.get("arguments"), list) and row.get("arguments"):
        return [str(value) for value in row["arguments"]]
    command = str(row.get("command") or "")
    return shlex.split(command) if command else []


def source_path(row: Mapping[str, Any], base: Path) -> Path:
    directory = Path(str(row.get("directory") or base))
    if not directory.is_absolute():
        directory = base / directory
    source = Path(str(row.get("file") or ""))
    return (source if source.is_absolute() else directory / source).resolve()


def load_commands(path: Path) -> List[Dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
        raise ValueError("compile_commands.json must contain an array of command objects")
    return data


def command_identity(row: Mapping[str, Any], base: Path) -> Dict[str, Any]:
    directory = Path(str(row.get("directory") or base))
    if not directory.is_absolute():
        directory = base / directory
    arguments = command_arguments(row)
    responses: Dict[str, str] = {}
    pending = list(arguments)
    while pending:
        arg = pending.pop()
        if not arg.startswith("@"):
            continue
        response = Path(arg[1:])
        response = (response if response.is_absolute() else directory / response).resolve()
        if str(response) in responses:
            continue
        responses[str(response)] = file_digest(response)
        if responses[str(response)] != "missing":
            pending.extend(shlex.split(response.read_text(encoding="utf-8")))
    return {
        "directory": str(directory.resolve()),
        "source": str(source_path(row, base)),
        "arguments": arguments,
        "response_files": responses,
        "environment": environment_identity(),
    }


def dependency_snapshot(paths: Iterable[Path]) -> Dict[str, str]:
    return {str(path): file_digest(path) for path in sorted({Path(p).resolve() for p in paths})}


def include_search_roots(
    arguments: Sequence[str], directory: Path, dependencies: Iterable[str] = (),
    *, dependencies_resolved: bool = False,
) -> List[Path]:
    parents = {Path(path).parent for path in dependencies}
    roots = parents if dependencies_resolved else {path.resolve() for path in parents}
    roots.add(directory.resolve())
    for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"):
        roots.update(
            Path(part).resolve() for part in os.environ.get(key, "").split(os.pathsep) if part
        )
    expanded = list(arguments)
    response_seen = set()
    for argument in expanded:
        if argument.startswith("@"):
            path = Path(argument[1:])
            path = (path if path.is_absolute() else directory / path).resolve()
            if path not in response_seen:
                response_seen.add(path)
                try:
                    expanded.extend(shlex.split(path.read_text(encoding="utf-8")))
                except (OSError, ValueError):
                    pass  # The compiler will reject an unreadable response file.
    pending = False
    for argument in expanded:
        value = ""
        if pending:
            value, pending = argument, False
        elif argument in {"-I", "-isystem", "-iquote", "-idirafter", "--sysroot", "-isysroot"}:
            pending = True
        else:
            for prefix in ("-isystem", "-iquote", "-idirafter", "--sysroot=", "-I"):
                if argument.startswith(prefix) and len(argument) > len(prefix):
                    value = argument[len(prefix) :]
                    break
        if value:
            path = Path(value)
            roots.add((path if path.is_absolute() else directory / path).resolve())
    ordered = sorted(roots, key=lambda path: len(path.parts))
    selected: List[Path] = []
    for path in ordered:
        if not any(path == parent or parent in path.parents for parent in selected):
            selected.append(path)
    return selected


def compiler_search_directories(stderr: str, directory: Path) -> Optional[List[Path]]:
    """Read Clang's actual -v search list without starting another compiler."""
    active = False
    roots: List[Path] = []
    for line in stderr.splitlines():
        if line.startswith("#include") and line.endswith("search starts here:"):
            active = True
        elif active and line == "End of search list.":
            return roots
        elif active:
            if not line.startswith(" ") or line.strip().endswith("(framework directory)"):
                return None
            path = Path(line.strip())
            roots.append((path if path.is_absolute() else directory / path).resolve())
    return None


def include_probes_current(receipt: Any, lookup_receipt: Any = None) -> bool:
    """Check native existence-only lookups without executing stored commands.

    Missing receipts retain the old producer's conservative completeness flag.
    Negative include-next/quote searches use a superset of search roots: an
    ambiguous existing candidate stays unproved. Header maps/frameworks remain
    incomplete at the native producer. Content reads are validated separately.
    """
    if receipt is None:
        return True
    if not isinstance(receipt, dict) or receipt.get("version") != "zscope.include-probes.v1":
        return False
    roots, queries = receipt.get("search_directories"), receipt.get("queries")
    if not isinstance(roots, list) or not isinstance(queries, list):
        return False
    probe_modes: list[Any] | None = None
    ordered_roots: list[str] | None = None
    if lookup_receipt is not None:
        if (
            not isinstance(lookup_receipt, dict)
            or lookup_receipt.get("version") != "zscope.include-lookups.v1"
            or not isinstance(lookup_receipt.get("probe_lookups"), list)
            or not isinstance(lookup_receipt.get("search_directories"), list)
        ):
            return False
        probe_modes = lookup_receipt["probe_lookups"]
        if len(probe_modes) != len(queries):
            return False
        ordered_roots = []
        for row in lookup_receipt["search_directories"]:
            if not isinstance(row, dict) or not isinstance(row.get("path"), str):
                return False
            if row["path"]:
                ordered_roots.append(row["path"])
    try:
        if any(not isinstance(root, str) or not Path(root).is_absolute() for root in roots):
            return False
        for index, query in enumerate(queries):
            if not isinstance(query, dict) or type(query.get("found")) is not bool:
                return False
            if type(query.get("angled")) is not bool or not query.get("name"):
                return False
            mode = probe_modes[index] if probe_modes is not None else None
            if mode is not None:
                fields = ("name", "angled", "including_file", "found", "target_file")
                if not isinstance(mode, dict) or {field: mode.get(field) for field in fields} != {
                    field: query.get(field) for field in fields
                }:
                    return False
                if mode.get("operator") not in {
                    "__has_include",
                    "__has_include_next",
                }:
                    return False
            name = Path(query["name"])
            if query["found"]:
                target = Path(query.get("target_file", ""))
                if not target.is_absolute() or not target.is_file():
                    return False
            else:
                including = Path(query.get("including_file", ""))
                if not including.is_absolute():
                    return False
                candidate_roots = list(roots)
                if mode is not None:
                    operator = mode.get("operator")
                    if operator == "__has_include_next":
                        assert ordered_roots is not None
                        origin = next(
                            (
                                offset
                                for offset, root in enumerate(ordered_roots)
                                if including.is_relative_to(Path(root))
                            ),
                            None,
                        )
                        # When the including file was itself found in the search
                        # list, include-next starts strictly after that entry.
                        # An unknown origin retains the conservative all-roots
                        # check used by legacy receipts.
                        if origin is not None:
                            candidate_roots = ordered_roots[origin + 1 :]
                candidates = (
                    [name]
                    if name.is_absolute()
                    else [Path(root) / name for root in candidate_roots]
                )
                if (
                    (mode is None or mode.get("operator") != "__has_include_next")
                    and not query["angled"]
                    and not name.is_absolute()
                ):
                    candidates.append(including.parent / name)
                for candidate in candidates:
                    try:
                        if stat.S_ISREG(candidate.stat().st_mode):
                            return False
                    except (FileNotFoundError, NotADirectoryError):
                        pass
        return True
    except (OSError, TypeError, ValueError):
        return False


def search_directories_snapshot(
    roots: Iterable[Path], *, exclude_paths: Iterable[Path] = ()
) -> Dict[str, str]:
    """Track include search membership, including newly created shadow headers.

    Only names/link targets are scanned here; dependency contents have their own
    hashes. Missing/unreadable roots disable persistent reuse conservatively.
    """
    return {
        path: value[0]
        for path, value in _search_membership(roots, exclude_paths=exclude_paths).items()
    }


def search_directories_current(snapshot: Any, *, exclude_paths: Iterable[Path] = ()) -> bool:
    return (
        isinstance(snapshot, dict)
        and bool(snapshot)
        and "missing" not in snapshot.values()
        and snapshot
        == search_directories_snapshot(
            (Path(value) for value in snapshot), exclude_paths=exclude_paths
        )
    )


class _ValidationPassCache:
    """Ephemeral thread-local per-pass filesystem cache; never persisted across boundaries."""

    __slots__ = (
        "files",
        "lookup_states",
        "physical_chains",
        "memberships",
        "stat_ids",
        "verified_views",
    )

    def __init__(self) -> None:
        self.files: Dict[str, str] = {}
        self.lookup_states: Dict[Path, tuple[Any, ...]] = {}
        self.physical_chains: Dict[Path, tuple[tuple[str, int, int, int, int, str], ...]] = {}
        self.memberships: Dict[
            tuple[str, tuple[str, ...], bool],
            tuple[str, tuple[tuple[str, str], ...]],
        ] = {}
        self.stat_ids: Dict[Path, Optional[tuple[int, int]]] = {}
        self.verified_views: Dict[int, bool] = {}


_ACTIVE_PASS_CACHE: ContextVar[_ValidationPassCache | None] = ContextVar(
    "zscope_validation_pass_cache", default=None
)


@contextmanager
def validation_pass_cache() -> Iterator[_ValidationPassCache]:
    """Share read-only filesystem checks within a single validation pass."""
    existing = _ACTIVE_PASS_CACHE.get()
    if existing is not None:
        yield existing
        return
    cache = _ValidationPassCache()
    token = _ACTIVE_PASS_CACHE.set(cache)
    try:
        yield cache
    finally:
        _ACTIVE_PASS_CACHE.reset(token)


def pass_file_digest(path: str | Path) -> str:
    """Hash path from disk, deduplicating within an active validation pass only."""
    key = str(path)
    cache = _ACTIVE_PASS_CACHE.get()
    if cache is None:
        return file_digest(Path(key))
    hit = cache.files.get(key)
    if hit is not None:
        return hit
    computed = file_digest(Path(key))
    cache.files[key] = computed
    return computed


class InputValidator:
    """Content hashes are shared only within a validation pass, never by mtime."""

    def __init__(self, exclude_paths: Iterable[Path] = ()):
        self.exclude_paths = tuple(exclude_paths)
        self._files: Dict[str, str] = {}
        self._directories: Dict[str, str] = {}
        self._paths: Dict[str, str] = {}
        self._pending: Dict[Tuple[str, str], Future[str]] = {}
        self.stats: Dict[str, int] = {}
        self._lock = threading.Lock()

    def _cached(
        self, namespace: str, values: Dict[str, str], key: str, compute: Callable[[], str]
    ) -> str:
        identity = (namespace, key)
        with self._lock:
            if key in values:
                metric = namespace + "_hits"
                self.stats[metric] = self.stats.get(metric, 0) + 1
                return values[key]
            future = self._pending.get(identity)
            owner = future is None
            if owner:
                future = Future()
                self._pending[identity] = future
                metric = namespace + "_computations"
                self.stats[metric] = self.stats.get(metric, 0) + 1
            else:
                self.stats["shared_waits"] = self.stats.get("shared_waits", 0) + 1
        assert future is not None
        if not owner:
            return future.result()
        try:
            value = compute()  # Never hold the registry lock across filesystem IO.
            with self._lock:
                values[key] = value
            future.set_result(value)
            return value
        except BaseException as exc:
            future.set_exception(exc)
            raise
        finally:
            with self._lock:
                self._pending.pop(identity, None)

    def file_digest(self, path: str | Path) -> str:
        key = str(path)
        return self._cached("file", self._files, key, lambda: pass_file_digest(key))

    def dependencies(self, expected: Any) -> bool:
        if not isinstance(expected, dict) or not expected:
            return False
        missing: list[tuple[str, Any]] = []
        hits = 0
        with self._lock:
            for path, value in expected.items():
                if value == "missing":
                    return False
                cached = self._files.get(path)
                if cached is not None:
                    hits += 1
                    if cached != value:
                        return False
                else:
                    missing.append((path, value))
            if hits:
                self.stats["file_hits"] = self.stats.get("file_hits", 0) + hits
        if not missing:
            return True
        computed: dict[str, str] = {}
        ok = True
        with _FS_IO_GATE.high():
            for path, value in missing:
                digest = pass_file_digest(path)
                computed[path] = digest
                if digest != value:
                    ok = False
                    break
        if computed:
            with self._lock:
                for path, digest in computed.items():
                    self._files.setdefault(path, digest)
                self.stats["file_computations"] = (
                    self.stats.get("file_computations", 0) + len(computed)
                )
        return ok

    def dependencies_and_database(
        self, expected: Any, database_path: Any, database_sha256: Any
    ) -> Optional[str]:
        """Validate build dependencies and compilation database in one high-priority FS burst."""
        if not isinstance(expected, dict) or not expected:
            return "stale_build_dependencies"
        db_ok_shape = bool(database_path) and database_sha256 != "missing"
        missing_deps: list[tuple[str, Any]] = []
        need_db = False
        hits = 0
        with self._lock:
            for path, value in expected.items():
                if value == "missing":
                    return "stale_build_dependencies"
                cached = self._files.get(path)
                if cached is not None:
                    hits += 1
                    if cached != value:
                        return "stale_build_dependencies"
                else:
                    missing_deps.append((path, value))
            if db_ok_shape:
                db_key = str(database_path)
                db_cached = self._files.get(db_key)
                if db_cached is not None:
                    hits += 1
                    if db_cached != database_sha256:
                        return "stale_compilation_database"
                else:
                    need_db = True
            if hits:
                self.stats["file_hits"] = self.stats.get("file_hits", 0) + hits
        if not missing_deps and not need_db:
            return None if db_ok_shape else "stale_compilation_database"
        computed: dict[str, str] = {}
        failure: Optional[str] = None
        with _FS_IO_GATE.high():
            for path, value in missing_deps:
                digest = pass_file_digest(path)
                computed[path] = digest
                if digest != value:
                    failure = "stale_build_dependencies"
                    break
            if failure is None:
                if not db_ok_shape:
                    failure = "stale_compilation_database"
                elif need_db:
                    db_key = str(database_path)
                    db_digest = pass_file_digest(db_key)
                    computed[db_key] = db_digest
                    if db_digest != database_sha256:
                        failure = "stale_compilation_database"
        if computed:
            with self._lock:
                for path, digest in computed.items():
                    self._files.setdefault(path, digest)
                self.stats["file_computations"] = (
                    self.stats.get("file_computations", 0) + len(computed)
                )
        return failure

    def directories(self, roots: Iterable[Path]) -> Dict[str, str]:
        result: Dict[str, str] = {}
        missing: list[tuple[str, Path]] = []
        hits = 0
        with self._lock:
            for root in roots:
                raw_str = str(root)
                resolved = self._paths.get(raw_str)
                if resolved is not None:
                    digest = self._directories.get(resolved)
                    if digest is not None:
                        result[resolved] = digest
                        hits += 1
                        continue
                missing.append((raw_str, Path(root)))
            if hits:
                self.stats["directory_hits"] = self.stats.get("directory_hits", 0) + hits
        if not missing:
            return result
        computed = _search_membership_by_raw(
            [path for _, path in missing], exclude_paths=self.exclude_paths
        )
        with self._lock:
            for raw_str, path in missing:
                norm_key = _normalize_raw_path(path)
                resolved_str, entry = computed[norm_key]
                self._paths.setdefault(raw_str, resolved_str)
                self._directories.setdefault(resolved_str, entry[0])
                result[resolved_str] = entry[0]
            self.stats["directory_computations"] = (
                self.stats.get("directory_computations", 0) + len(missing)
            )
        return result

    def searches(self, expected: Any) -> bool:
        return (
            isinstance(expected, dict)
            and bool(expected)
            and "missing" not in expected.values()
            and self.directories(Path(path) for path in expected) == expected
        )


class _FsIoGate:
    """Priority leaf gate serializing rapid filesystem micro-syscall bursts.

    CPython 3.13 + Linux suffers severe GIL/futex convoy collapse when multiple
    threads execute rapid open/read/fstat/lstat/scandir loops concurrently.
    Short metadata checks (dependencies, search_directories) use high priority;
    longer corpus scans (ProjectSourceAccess._scan) use low priority and yield
    between directories whenever a high-priority waiter is queued.

    Invariant: strictly a LEAF gate — never await Future.result() or Event.wait()
    while holding this gate.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._held = False
        self._high_waiters = 0
        self._low_waiters = 0
        self._high_streak = 0
        self._low_turn = False

    def has_high_waiters(self) -> bool:
        return self._high_waiters > 0

    @contextmanager
    def high(self) -> Iterator[None]:
        acquired = False
        with self._cond:
            self._high_waiters += 1
            try:
                while self._held or (self._low_turn and self._low_waiters > 0):
                    self._cond.wait()
                self._held = True
                self._low_turn = False
                acquired = True
            finally:
                self._high_waiters -= 1
                if not acquired and self._high_waiters == 0 and self._low_waiters > 0 and not self._held:
                    self._cond.notify_all()
        try:
            yield
        finally:
            with self._cond:
                self._held = False
                if self._high_waiters > 0 and self._low_waiters > 0:
                    self._high_streak += 1
                    if self._high_streak >= 8:
                        self._low_turn = True
                        self._high_streak = 0
                else:
                    self._high_streak = 0
                    self._low_turn = False
                self._cond.notify_all()

    def acquire_low(self, timeout: Optional[float] = None) -> bool:
        deadline = None if timeout is None else time.monotonic() + timeout
        acquired = False
        with self._cond:
            self._low_waiters += 1
            try:
                while self._held or (self._high_waiters > 0 and not self._low_turn):
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return False
                        self._cond.wait(remaining)
                    else:
                        self._cond.wait()
                self._held = True
                self._low_turn = False
                self._high_streak = 0
                acquired = True
                return True
            finally:
                self._low_waiters -= 1
                if not acquired and self._low_turn and self._low_waiters == 0:
                    self._low_turn = False
                    self._cond.notify_all()

    def release_low(self) -> None:
        with self._cond:
            self._held = False
            self._low_turn = False
            self._cond.notify_all()


_FS_IO_GATE = _FsIoGate()


def dependencies_current(snapshot: Any) -> bool:
    if not isinstance(snapshot, dict) or not snapshot:
        return False
    with _FS_IO_GATE.high():
        return all(
            isinstance(path, str)
            and isinstance(digest, str)
            and digest != "missing"
            and file_digest(path) == digest
            for path, digest in snapshot.items()
        )


def parse_depfile(path: Path, directory: Path, *, resolve: bool = True) -> List[Path]:
    """Parse Make dependencies including escaped spaces, #, :, and continuations."""
    text = Path(path).read_text(encoding="utf-8").replace("\\\r\n", " ").replace("\\\n", " ")
    # GCC/Clang escape drive colons in Make output; a rule separator is followed
    # by whitespace. Multiple -MP rules are ignored after the first logical line.
    first = text.splitlines()[0] if text.splitlines() else ""
    separator = re.search(r"(?<!\\):(?:\s|$)", first)
    if not separator:
        raise ValueError("dependency file has no Make rule")
    words: List[str] = []
    word: List[str] = []
    escaped = False
    for char in first[separator.start() + 1 :]:
        if escaped:
            word.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char.isspace():
            if word:
                words.append("".join(word).replace("$$", "$"))
                word = []
        else:
            word.append(char)
    if word:
        words.append("".join(word).replace("$$", "$"))
    if not words:
        raise ValueError("dependency file has no inputs")
    paths = [directory / word for word in words]
    return [path.resolve() for path in paths] if resolve else paths


def atomic_json(path: Path, value: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".zscope-json-{os.getpid()}-{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as handle:
            json.dump(value, handle, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _runtime_lookup_candidates(
    context: Mapping[str, Any],
    *,
    path_caches: dict[str, dict[Any, Any]] | None = None,
) -> frozenset[Path]:
    def refuse() -> NoReturn:
        raise ValueError("job_runtime_output_lookup_unverifiable")

    sdk_aliases: dict[Path, Path] = {}
    symlink_cache: dict[Path, bool] = path_caches.setdefault("symlink", {}) if path_caches is not None else {}
    resolve_cache: dict[Path, Path] = path_caches.setdefault("resolve", {}) if path_caches is not None else {}
    isfile_cache: dict[Path, bool] = path_caches.setdefault("isfile", {}) if path_caches is not None else {}
    isdir_cache: dict[Path, bool] = path_caches.setdefault("isdir", {}) if path_caches is not None else {}
    plain_cache: dict[tuple[Path, tuple[tuple[Path, Path], ...]], bool] = (
        path_caches.setdefault("plain", {}) if path_caches is not None else {}
    )
    aliases_key: tuple[tuple[Path, Path], ...] = ()

    def is_symlink(path: Path) -> bool:
        val = symlink_cache.get(path)
        if val is None:
            val = path.is_symlink()
            symlink_cache[path] = val
        return val

    def resolve_path(path: Path) -> Path:
        val = resolve_cache.get(path)
        if val is None:
            val = path.resolve()
            resolve_cache[path] = val
        return val

    def is_file(path: Path) -> bool:
        val = isfile_cache.get(path)
        if val is None:
            val = path.is_file()
            isfile_cache[path] = val
        return val

    def is_dir(path: Path) -> bool:
        val = isdir_cache.get(path)
        if val is None:
            val = path.is_dir()
            isdir_cache[path] = val
        return val

    def plain(path: Path) -> bool:
        cache_key = (path, aliases_key)
        cached = plain_cache.get(cache_key)
        if cached is not None:
            return cached
        if not path.is_absolute() or ".." in path.parts:
            plain_cache[cache_key] = False
            return False
        aliases = [parent for parent in (path, *path.parents) if is_symlink(parent)]
        if not aliases:
            ok = resolve_path(path) == path
            plain_cache[cache_key] = ok
            return ok
        # Each supported SDK mapping has exact native and physical evidence.
        # No caller-selected or project alias is generalized from these roots.
        ok = any(
            path.is_relative_to(root)
            and aliases == [root]
            and resolve_path(path) == physical / path.relative_to(root)
            for root, physical in sdk_aliases.items()
        )
        plain_cache[cache_key] = ok
        return ok

    def join_relative_include(root: Path, name: str) -> Path:
        parts = name.split("/")
        if not any(part in {".", "..", ""} for part in parts):
            return root / name
        current = root
        for part in parts:
            if not part or part == ".":
                continue
            if part == "..":
                if is_symlink(current):
                    refuse()
                current = current.parent
            else:
                current = current / part
        return current

    def record_sdk_alias(root: Path, physical: Path) -> None:
        chain = {root, *root.parents, physical, *physical.parents}
        if (
            not root.is_relative_to(Path("/usr"))
            or not physical.is_relative_to(Path("/usr"))
            or root.resolve(strict=True) != physical
            or not physical.is_dir()
            or any(
                path.lstat().st_uid != 0 or (not path.is_symlink() and path.lstat().st_mode & 0o022)
                for path in chain
            )
            or any(path.is_symlink() for path in root.parents)
            or any(path.is_symlink() for path in (physical, *physical.parents))
        ):
            refuse()
        sdk_aliases[root] = physical
        nonlocal aliases_key
        aliases_key = tuple(sorted(sdk_aliases.items()))

    capability = context.get("tool", {}).get("capability", {})
    receipt = context.get("include_lookups")
    probes = context.get("include_probes")
    if capability.get("include_lookup_version") != 1:
        raise ValueError(
            "job_runtime_output_lookup_unverifiable: native include_lookup_version=1 required; "
            "rebuild zscope-clang-indexer from the current sources"
        )
    if (
        not isinstance(receipt, dict)
        or receipt.get("version") != "zscope.include-lookups.v1"
        or receipt.get("complete") is not True
        or receipt.get("unsupported_reasons") != []
        or not isinstance(probes, dict)
        or probes.get("version") != "zscope.include-probes.v1"
        or not isinstance(probes.get("queries"), list)
    ):
        refuse()
    resource = receipt.get("resource_directory")
    if not isinstance(resource, str) or not Path(resource).is_absolute():
        refuse()
    possible_resource_root = Path(resource) / "include"
    if possible_resource_root.is_symlink():
        record_sdk_alias(possible_resource_root, possible_resource_root.resolve(strict=True))
    ordinary, modes = receipt.get("queries"), receipt.get("probe_lookups")
    actual, configured = receipt.get("search_directories"), receipt.get("configured_directories")
    if not isinstance(ordinary, list):
        refuse()
    if not isinstance(modes, list):
        refuse()
    if not isinstance(actual, list):
        refuse()
    if not isinstance(configured, list):
        refuse()
    if len(modes) != len(probes["queries"]):
        refuse()
    # This explicit host SDK layout is bounded to the full native SDK version,
    # both actual/configured system-root receipts and the exact physical map.
    # Other releases/layouts keep their original refusal or ResourceDir policy.
    host_sdk = Path("/usr/include/clang/18.1.3/include")
    physical_sdk = Path("/usr/lib/llvm-18/lib/clang/18/include")
    if (
        capability.get("clang_version") == "18.1.3"
        and any(
            isinstance(row, dict)
            and row.get("path") in {str(host_sdk), str(physical_sdk)}
            and row.get("classification") == "system"
            and row.get("framework") is False
            and row.get("header_map") is False
            for row in actual
        )
        and any(
            isinstance(row, dict)
            and (
                row.get("path") == str(host_sdk)
                or (
                    row.get("path") == str(physical_sdk)
                    and str(row.get("spelling") or "").rstrip("/") == str(host_sdk)
                )
            )
            and type(row.get("group")) is int
            and row["group"] == 3
            and row.get("framework") is False
            and row.get("quoted_only") is False
            and row.get("ignore_sysroot") is True
            for row in configured
        )
        and host_sdk.is_symlink()
    ):
        record_sdk_alias(host_sdk, physical_sdk)
    roots: set[Path] = set()
    for row in actual:
        if (
            not isinstance(row, dict)
            or row.get("classification") not in {"quoted", "angled", "system"}
            or row.get("framework") is not False
            or row.get("header_map") is not False
            or not isinstance(row.get("path"), str)
        ):
            refuse()
        root = Path(row["path"])
        if not plain(root) or not is_dir(root):
            refuse()
        roots.add(root)
    for row in configured:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("path"), str)
            or type(row.get("group")) is not int
            or not 0 <= row["group"] <= 9
            or row.get("framework") is not False
            or type(row.get("quoted_only")) is not bool
            or type(row.get("ignore_sysroot")) is not bool
        ):
            refuse()
        root = Path(row["path"])
        if not plain(root):
            refuse()
        roots.add(root)  # Includes configured roots omitted by actual HeaderSearch when absent.
    command, dependencies = context.get("command"), context.get("dependencies")
    if not isinstance(command, dict) or not isinstance(dependencies, dict):
        refuse()
    roots.update(
        include_search_roots(command["arguments"], Path(command["directory"]), dependencies)
    )
    if any(not plain(root) for root in roots):
        refuse()
    all_queries = [*ordinary, *modes]
    for row in all_queries:
        if not isinstance(row, dict) or not isinstance(row.get("including_file"), str):
            refuse()
        including = Path(row["including_file"])
        if not plain(including) or not is_file(including) or str(including) not in dependencies:
            refuse()
        roots.add(
            including.parent
        )  # Conservative superset includes every real quote-stack location.
    for mode, probe in zip(modes, probes["queries"]):
        if not isinstance(probe, dict) or mode.get("operator") not in {
            "__has_include",
            "__has_include_next",
        }:
            refuse()
        fields = ("name", "angled", "including_file", "found", "target_file")
        if {field: mode.get(field) for field in fields} != {
            field: probe.get(field) for field in fields
        }:
            refuse()
    candidates: set[Path] = set()
    possible_by_name: dict[str, set[Path]] = {}
    for row in all_queries:
        name = row.get("name")
        if (
            not isinstance(name, str)
            or not name
            or "\0" in name
            or Path(name).is_absolute()
            or type(row.get("angled")) is not bool
            or type(row.get("found")) is not bool
            or not isinstance(row.get("target_file"), str)
        ):
            refuse()
        possible = possible_by_name.get(name)
        if possible is None:
            possible = {join_relative_include(root, name) for root in roots}
            possible_by_name[name] = possible
            candidates.update(possible)
        if row["found"]:
            target = Path(row["target_file"])
            if not plain(target) or not is_file(target) or target not in possible:
                refuse()
        elif row["target_file"]:
            refuse()
    for row in ordinary:
        if row.get("directive") not in {"include", "include_next"} or row.get("found") is not True:
            refuse()
        target = Path(row["target_file"])
        location = row.get("location")
        if (
            str(target) not in dependencies
            or not isinstance(location, dict)
            or location.get("file") != row["including_file"]
            or type(location.get("line")) is not int
            or location["line"] < 1
            or type(location.get("offset")) is not int
            or location["offset"] < 0
            or not isinstance(row.get("target_lexical"), str)
            or not isinstance(row.get("search_path"), str)
            or row.get("relative_path") != row["name"]
        ):
            refuse()
        lexical = Path(row["target_lexical"])
        if not lexical.is_absolute():
            lexical = Path(command["directory"]) / lexical
        normalized = Path(os.path.normpath(lexical))
        if normalized != target and not any(
            normalized.is_relative_to(root)
            and plain(normalized)
            and normalized.resolve(strict=True) == target
            for root in sdk_aliases
        ):
            refuse()
        if row["search_path"]:
            search = Path(row["search_path"])
        elif not row["angled"]:
            search = Path(row["including_file"]).parent
        else:
            refuse()
        if not plain(search) or Path(os.path.normpath(search / row["name"])) != target:
            refuse()
    # Native lexical roots and their proved physical SDK twins are both
    # candidates; this removes no names from the original namespace receipt.
    if sdk_aliases:
        sdk_exact = {str(root) for root in sdk_aliases}
        sdk_prefixes = tuple(
            str(root) if str(root).endswith(os.sep) else str(root) + os.sep
            for root in sdk_aliases
        )
        extra_resolved: list[Path] = []
        for path in candidates:
            text = str(path)
            if text in sdk_exact or text.startswith(sdk_prefixes):
                extra_resolved.append(resolve_path(path))
        if extra_resolved:
            candidates.update(extra_resolved)
    return frozenset(candidates)


def _lookup_path_state(path: Path) -> tuple[Any, ...]:
    physical = str(path.resolve())
    try:
        observed = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return ("absent", physical)
    return (
        "present",
        physical,
        observed.st_dev,
        observed.st_ino,
        observed.st_uid,
        observed.st_mode,
        os.readlink(path) if path.is_symlink() else "",
    )


class _MembershipWave:
    """One strictly-linearizable next-wave batch for _search_membership."""

    __slots__ = ("start_event", "done_event", "result", "error")

    def __init__(self) -> None:
        self.start_event = threading.Event()
        self.done_event = threading.Event()
        self.result: Optional[tuple[str, tuple[str, tuple[tuple[str, str], ...]]]] = None
        self.error: Optional[BaseException] = None


_MEMBERSHIP_STATE_LOCK = threading.Lock()
_MEMBERSHIP_ACTIVE: set[tuple[str, tuple[str, ...], bool]] = set()
_MEMBERSHIP_NEXT_WAVE: dict[tuple[str, tuple[str, ...], bool], _MembershipWave] = {}


def _normalize_raw_path(path: Path | str) -> str:
    """Normalize path syntax without triggering realpath()/lstat() syscalls."""
    text = os.fspath(path)
    return os.path.normpath(text) if os.path.isabs(text) else os.path.abspath(text)


def _walk_membership_root(
    root: Path,
    root_str: str,
    excluded: set[str],
    excluded_parents: set[str],
    include_all_names: bool,
) -> tuple[str, tuple[tuple[str, str], ...]]:
    ignored = {".git", ".zscope_bc", "clang_batch_cache", "__pycache__"}
    sep = os.sep
    if not root.is_dir():
        try:
            root.stat()
            state = "not_directory"
        except FileNotFoundError:
            state = "absent"
        except OSError:
            state = "missing"
        return (state, ())
    entries: list[tuple[str, str]] = []
    errors: list[OSError] = []

    def walk_dir(current: str, rel_prefix: str) -> None:
        try:
            with os.scandir(current) as it:
                scanned = list(it)
        except OSError as exc:
            errors.append(exc)
            return

        dirs: list[tuple[str, str, bool]] = []
        files: list[tuple[str, str, bool]] = []
        for entry in scanned:
            name = entry.name
            try:
                is_sym = entry.is_symlink()
            except OSError:
                is_sym = False
            try:
                is_dir = entry.is_dir()
            except OSError:
                is_dir = False
            full = entry.path
            if is_dir:
                if not include_all_names:
                    if name in ignored or name.startswith(".zscope"):
                        continue
                    if excluded:
                        resolved_full = os.path.realpath(full) if is_sym else full
                        if resolved_full in excluded:
                            continue
                dirs.append((name, full, is_sym))
            else:
                files.append((name, full, is_sym))

        dirs.sort(key=lambda item: item[0])
        dir_names = (
            {item[0] for item in dirs} if excluded_parents and not include_all_names else None
        )
        combined = sorted(dirs + files, key=lambda item: item[0])
        for name, full, is_sym in combined:
            if not include_all_names:
                if excluded and full in excluded:
                    continue
                if (
                    dir_names is not None
                    and name in dir_names
                    and full in excluded_parents
                    and not is_sym
                ):
                    continue
            rel = f"{rel_prefix}{name}" if rel_prefix else name
            if sep != "/":
                rel = rel.replace(sep, "/")
            entries.append((rel, os.readlink(full) if is_sym else ""))

        for name, full, is_sym in dirs:
            if not is_sym:
                child_prefix = f"{rel_prefix}{name}/" if rel_prefix else f"{name}/"
                walk_dir(full, child_prefix)

    walk_dir(root_str, "")
    return ("missing" if errors else digest_json(entries), tuple(entries))


def _search_membership_singleflight(
    raw_root: str,
    raw_excl: tuple[str, ...],
    include_all_names: bool,
) -> tuple[str, tuple[str, tuple[tuple[str, str], ...]]]:
    """Run one root walk with leader-handoff next-wave coalescing.

    - Resolves symlinks for ``raw_root`` and ``raw_excl`` strictly inside the
      wave leader under ``_FS_IO_LOCK``, so waiting followers execute zero
      ``realpath()``/``lstat()`` syscalls and never contend on the GIL while a
      walk is in progress.
    - Never shares an already-started walk with later arrivals: callers arriving
      while a walk is active join a fresh next-wave that starts strictly AFTER
      every member of that wave entered, preserving strict linearizability and
      fail-closed mutation visibility (including symlink rewrites) with zero
      stale caching.
    """
    key = (raw_root, raw_excl, include_all_names)
    my_wave: Optional[_MembershipWave] = None
    is_leader = False
    with _MEMBERSHIP_STATE_LOCK:
        if key not in _MEMBERSHIP_ACTIVE:
            _MEMBERSHIP_ACTIVE.add(key)
            is_leader = True
        else:
            existing = _MEMBERSHIP_NEXT_WAVE.get(key)
            if existing is None:
                my_wave = _MembershipWave()
                _MEMBERSHIP_NEXT_WAVE[key] = my_wave
                is_leader = True
            else:
                my_wave = existing
                is_leader = False

    if not is_leader:
        assert my_wave is not None
        my_wave.done_event.wait()
        if my_wave.error is not None:
            raise my_wave.error
        assert my_wave.result is not None
        return my_wave.result

    if my_wave is not None:
        my_wave.start_event.wait()

    result: Optional[tuple[str, tuple[str, tuple[tuple[str, str], ...]]]] = None
    error: Optional[BaseException] = None
    try:
        with _FS_IO_GATE.high():
            resolved_root = Path(raw_root).resolve()
            resolved_root_str = str(resolved_root)
            excluded_paths = [Path(p).resolve() for p in raw_excl]
            excluded = {str(p) for p in excluded_paths}
            excluded_parents = {
                str(parent) for p in excluded_paths for parent in p.parents
            }
            walked = _walk_membership_root(
                resolved_root,
                resolved_root_str,
                excluded,
                excluded_parents,
                include_all_names,
            )
            result = (resolved_root_str, walked)
    except BaseException as exc:
        error = exc
    finally:
        next_wave: Optional[_MembershipWave] = None
        with _MEMBERSHIP_STATE_LOCK:
            next_wave = _MEMBERSHIP_NEXT_WAVE.pop(key, None)
            if next_wave is None:
                _MEMBERSHIP_ACTIVE.discard(key)
        if my_wave is not None:
            my_wave.result = result
            my_wave.error = error
            my_wave.done_event.set()
        if next_wave is not None:
            next_wave.start_event.set()

    if error is not None:
        raise error
    assert result is not None
    return result


def _search_membership_by_raw(
    roots: Iterable[Path], *, exclude_paths: Iterable[Path] = (), include_all_names: bool = False
) -> dict[str, tuple[str, tuple[str, tuple[tuple[str, str], ...]]]]:
    raw_excl = tuple(sorted(_normalize_raw_path(p) for p in exclude_paths))
    raw_roots = sorted({_normalize_raw_path(p) for p in roots})
    return {
        raw_root: _search_membership_singleflight(raw_root, raw_excl, include_all_names)
        for raw_root in raw_roots
    }


def _search_membership(
    roots: Iterable[Path], *, exclude_paths: Iterable[Path] = (), include_all_names: bool = False
) -> dict[str, tuple[str, tuple[tuple[str, str], ...]]]:
    """The one original namespace walker, shared by raw and derived checks."""
    by_raw = _search_membership_by_raw(
        roots, exclude_paths=exclude_paths, include_all_names=include_all_names
    )
    return {resolved_str: walked for resolved_str, walked in by_raw.values()}


def _physical_chain(path: Path) -> tuple[tuple[str, int, int, int, int, str], ...]:
    result = []
    for parent in (path, *path.parents):
        try:
            observed = parent.lstat()
        except FileNotFoundError:
            continue
        result.append(
            (
                str(parent),
                observed.st_dev,
                observed.st_ino,
                observed.st_uid,
                observed.st_mode,
                os.readlink(parent) if stat.S_ISLNK(observed.st_mode) else "",
            )
        )
    return tuple(result)


def _same_entry(left: Path, right: Path) -> bool:
    """Whether two paths name one entry, tolerating files removed mid-comparison.

    The job runtime declares its own SQLite files as outputs while SQLite creates
    and removes ``-wal``/``-shm`` beside them, so a ``samefile()`` call can lose
    either side between the existence check and the stat. An entry that vanished
    during the comparison is not the same file as anything; raising here used to
    abort the whole scan (``FileNotFoundError: .../jobs.db-wal``).
    """

    try:
        return left.samefile(right)
    except OSError:
        return False


class _RuntimeNamespaceView:
    """Immutable raw baseline plus individually proved added output names."""

    def __init__(
        self,
        raw: Mapping[str, str],
        excludes: Iterable[Path],
        protected: Iterable[Path],
        candidates: Iterable[Path],
        *,
        provenance: Iterable[Path] = (),
        footprint_roots: Iterable[Path] = (),
    ) -> None:
        self.raw = dict(raw)
        self.excludes = tuple(excludes)
        self.baseline = _search_membership(
            (Path(path) for path in raw), exclude_paths=self.excludes
        )
        if {path: value[0] for path, value in self.baseline.items()} != self.raw:
            raise ValueError("job_runtime_output_raw_namespace_changed_before_issuance")
        if not raw or any(value in {"missing", "not_directory"} for value in raw.values()):
            raise ValueError("job_runtime_output_raw_namespace_unverifiable")
        self.protected = tuple(protected)
        self.protected_chains = {path: _physical_chain(path) for path in self.protected}
        self.provenance_chains = {path: _physical_chain(path) for path in provenance}
        self.footprint_roots = tuple(footprint_roots)
        # An additional complete run-directory census never removes an entry
        # from the original raw receipt. It also catches unknown names when a
        # normal project cache exclude predates this live factory scope.
        self.footprint_baseline = _search_membership(self.footprint_roots, include_all_names=True)
        self.candidates = frozenset(candidates)
        self.candidate_states = {path: _lookup_path_state(path) for path in self.candidates}
        self.files: set[Path] = set()
        self.directories: set[Path] = set()
        self.uncreated_directories: set[Path] = set()
        self.output_chains: dict[Path, tuple[tuple[str, int, int, int, int, str], ...]] = {}
        # Pre-index deduplicated protected-chain nodes and root-covered absent
        # lookup candidates so steady-state currentness verification stays fast
        # while remaining mathematically equivalent to full re-traversal.
        protected_nodes: dict[str, tuple[int, int, int, int, str]] = {}
        partial_protected: list[tuple[Path, tuple[tuple[str, int, int, int, int, str], ...]]] = []
        for path, chain in self.protected_chains.items():
            if len(chain) == len(path.parents) + 1:
                for row in chain:
                    existing = protected_nodes.get(row[0])
                    if existing is None:
                        protected_nodes[row[0]] = row[1:]
                    elif existing != row[1:]:
                        partial_protected.append((path, chain))
                        break
            else:
                partial_protected.append((path, chain))
        self._protected_nodes: tuple[tuple[str, tuple[int, int, int, int, str]], ...] = tuple(
            protected_nodes.items()
        )
        self._partial_protected_chains = tuple(partial_protected)
        ignored = {".git", ".zscope_bc", "clang_batch_cache", "__pycache__"}
        excluded_resolved = [p.resolve() for p in self.excludes]
        excluded_strs = {str(p) for p in excluded_resolved}
        excluded_parents_set = {str(par) for p in excluded_resolved for par in p.parents}
        self._root_chains: dict[str, tuple[tuple[str, int, int, int, int, str], ...]] = {}
        root_symlinks: dict[str, set[str]] = {}
        valid_roots: list[tuple[str, Path]] = []
        for root_str, (digest, entries) in self.baseline.items():
            if digest in {"missing", "not_directory", "absent"}:
                continue
            rpath = Path(root_str)
            self._root_chains[root_str] = _physical_chain(rpath)
            root_symlinks[root_str] = {rel for rel, target in entries if target}
            valid_roots.append((root_str, rpath))
        covered_by_root: dict[str, list[tuple[Path, tuple[Any, ...]]]] = {}
        always_candidates: list[tuple[Path, tuple[Any, ...]]] = []
        for path, state in self.candidate_states.items():
            if state[0] != "absent" or state[1] != str(path):
                always_candidates.append((path, state))
                continue
            covered_root: Optional[str] = None
            for root_str, rpath in valid_roots:
                try:
                    rel = path.relative_to(rpath)
                except ValueError:
                    continue
                parts = rel.parts
                if not parts or any(part in ignored or part.startswith(".zscope") for part in parts):
                    continue
                if any(
                    str(anc) in excluded_strs
                    for anc in (path, *path.parents)
                    if len(str(anc)) >= len(root_str)
                ):
                    continue
                if str(path) in excluded_parents_set:
                    continue
                syms = root_symlinks[root_str]
                if syms:
                    prefix = ""
                    hit_sym = False
                    for part in parts:
                        prefix = f"{prefix}/{part}" if prefix else part
                        if prefix in syms:
                            hit_sym = True
                            break
                    if hit_sym:
                        continue
                covered_root = root_str
                break
            if covered_root is not None:
                covered_by_root.setdefault(covered_root, []).append((path, state))
            else:
                always_candidates.append((path, state))
        self._root_covered_absent: dict[str, tuple[tuple[Path, tuple[Any, ...]], ...]] = {
            k: tuple(v) for k, v in covered_by_root.items()
        }
        self._always_checked_candidates: tuple[tuple[Path, tuple[Any, ...]], ...] = tuple(
            always_candidates
        )

    def declare(self, path: Path, *, directory: bool = False) -> None:
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("job_runtime_output_path_not_exact")
        if any(parent.is_symlink() for parent in (path, *path.parents)):
            raise ValueError("job_runtime_output_symlink_path")
        if path.resolve() != path:
            raise ValueError("job_runtime_output_physical_path_not_exact")
        for protected in self.protected:
            if path == protected or path.resolve() == protected.resolve():
                raise ValueError("job_runtime_output_input_overlap")
            if _same_entry(path, protected):
                raise ValueError("job_runtime_output_input_overlap")
        if path in self.candidates:
            raise ValueError("job_runtime_output_lookup_conflict")
        if path.exists() and (path.is_dir() != directory):
            raise ValueError("job_runtime_output_path_kind_conflict")
        if path in self.files or path in self.directories:
            if (path in self.directories) != directory:
                raise ValueError("job_runtime_output_redeclared_kind")
            return
        if directory and not path.exists():
            self.uncreated_directories.add(path)
        (self.directories if directory else self.files).add(path)
        self.output_chains[path] = _physical_chain(path if directory else path.parent)

    def seal_created_directories(self) -> None:
        for path in tuple(self.uncreated_directories):
            if path.exists():
                if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.geteuid():
                    raise ValueError("job_runtime_output_directory_identity_unverifiable")
                current = {row[0]: row[1:] for row in _physical_chain(path)}
                if any(current.get(row[0]) != row[1:] for row in self.output_chains[path]):
                    raise ValueError("job_runtime_output_parent_changed_during_publish")
                self.output_chains[path] = _physical_chain(path)
                self.uncreated_directories.remove(path)

    def current(self, expected: Any) -> bool:
        if expected != self.raw:
            return False
        cache = _ACTIVE_PASS_CACHE.get()
        if cache is not None:
            cached_result = cache.verified_views.get(id(self))
            if cached_result is not None:
                return cached_result
        ok = self._current_uncached(cache)
        if cache is not None:
            cache.verified_views[id(self)] = ok
        return ok

    def _current_uncached(self, cache: _ValidationPassCache | None) -> bool:
        def lookup_state(path: Path) -> tuple[Any, ...]:
            if cache is None:
                return _lookup_path_state(path)
            hit = cache.lookup_states.get(path)
            if hit is not None:
                return hit
            val = _lookup_path_state(path)
            cache.lookup_states[path] = val
            return val

        def physical_chain(path: Path) -> tuple[tuple[str, int, int, int, int, str], ...]:
            if cache is None:
                return _physical_chain(path)
            hit = cache.physical_chains.get(path)
            if hit is not None:
                return hit
            val = _physical_chain(path)
            cache.physical_chains[path] = val
            return val

        def search_membership(
            roots: Iterable[Path], *, exclude_paths: Iterable[Path] = (), include_all_names: bool = False
        ) -> dict[str, tuple[str, tuple[tuple[str, str], ...]]]:
            if cache is None:
                return _search_membership(
                    roots, exclude_paths=exclude_paths, include_all_names=include_all_names
                )
            excl_list = tuple(exclude_paths)
            excl_key = tuple(sorted(str(e) for e in excl_list))
            result: dict[str, tuple[str, tuple[tuple[str, str], ...]]] = {}
            missing_roots: list[Path] = []
            for root in roots:
                root_resolved = Path(root).resolve()
                root_str = str(root_resolved)
                mkey = (root_str, excl_key, include_all_names)
                hit = cache.memberships.get(mkey)
                if hit is not None:
                    result[root_str] = hit
                else:
                    missing_roots.append(root_resolved)
            if missing_roots:
                computed = _search_membership(
                    missing_roots, exclude_paths=excl_list, include_all_names=include_all_names
                )
                for root_str, entry in computed.items():
                    cache.memberships[(root_str, excl_key, include_all_names)] = entry
                    result[root_str] = entry
            return result

        raw_observed = search_membership((Path(path) for path in self.raw), exclude_paths=self.excludes)
        footprint_observed = search_membership(self.footprint_roots, include_all_names=True)
        unchanged_roots: set[str] = set()
        for root_str, obs in raw_observed.items():
            if obs == self.baseline.get(root_str):
                expected_chain = self._root_chains.get(root_str)
                if expected_chain is not None and physical_chain(Path(root_str)) == expected_chain:
                    unchanged_roots.add(root_str)

        if any(lookup_state(path) != value for path, value in self._always_checked_candidates):
            return False
        for root_str, covered_items in self._root_covered_absent.items():
            if root_str in unchanged_roots:
                continue
            if any(lookup_state(path) != value for path, value in covered_items):
                return False

        lstat = os.lstat
        readlink = os.readlink
        is_lnk = stat.S_ISLNK
        for node_str, expected_node in self._protected_nodes:
            try:
                obs_stat = lstat(node_str)
            except OSError:
                return False
            mode = obs_stat.st_mode
            if (
                obs_stat.st_dev,
                obs_stat.st_ino,
                obs_stat.st_uid,
                mode,
                readlink(node_str) if is_lnk(mode) else "",
            ) != expected_node:
                return False
        if any(physical_chain(path) != chain for path, chain in self._partial_protected_chains):
            return False
        for path, chain in self.provenance_chains.items():
            current_chain = {row[0]: row[1:] for row in physical_chain(path)}
            if any(current_chain.get(row[0]) != row[1:] for row in chain):
                return False
            if path.is_symlink() and not any(row[0] == str(path) and row[-1] for row in chain):
                return False
        if any(path.exists() for path in self.uncreated_directories):
            return False

        def stat_id(path: Path) -> Optional[tuple[int, int]]:
            if cache is not None and path in cache.stat_ids:
                return cache.stat_ids[path]
            try:
                st = path.stat()
                val: Optional[tuple[int, int]] = (st.st_dev, st.st_ino)
            except OSError:
                val = None
            if cache is not None:
                cache.stat_ids[path] = val
            return val

        protected_ids: Optional[set[tuple[int, int]]] = None
        for output, chain in self.output_chains.items():
            if any(parent.is_symlink() for parent in (output, *output.parents)):
                return False
            current = dict(
                (row[0], row[1:])
                for row in physical_chain(output if output in self.directories else output.parent)
            )
            if any(current.get(row[0]) != row[1:] for row in chain):
                return False
            try:
                out_stat = output.lstat()
            except FileNotFoundError:
                continue
            except OSError:
                return False
            if stat.S_ISLNK(out_stat.st_mode):
                return False
            if stat.S_ISDIR(out_stat.st_mode) != (output in self.directories):
                return False
            if out_stat.st_uid != os.geteuid():
                return False
            if protected_ids is None:
                protected_ids = {
                    pid for path in self.protected if (pid := stat_id(path)) is not None
                }
            if (out_stat.st_dev, out_stat.st_ino) in protected_ids:
                return False
        observations = (
            (self.baseline, raw_observed),
            (self.footprint_baseline, footprint_observed),
        )
        for baseline, observed in observations:
            if set(observed) != set(baseline):
                return False
            for root, (digest, entries) in observed.items():
                old_digest, old_entries = baseline[root]
                if digest in {"missing", "not_directory"}:
                    return False
                if digest == old_digest and entries == old_entries:
                    continue
                old = dict(old_entries)
                current_entries = dict(entries)
                if any(current_entries.get(name) != target for name, target in old.items()):
                    return False
                if old_digest != "absent" and digest == "absent":
                    return False
                if (
                    old_digest == "absent"
                    and digest != "absent"
                    and Path(root) not in self.directories
                ):
                    return False
                for name, target in entries:
                    if name in old:
                        continue
                    path = Path(root) / name
                    if target:
                        return False
                    if path in self.files:
                        try:
                            entry_stat = path.lstat()
                        except FileNotFoundError:
                            # Declared transient file (e.g. owner.json.tmp / pending.json.tmp)
                            # atomically renamed away after directory enumeration.
                            continue
                        except OSError:
                            return False
                        if not stat.S_ISREG(entry_stat.st_mode):
                            return False
                    elif path in self.directories:
                        if not path.is_dir() or path.is_symlink():
                            return False
                    else:
                        return False
        return True


class _RuntimeInputValidator(InputValidator):
    def __init__(self, view: _RuntimeNamespaceView, owner: Any) -> None:
        from .code_index import _JobRuntimeOutputs

        if not isinstance(owner, _JobRuntimeOutputs) or view not in owner._all_namespace_views:
            raise ValueError("job_runtime_output_factory_validator_required")
        owner._issued()
        super().__init__(view.excludes)
        self.view = view
        self.owner = owner

    def searches(self, expected: Any) -> bool:
        # Never hold a jobs.db BEGIN IMMEDIATE lock across native_current() or
        # the namespace walk (owner._lock + view.current can take tens of ms
        # and starve the owner heartbeat under 48 concurrent validator threads).
        # Verify the live attempt binding at entry and exit; any enclosing
        # same-thread writer()/sql_writer() transaction is still borrowed
        # transparently by binding().
        with self.owner.binding():
            pass
        if not self.owner.native_current():
            return False
        with self.owner._lock:
            if not self.view.current(expected):
                return False
        if not self.owner.native_current():
            return False
        with self.owner.binding():
            pass
        return True
