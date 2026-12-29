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
from functools import lru_cache
from itertools import chain
from pathlib import Path
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    NoReturn,
    Optional,
    Sequence,
    Tuple,
)

from .directory_changes import DirectoryJournal
from .directory_membership import (
    DirectoryListing,
    DirectoryTable,
    project_directory,
    read_directory,
)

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
    from ..common.portable import normalize_bundle_path

    result: Dict[str, str] = {}
    for key in CLANG_ENVIRONMENT_KEYS:
        if key in os.environ:
            result[key] = os.pathsep.join(
                normalize_bundle_path(part) for part in os.environ[key].split(os.pathsep) if part
            )
    return result


def bitcode_environment(environment: Mapping[str, str]) -> Dict[str, str]:
    from ..common.portable import normalize_bundle_path

    result: Dict[str, str] = {}
    for key in BITCODE_ENVIRONMENT_KEYS:
        if key in environment:
            result[key] = os.pathsep.join(
                normalize_bundle_path(part) for part in environment[key].split(os.pathsep) if part
            )
    return result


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


_OUTPUT_PATH_FLAGS_WITH_ARG = frozenset({"-o", "-MF", "-MT", "-MQ", "-MJ"})
_OUTPUT_PATH_FLAGS_STANDALONE = frozenset({"-MD", "-MMD", "-MP"})


def strip_non_semantic_compiler_arguments(arguments: Sequence[str]) -> List[str]:
    """Remove output-object and depfile path flags that do not affect TU semantics.

    Preserves every preprocessor, include-search, target/ABI, language-standard,
    code-generation, optimization, PIC, warning, and response-file argument.
    """
    normalized: List[str] = []
    skip_next = False
    for raw in arguments:
        arg = str(raw)
        if skip_next:
            skip_next = False
            continue
        if arg in _OUTPUT_PATH_FLAGS_WITH_ARG:
            skip_next = True
            continue
        if arg in _OUTPUT_PATH_FLAGS_STANDALONE:
            continue
        if len(arg) > 2 and any(
            arg.startswith(flag) for flag in _OUTPUT_PATH_FLAGS_WITH_ARG
        ):
            continue
        normalized.append(arg)
    return normalized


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


def semantic_command_identity(row: Mapping[str, Any], base: Path) -> Dict[str, Any]:
    """Command identity stripped only of output-object and depfile path flags."""
    ident = command_identity(row, base)
    ident["arguments"] = strip_non_semantic_compiler_arguments(ident["arguments"])
    return ident


def dependency_snapshot(paths: Iterable[Path]) -> Dict[str, str]:
    return {str(path): file_digest(path) for path in sorted({Path(p).resolve() for p in paths})}


def include_search_roots(
    arguments: Sequence[str], directory: Path, dependencies: Iterable[str] = (),
    *, dependencies_resolved: bool = False,
    resolve_cache: dict[Path, Path] | None = None,
) -> List[Path]:
    def _resolve(target: Path) -> Path:
        if resolve_cache is None:
            return target.resolve()
        cached = resolve_cache.get(target)
        if cached is None:
            cached = target.resolve()
            resolve_cache[target] = cached
        return cached

    parents = {Path(path).parent for path in dependencies}
    roots = parents if dependencies_resolved else {_resolve(path) for path in parents}
    roots.add(_resolve(directory))
    for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"):
        roots.update(
            _resolve(Path(part)) for part in os.environ.get(key, "").split(os.pathsep) if part
        )
    expanded = list(arguments)
    response_seen = set()
    for argument in expanded:
        if argument.startswith("@"):
            path = Path(argument[1:])
            path = _resolve(path if path.is_absolute() else directory / path)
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
            roots.add(_resolve(path if path.is_absolute() else directory / path))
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


class _LookupBatches:
    """Share one name set and one difference operation across equivalent roots."""

    def __init__(self) -> None:
        self._known: dict[Path, frozenset[str]] = {}

    def pending(self, roots: Iterable[Path], names: set[str]) -> Iterator[tuple[Path, set[str]]]:
        if not names:
            return
        groups: dict[frozenset[str], list[Path]] = {}
        empty: frozenset[str] = frozenset()
        for root in dict.fromkeys(roots):
            groups.setdefault(self._known.get(root, empty), []).append(root)
        for known, group in groups.items():
            missing = names - known
            if not missing:
                continue
            updated = known.union(missing)
            for root in group:
                # Only completed roots can be used by a subsequent context.
                yield root, missing
                self._known[root] = updated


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
    ordered_roots: list[Path] | None = None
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
                ordered_roots.append(Path(row["path"]))
    try:
        if any(not isinstance(root, str) for root in roots):
            return False
        search_roots = [Path(root) for root in roots]
        if any(not root.is_absolute() for root in search_roots):
            return False
        cache = _ACTIVE_PASS_CACHE.get()
        absent = cache.negative_probes if cache is not None else _LookupBatches()
        present: set[Path] = cache.positive_probes if cache is not None else set()
        search_names: set[str] = set()
        direct: dict[Path, set[str]] = {}
        after_origin: dict[int, set[str]] = {}
        origins: dict[Path, int | None] = {}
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
                if not target.is_absolute() or (target not in present and not target.is_file()):
                    return False
                present.add(target)
            else:
                including = Path(query.get("including_file", ""))
                if not including.is_absolute():
                    return False
                if name.is_absolute():
                    direct.setdefault(Path(), set()).add(str(name))
                    continue
                if mode is not None and mode.get("operator") == "__has_include_next":
                    assert ordered_roots is not None
                    if including not in origins:
                        origins[including] = next(
                            (
                                offset
                                for offset, root in enumerate(ordered_roots)
                                if including.is_relative_to(root)
                            ),
                            None,
                        )
                    origin = origins[including]
                    if origin is not None:
                        after_origin.setdefault(origin, set()).add(str(name))
                        continue
                    # Unknown include-next origins retain the all-roots check.
                elif not query["angled"]:
                    direct.setdefault(including.parent, set()).add(str(name))
                search_names.add(str(name))
        # Select the search range first, then share work on exactly those roots.
        groups: list[tuple[Iterable[Path], set[str]]] = [(search_roots, search_names)]
        groups.extend(((root,), names) for root, names in direct.items())
        if ordered_roots is not None:
            groups.extend(
                (ordered_roots[origin + 1 :], names) for origin, names in after_origin.items()
            )
        for directories, names in groups:
            for directory, pending in absent.pending(directories, names):
                for filename in pending:
                    try:
                        if stat.S_ISREG((directory / filename).stat().st_mode):
                            return False
                    except (FileNotFoundError, NotADirectoryError):
                        pass
        return True
    except (OSError, TypeError, ValueError):
        return False


def _nested_roots(roots: Sequence[Path]) -> bool:
    """Sorted, separator-terminated keys put a parent next to its first child."""
    if len(roots) < 2:
        return False
    keys = sorted({_normalize_raw_path(p).rstrip(os.sep) + os.sep for p in roots})
    return any(child.startswith(parent) for parent, child in zip(keys, keys[1:]))


def search_directories_snapshot(
    roots: Iterable[Path], *, exclude_paths: Iterable[Path] = ()
) -> Dict[str, str]:
    """Track include search membership, including newly created shadow headers.

    Only names/link targets are scanned here; dependency contents have their own
    hashes. Missing/unreadable roots disable persistent reuse conservatively.
    """
    paths = tuple(roots)
    if _nested_roots(paths):
        values = _ValidationPassCache().directory_digests(paths, tuple(exclude_paths))
        return dict(values.values())
    return {
        resolved: walk.digest
        for _, resolved, walk in _search_membership_by_raw(paths, exclude_paths=exclude_paths)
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


_Entries = tuple[tuple[str, str], ...] | DirectoryListing
_Membership = tuple[str, _Entries]
_PhysicalNode = tuple[str, int, int, int, int, str]
_PhysicalChain = tuple[_PhysicalNode, ...]


class _RootWalk(NamedTuple):
    digest: str
    entries: _Entries
    directory_links: frozenset[str]


class _SearchExclusions:
    """Index a view's physical excludes by ancestor once, outside the root loop."""

    def __init__(self, paths: tuple[str, ...], resolutions: dict[str, Path]) -> None:
        with _FS_IO_GATE.high():
            for name in paths:
                if name not in resolutions:
                    resolutions[name] = Path(name).resolve()
        resolved = {resolutions[name] for name in paths}
        self.paths = frozenset(str(path) for path in resolved)
        below: dict[str, set[str]] = {}
        for path in resolved:
            for parent in path.parents:
                below.setdefault(str(parent), set()).add(str(path))
        self.below = {root: frozenset(names) for root, names in below.items()}


class _RootMemberships:
    """Share listings only when every exclusion affecting this walk agrees."""

    def __init__(self, resolved: str) -> None:
        self.resolved = resolved
        self.directory_links: set[str] = set()
        self.digests: dict[frozenset[str], str] = {}
        self.listings: dict[frozenset[str], _Membership] = {}
        self.by_digest: dict[str, _Membership] = {}

    def key(self, exclusions: _SearchExclusions, directories: DirectoryTable) -> frozenset[str]:
        # The walker can also prune a directory symlink by its external target.
        # Include targets even when the first view omitted the link itself.
        local = exclusions.below.get(self.resolved, frozenset())
        if local and (directory := directories.get(self.resolved)) is not None:
            # A missing direct child cannot suppress an ancestor's name.
            # Deeper excludes can, even if the leaf itself does not exist.
            local = frozenset(
                path
                for path in local
                if os.path.dirname(path) != self.resolved
                or directory.contains(os.path.basename(path))
            )
        if self.directory_links:
            return local.union(self.directory_links.intersection(exclusions.paths))
        return local

    def retain_listing(
        self, key: frozenset[str], walk: _RootWalk, baseline: _Membership | None
    ) -> None:
        # Compare fresh results before sharing storage across different local
        # filters or with the baseline. This avoids retaining two full copies
        # of every unchanged listing for the duration of a validation pass.
        entry = self.by_digest.get(walk.digest)
        if entry is None and baseline is not None and baseline[0] == walk.digest:
            entry = baseline
        if entry is None or entry[1] != walk.entries:
            entry = (walk.digest, walk.entries)
        self.by_digest[walk.digest] = entry
        self.listings[key] = entry


class _ValidationPassCache:
    """Ephemeral thread-local per-pass filesystem cache; never persisted across boundaries."""

    __slots__ = (
        "files",
        "negative_probes",
        "positive_probes",
        "physical_chains",
        "plain_directories",
        "exclusions",
        "exclusion_paths",
        "memberships",
        "search_rows",
        "digest_rows",
        "accepted_memberships",
        "output_stats",
        "verified_views",
    )

    def __init__(self) -> None:
        self.files: Dict[str, str] = {}
        self.negative_probes = _LookupBatches()
        self.positive_probes: set[Path] = set()
        self.physical_chains: dict[Path, _PhysicalChain] = {}
        self.plain_directories: dict[str, bool] = {}
        self.exclusions: dict[tuple[str, ...], _SearchExclusions] = {}
        self.exclusion_paths: dict[str, Path] = {}
        self.memberships: dict[str, _RootMemberships] = {}
        self.search_rows = DirectoryTable()
        self.digest_rows = DirectoryTable(limit=65_536)
        self.accepted_memberships: dict[tuple[object, str, int], _Membership] = {}
        self.output_stats: dict[Path, os.stat_result | None] = {}
        self.verified_views: dict[object, bool] = {}

    def physical_chain(self, path: Path) -> _PhysicalChain:
        if path not in self.physical_chains:
            self.physical_chains[path] = _physical_chain(path, self.physical_chains)
        return self.physical_chains[path]

    def plain_directory(self, directory: str) -> bool:
        """Check each shared parent just once for scattered single-name lookups."""
        pending = []
        while directory not in self.plain_directories:
            pending.append(directory)
            parent = os.path.dirname(directory)
            if parent == directory:
                break
            directory = parent
        plain = self.plain_directories.get(directory, True)
        for component in reversed(pending):
            if plain:
                try:
                    plain = stat.S_ISDIR(os.lstat(component).st_mode)
                except OSError:
                    plain = False
            self.plain_directories[component] = plain
        return plain

    def output_stat(self, path: Path) -> os.stat_result | None:
        if path not in self.output_stats:
            try:
                self.output_stats[path] = path.lstat()
            except FileNotFoundError:
                # A declared temporary file can disappear after enumeration.
                self.output_stats[path] = None
        return self.output_stats[path]

    def search_membership(
        self,
        roots: Iterable[str],
        *,
        exclude_paths: tuple[Path, ...] = (),
        baseline: Mapping[str, _Membership] | None = None,
    ) -> dict[str, _Membership]:
        return {
            root.resolved: root.listings[key]
            for _, root, key in self._search_roots(
                roots, exclude_paths, keep_entries=True, baseline=baseline
            )
        }

    def directory_digests(
        self, roots: Iterable[Path], exclude_paths: tuple[Path, ...]
    ) -> dict[str, tuple[str, str]]:
        """Share only digests when checking receipts before creating runtime views."""
        return {
            raw: (root.resolved, root.digests[key])
            for raw, root, key in self._search_roots(roots, exclude_paths, keep_entries=False)
        }

    def _search_roots(
        self,
        roots: Iterable[str | Path],
        exclude_paths: tuple[Path, ...],
        *,
        keep_entries: bool,
        baseline: Mapping[str, _Membership] | None = None,
    ) -> Iterator[tuple[str, _RootMemberships, frozenset[str]]]:
        raw_excludes = tuple(sorted({_normalize_raw_path(p) for p in exclude_paths}))
        if raw_excludes not in self.exclusions:
            self.exclusions[raw_excludes] = _SearchExclusions(raw_excludes, self.exclusion_paths)
        exclusions = self.exclusions[raw_excludes]
        directories = self.search_rows if keep_entries else self.digest_rows
        for name in roots:
            raw = _normalize_raw_path(name)
            root = self.memberships.get(raw)
            if root is not None:
                key = root.key(exclusions, directories)
                if key in (root.listings if keep_entries else root.digests):
                    yield raw, root, key
                    continue
            # Directory observations from this pass must never be handed to a
            # later, concurrent caller via the standalone next-wave registry.
            with _FS_IO_GATE.high():
                path = Path(raw).resolve()
                resolved = str(path)
                walk = _walk_membership_root(
                    path, resolved, exclusions.paths, exclusions.below.keys(), False, directories
                )
            if root is None or root.resolved != resolved:
                root = self.memberships[raw] = _RootMemberships(resolved)
            root.directory_links.update(walk.directory_links)
            key = root.key(exclusions, directories)
            root.digests[key] = walk.digest
            if keep_entries:
                previous = baseline.get(resolved) if baseline is not None else None
                root.retain_listing(key, walk, previous)
            del walk  # Release a matching temporary listing before walking the next root.
            yield raw, root, key


_ACTIVE_PASS_CACHE: ContextVar[_ValidationPassCache | None] = ContextVar(
    "zscope_validation_pass_cache", default=None
)


@contextmanager
def validation_pass_cache(*, fresh: bool = False) -> Iterator[_ValidationPassCache]:
    """Share read-only filesystem checks within a single validation pass."""
    existing = _ACTIVE_PASS_CACHE.get()
    if existing is not None and not fresh:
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
        cache = _ACTIVE_PASS_CACHE.get()
        paths = [path for _, path in missing]
        if cache is None and _nested_roots(paths):
            cache = _ValidationPassCache()
        if cache is not None:
            computed = cache.directory_digests(paths, self.exclude_paths)
        else:
            computed = {
                raw: (resolved, walk.digest)
                for raw, resolved, walk in _search_membership_by_raw(
                    paths, exclude_paths=self.exclude_paths
                )
            }
        with self._lock:
            for raw_str, path in missing:
                norm_key = _normalize_raw_path(path)
                resolved_str, digest = computed[norm_key]
                self._paths.setdefault(raw_str, resolved_str)
                self._directories.setdefault(resolved_str, digest)
                result[resolved_str] = digest
            self.stats["directory_computations"] = self.stats.get(
                "directory_computations", 0
            ) + len(missing)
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


class _RuntimeLookupPaths:
    """Collect the union for a job after validating each context on its own."""

    def __init__(self) -> None:
        self.paths: set[Path] = set()
        self.cache: dict[str, dict[Any, Any]] = {}
        self.batches: dict[tuple[tuple[Path, Path], ...], _LookupBatches] = {}

    def add(self, context: Mapping[str, Any]) -> None:
        _collect_runtime_lookups(context, self)


def _runtime_lookup_candidates(
    context: Mapping[str, Any],
    *,
    path_caches: dict[str, dict[Any, Any]] | None = None,
) -> frozenset[Path]:
    collection = _RuntimeLookupPaths()
    if path_caches is not None:
        collection.cache = path_caches
        path_caches.setdefault("joined", {})
    collection.add(context)
    return frozenset(collection.paths)


def _collect_runtime_lookups(context: Mapping[str, Any], collection: _RuntimeLookupPaths) -> None:
    def refuse() -> NoReturn:
        raise ValueError("job_runtime_output_lookup_unverifiable")

    sdk_aliases: dict[Path, Path] = {}
    symlink_cache: dict[Path, bool] = collection.cache.setdefault("symlink", {})
    resolve_cache: dict[Path, Path] = collection.cache.setdefault("resolve", {})
    isfile_cache: dict[Path, bool] = collection.cache.setdefault("isfile", {})
    isdir_cache: dict[Path, bool] = collection.cache.setdefault("isdir", {})
    plain_cache: dict[tuple[Path, tuple[tuple[Path, Path], ...]], bool] = (
        collection.cache.setdefault("plain", {})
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
        include_search_roots(
            command["arguments"],
            Path(command["directory"]),
            dependencies,
            resolve_cache=resolve_cache,
        )
    )
    if any(not plain(root) for root in roots):
        refuse()
    all_queries = [*ordinary, *modes]
    including_files: set[str] = set()
    for row in all_queries:
        if not isinstance(row, dict) or not isinstance(row.get("including_file"), str):
            refuse()
        if row["including_file"] in including_files:
            continue
        including = Path(row["including_file"])
        if not plain(including) or not is_file(including) or str(including) not in dependencies:
            refuse()
        roots.add(
            including.parent
        )  # Conservative superset includes every real quote-stack location.
        including_files.add(row["including_file"])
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
    names: set[str] = set()
    parent_lookups: dict[str, set[Path]] = {}
    for row in all_queries:
        name = row.get("name")
        if (
            not isinstance(name, str)
            or not name
            or "\0" in name
            or type(row.get("angled")) is not bool
            or type(row.get("found")) is not bool
            or not isinstance(row.get("target_file"), str)
        ):
            refuse()
        # A target must be reachable from THIS context. Membership of the
        # job-wide union says nothing about a different context's roots.
        relative = Path(name)
        if relative.is_absolute():
            refuse()
        parts = relative.parts
        if ".." in parts:
            if name not in parent_lookups:
                parent_lookups[name] = {join_relative_include(root, name) for root in roots}
        else:
            names.add(name)
        if row["found"]:
            target = Path(row["target_file"])
            if not plain(target) or not is_file(target):
                refuse()
            if name in parent_lookups:
                if target not in parent_lookups[name]:
                    refuse()
            elif not parts:
                if target not in roots:
                    refuse()
            elif (
                len(target.parts) <= len(parts)
                or target.parts[-len(parts) :] != parts
                or target.parents[len(parts) - 1] not in roots
            ):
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
    # Union the names per root before joining. The common roots of hundreds
    # of views need no additional Path objects or temporary candidate sets.
    candidates = collection.paths if not sdk_aliases else set()
    joined = collection.cache.get("joined")
    if joined is not None:
        for root in roots:
            # Standalone callers still expect the exact per-context result.
            by_name = joined.setdefault(root, {})
            for name in names - by_name.keys():
                by_name[name] = root / name
            candidates.update(by_name[name] for name in names)
    else:
        batches = collection.batches.setdefault(aliases_key, _LookupBatches())
        for root, missing in batches.pending(roots, names):
            candidates.update(root / name for name in missing)
    for paths in parent_lookups.values():
        candidates.update(paths)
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
        collection.paths.update(candidates)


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
        self.result: tuple[str, _RootWalk] | None = None
        self.error: Optional[BaseException] = None


_WaveKey = tuple[str, tuple[str, ...], bool]
_MEMBERSHIP_STATE_LOCK = threading.Lock()
_MEMBERSHIP_ACTIVE: set[_WaveKey] = set()
_MEMBERSHIP_NEXT_WAVE: dict[_WaveKey, _MembershipWave] = {}


def _normalize_raw_path(path: Path | str) -> str:
    """Normalize path syntax without triggering realpath()/lstat() syscalls."""
    text = os.fspath(path)
    return os.path.normpath(text) if os.path.isabs(text) else os.path.abspath(text)


def _walk_membership_root(
    root: Path,
    root_str: str,
    excluded: AbstractSet[str],
    excluded_parents: AbstractSet[str],
    include_all_names: bool,
    directories: DirectoryTable | None = None,
) -> _RootWalk:
    if not root.is_dir():
        try:
            root.stat()
            state = "not_directory"
        except FileNotFoundError:
            state = "absent"
        except OSError:
            state = "missing"
        return _RootWalk(state, (), frozenset())
    direct: dict[str, set[str]] = {}
    if not include_all_names and root_str in excluded_parents:
        for name in excluded:
            parent, child = os.path.split(name)
            direct.setdefault(parent, set()).add(child)
    elif include_all_names:
        excluded = excluded_parents = frozenset()
    parts = []
    directory_links: set[str] = set()
    failed = False
    # Avoid retaining a recursive closure (and every listing) until a GC pass.
    pending = [(root_str, "")]
    while pending:
        current, prefix = pending.pop()
        try:
            directory = (
                directories.read(current)
                if directories is not None
                else read_directory(current, include_all_names)
            )
        except OSError:
            failed = True
            continue
        directory_links.update(target for _, target in directory.directory_links)
        hidden = direct.get(current, set())
        parts.append(
            project_directory(
                directory, prefix, current, excluded, excluded_parents, hidden, directories
            )
        )
        for name in reversed(directory.children):
            if name not in hidden:
                pending.append((os.path.join(current, name), f"{prefix}{name}/"))

    entries = DirectoryListing(parts)
    return _RootWalk("missing" if failed else entries.digest(), entries, frozenset(directory_links))


def _search_membership_singleflight(
    raw_root: str,
    raw_excl: tuple[str, ...],
    include_all_names: bool,
) -> tuple[str, _RootWalk]:
    """Run one root walk with leader-handoff next-wave coalescing.

    - The leader resolves the root and excludes under the I/O gate.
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

    result: tuple[str, _RootWalk] | None = None
    error: Optional[BaseException] = None
    try:
        with _FS_IO_GATE.high():
            resolved_root = Path(raw_root).resolve()
            resolved_root_str = str(resolved_root)
            excluded_paths = [Path(p).resolve() for p in raw_excl]
            excluded = {str(p) for p in excluded_paths}
            excluded_parents = {str(parent) for p in excluded_paths for parent in p.parents}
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
) -> Iterator[tuple[str, str, _RootWalk]]:
    """Yield one root at a time so digest-only callers can discard its entries."""
    raw_excl = tuple(sorted({_normalize_raw_path(p) for p in exclude_paths}))
    raw_roots = sorted({_normalize_raw_path(p) for p in roots})
    for raw in raw_roots:
        resolved, walk = _search_membership_singleflight(raw, raw_excl, include_all_names)
        yield raw, resolved, walk


def _search_membership(
    roots: Iterable[Path], *, exclude_paths: Iterable[Path] = (), include_all_names: bool = False
) -> dict[str, _Membership]:
    """The one original namespace walker, shared by raw and derived checks."""
    return {
        resolved: (walk.digest, walk.entries)
        for _, resolved, walk in _search_membership_by_raw(
            roots, exclude_paths=exclude_paths, include_all_names=include_all_names
        )
    }


def _physical_chain(path: Path, shared: dict[Path, _PhysicalChain] | None = None) -> _PhysicalChain:
    result: list[_PhysicalNode] = []
    tail: _PhysicalChain = ()
    prefixes = []
    for parent in chain((path,), path.parents):
        if shared is not None and parent != path:
            if parent in shared:
                tail = shared[parent]
                break
            prefixes.append((parent, len(result)))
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
    full = tuple(result) + tail
    if shared is not None:
        for parent, offset in prefixes:
            shared[parent] = full[offset:]
    return full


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


class _AbsentDirectory:
    """Group missing lookups by the first missing component under a real directory.

    An unfiltered, shallow listing also sees new links to excluded directories.
    Keep only the requested names, never another copy of all directory entries.
    """

    # Cap enumeration in a very large directory with only a few requested names.
    _ENTRIES_PER_LOOKUP = 32

    def __init__(self, directory: str, capture: _ValidationPassCache) -> None:
        self.directory = Path(directory)
        self.depth = len(self.directory.parts)
        self.parents = capture.physical_chain(self.directory)
        self._by_name: dict[str, Path | list[Path]] = {}
        self._children: dict[str, _AbsentDirectory] = {}
        self.no_match = False
        self.count = 0

    def has_plain_parents(self) -> bool:
        return len(self.parents) == self.depth and all(stat.S_ISDIR(row[4]) for row in self.parents)

    @staticmethod
    def _key(name: str) -> str:
        # Some Linux mounts fold case. A possible alias only triggers an exact
        # check, never a decision by spelling alone.
        folded = name.casefold()
        return name if folded == name else folded

    @staticmethod
    def missing_name(path: Path) -> bool:
        # The existing prefix is a chain of real directories. Keep an actual
        # lstat for each candidate so inaccessible or present names cannot be
        # treated as missing just because they weren't listed.
        try:
            os.lstat(path)
        except FileNotFoundError:
            return True
        except NotADirectoryError:
            pass
        return False

    def add(self, path: Path) -> None:
        name = self._key(path.parts[self.depth])
        previous = self._by_name.get(name)
        if previous is None:
            self._by_name[name] = path
        elif isinstance(previous, list):
            previous.append(path)
        else:
            self._by_name[name] = [previous, path]
        self.count += 1

    @staticmethod
    def _still_absent(paths: Path | list[Path]) -> bool:
        if isinstance(paths, Path):
            return _lookup_path_state(paths) == ("absent", str(paths))
        return all(_lookup_path_state(p) == ("absent", str(p)) for p in paths)

    def current(self, cache: _ValidationPassCache) -> bool:
        pending = [self]
        while pending:
            if not pending.pop()._check_level(cache, pending):
                return False
        return True

    def _check_level(self, cache: _ValidationPassCache, pending: list[_AbsentDirectory]) -> bool:
        limit = self._ENTRIES_PER_LOOKUP * self.count
        self.no_match = False
        matched = False
        try:
            if cache.physical_chain(self.directory) == self.parents:
                with os.scandir(self.directory) as entries:
                    for i, entry in enumerate(entries):
                        if i >= limit:
                            break
                        affected = self._by_name.get(self._key(entry.name))
                        if affected is None:
                            continue
                        matched = True
                        # An empty, newly created parent can cover thousands
                        # of missing names. Descend once, without treating a
                        # symlink, a case alias or a requested leaf as a parent.
                        if (
                            isinstance(affected, list)
                            and len(affected) > 2
                            and entry.is_dir(follow_symlinks=False)
                        ):
                            child = self._children.get(entry.name)
                            if child is None and all(
                                len(p.parts) > self.depth + 1 and p.parts[self.depth] == entry.name
                                for p in affected
                            ):
                                branch = _AbsentDirectory(entry.path, cache)
                                if branch.has_plain_parents():
                                    for path in affected:
                                        branch.add(path)
                                    child = self._children[entry.name] = branch
                            if child is not None:
                                pending.append(child)
                                continue
                        if not self._still_absent(affected):
                            return False
                    else:
                        self.no_match = not matched
                        return True
        except OSError:
            pass
        return all(self._still_absent(paths) for paths in self._by_name.values())


class _WatchedSearch:
    """A successful full validation of one job's active search receipts."""

    def __init__(
        self,
        journal: DirectoryJournal,
        views: tuple[_RuntimeNamespaceView, ...],
        cache: _ValidationPassCache,
    ) -> None:
        self.journal = journal
        self.views = frozenset(map(id, views))
        self.roots = tuple(cache.memberships)
        self.excludes = tuple(cache.exclusion_paths.items())
        self.clean_absences = {
            str(group.directory)
            for group in views[0].namespace._absent
            if group.no_match and str(group.directory) in journal.directories
        }
        # A link's external target can change its directory classification
        # without generating any event in the directory containing the link.
        self.linked = tuple(
            (path, rows) for path, rows in cache.search_rows.items() if rows.has_links
        )

    def accepts(self, namespace: _RuntimeNamespace, cache: _ValidationPassCache) -> bool:
        if self not in cache.verified_views:
            verified = False
            try:
                verified = self._check(namespace, cache)
            except (OSError, RuntimeError):
                pass
            finally:
                if not verified:
                    self.journal.close()
            cache.verified_views[self] = verified
        return cache.verified_views[self]

    def _check(self, namespace: _RuntimeNamespace, cache: _ValidationPassCache) -> bool:
        changed = self.journal.changes()
        if changed is None:
            return False
        for path in changed:
            parent, name = os.path.split(path)
            self.clean_absences.discard(parent)
            original = namespace._baseline_rows.get(parent)
            if original is not None and original.contains(name):
                return False
            # An unfiltered search root may enclose the run directory.
            # Previously absent names can only be gone temporaries or exact
            # registered files. Any directory change requires a new walk.
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                continue
            if (
                not stat.S_ISREG(info.st_mode)
                or namespace._output_paths.get(path) not in namespace.files
            ):
                return False
        for root in self.roots:
            if root in self.journal.directories:
                if not cache.plain_directory(root):
                    return False
            else:
                # A missing search root has no descriptor to watch.
                if str(Path(root).resolve()) != root:
                    return False
                try:
                    os.lstat(root)
                except FileNotFoundError:
                    continue
                return False
        for name, expected in self.excludes:
            if str(expected) == name and cache.plain_directory(os.path.dirname(name)):
                try:
                    if not stat.S_ISLNK(os.lstat(name).st_mode):
                        continue
                except FileNotFoundError:
                    continue
            if Path(name).resolve() != expected:
                return False
        return all(read_directory(path, False) == rows for path, rows in self.linked)


class _WatchedFootprint:
    """Track the complete run tree and every published result inode."""

    def __init__(
        self,
        root: Path,
        baseline: _Membership,
        directories: Iterable[Path],
        history: set[Path],
        journal: DirectoryJournal,
    ) -> None:
        self.root = root
        self.journal = journal
        self.pending: set[Path] = set()
        self.original = {os.path.join(root, name): target for name, target in baseline[1]}
        # Every directory in a valid footprint either already existed or was
        # explicitly declared. Watch them before the initial full census.
        for directory in self._directories(baseline):
            journal.watch_directory(directory)
        for path in directories:
            if path.is_relative_to(root) and path.is_dir():
                journal.watch_directory(str(path))
        for path in history:
            journal.watch_file(str(path))

    def _directories(self, membership: _Membership) -> Iterator[str]:
        entries = membership[1]
        if isinstance(entries, DirectoryListing):
            for part in entries.parts:
                yield (
                    os.path.join(self.root, part.prefix.rstrip("/"))
                    if part.prefix
                    else str(self.root)
                )

    def covers(self, observed: _Membership) -> bool:
        return self.journal.active and self.journal.directories.keys() == set(
            self._directories(observed)
        )

    def changed_outputs(
        self,
        outputs: Mapping[str, Path],
        history: set[Path],
        cache: _ValidationPassCache,
    ) -> set[Path] | None:
        """Return files needing identity checks. Uncertain deltas force a full census."""
        changed = self.journal.changes()
        if changed is None or not cache.plain_directory(str(self.root)):
            return None
        changed.update(map(str, self.pending))
        self.pending.clear()
        dirty: set[Path] = set()
        for name in changed:
            if name in self.journal.directories:
                return None
            path = outputs.get(name)
            if path is not None and path in history:
                self.journal.watch_file(name)
                dirty.add(path)
            try:
                observed = cache.output_stat(path or Path(name))
            except OSError:
                return None
            if observed is None:
                if name in self.original:
                    return None
                # Unregistered atomic-publisher temporaries can be gone by now.
            elif not stat.S_ISREG(observed.st_mode):
                return None
            elif name in self.original:
                if self.original[name]:
                    return None
            elif path is None:
                return None
        return dirty if self.journal.active else None


class _RuntimeNamespace:
    """The physical inputs and exact output declarations of one live job."""

    def __init__(
        self,
        protected: Iterable[Path],
        candidates: Iterable[Path],
        *,
        provenance: Iterable[Path] = (),
        footprint_roots: Iterable[Path] = (),
        result_directory: Path | None = None,
    ) -> None:
        self.protected = frozenset(protected)
        capture = _ValidationPassCache()
        self._capture: _ValidationPassCache | None = capture
        self._baseline_rows = capture.search_rows
        self._search: _WatchedSearch | None = None
        self._watch_search = False
        self.provenance_chains = {path: capture.physical_chain(path) for path in provenance}
        self.footprint_roots = tuple(footprint_roots)
        # An additional complete run-directory census never removes an entry
        # from the original raw receipt. It also catches unknown names when a
        # normal project cache exclude predates this live factory scope.
        self.footprint_baseline = _search_membership(self.footprint_roots, include_all_names=True)
        self._result_directory = result_directory
        self._watch_footprint = (
            result_directory is not None
            and self.footprint_roots == (result_directory.parent,)
            and str(result_directory.parent) in self.footprint_baseline
        )
        self._footprint: _WatchedFootprint | None = None
        self._fixed_outputs: set[Path] = set()
        self._history_files: set[Path] = set()
        self._last_indirect_ids: set[tuple[int, int]] = set()
        self.candidates = frozenset(candidates)
        self._exact: dict[Path, tuple[Any, ...]] = {}
        self._absent: list[_AbsentDirectory] = []
        self._single_names: list[tuple[str, Path]] = []
        self.files: set[Path] = set()
        self.directories: set[Path] = set()
        self.uncreated_directories: set[Path] = set()
        self.output_chains: dict[Path, _PhysicalChain] = {}
        self._output_paths: dict[str, Path] = {}
        self._parents: dict[Path, _PhysicalChain] = {}
        self._protected_ids: set[tuple[int, int]] = set()
        self._indirect_inputs: list[Path] = []
        # Keep each shared ancestor only once, retaining incomplete chains in full.
        protected_nodes: dict[str, tuple[int, int, int, int, str]] = {}
        partial_protected: list[tuple[Path, _PhysicalChain]] = []
        for path in self.protected:
            chain = self.provenance_chains.get(path)
            if chain is None:
                chain = _physical_chain(path, capture.physical_chains)
            # Ordinary inputs are already pinned node by node. Index their
            # original identities once, and keep resolving links and incomplete
            # chains at each collision check.
            if (
                path.is_absolute()
                and ".." not in path.parts
                and len(chain) == len(path.parts)
                and all(not stat.S_ISLNK(row[4]) for row in chain)
            ):
                self._protected_ids.add((chain[0][1], chain[0][2]))
            else:
                self._indirect_inputs.append(path)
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

    def capture_view(
        self, raw: Mapping[str, str], excludes: tuple[Path, ...]
    ) -> dict[str, _Membership]:
        if self._capture is None:
            raise ValueError("job_runtime_output_namespace_already_issued")
        baseline = self._capture.search_membership(raw, exclude_paths=excludes)
        if {path: value[0] for path, value in baseline.items()} != raw:
            raise ValueError("job_runtime_output_raw_namespace_changed_before_issuance")
        if not raw or any(value in {"missing", "not_directory"} for value in raw.values()):
            raise ValueError("job_runtime_output_raw_namespace_unverifiable")
        return baseline

    def capture_candidates(self) -> None:
        """Partition the job-wide union once, independent of the number of views."""
        if self._capture is None:
            raise ValueError("job_runtime_output_namespace_already_issued")

        @lru_cache(maxsize=8192)
        def existing_parent(directory: str) -> str | None:
            while directory:
                try:
                    return directory if stat.S_ISDIR(os.lstat(directory).st_mode) else None
                except FileNotFoundError:
                    parent = os.path.dirname(directory)
                    if parent == directory:
                        break
                    directory = parent
                except OSError:
                    break
            return None

        groups: dict[str, list[Path]] = {}
        for path in self.candidates:
            if path.anchor == os.sep and ".." not in path.parts:
                directory = existing_parent(os.path.dirname(str(path)))
                if directory is not None:
                    groups.setdefault(directory, []).append(path)
                    continue
            self._exact[path] = _lookup_path_state(path)
        for name, paths in groups.items():
            if (
                len(paths) == 1
                and os.path.dirname(str(paths[0])) == name
                and self._capture.plain_directory(name)
                and _AbsentDirectory.missing_name(paths[0])
            ):
                self._single_names.append((name, paths[0]))
                continue
            group = _AbsentDirectory(name, self._capture) if len(paths) > 1 else None
            if group is None or not group.has_plain_parents():
                for path in paths:
                    self._exact[path] = _lookup_path_state(path)
                continue
            for path in paths:
                if group.missing_name(path):
                    group.add(path)
                else:
                    self._exact[path] = _lookup_path_state(path)
            if group.count:
                self._absent.append(group)
        # Only large searches can amortize the per-job watch setup.
        self._watch_search = (
            len(self.candidates) >= 65_536
            or sum(1 + len(rows.rows) for _, rows in self._capture.search_rows.items()) >= 4096
        )
        self._capture = None

    def close(self) -> None:
        if self._search is not None:
            self._search.journal.close()
            self._search = None
        self._watch_search = False
        self._drop_footprint()
        self._watch_footprint = False

    def _drop_footprint(self) -> None:
        if self._footprint is not None:
            self._footprint.journal.close()
            self._footprint = None

    def active_current(
        self, views: tuple[_RuntimeNamespaceView, ...], cache: _ValidationPassCache
    ) -> bool:
        """Validate the fixed active set. Navigation receipts stay independent."""
        if not views:
            return self.current(cache)
        if self._search is not None:
            if self._search.accepts(self, cache):
                return self.current(cache)
            self._search = None
        journal = DirectoryJournal.open() if self._watch_search else None
        if journal is None:
            self._watch_search = False
            return all(view.current(view.raw) for view in views)
        # Arm before observing each directory. Only a successful complete
        # validation can authorize subsequent incremental checks.
        cache.search_rows.before_read = journal.watch_directory
        try:
            # Observe the job-wide candidate union only after the last active
            # root has been armed, including roots private to later views.
            if not all(view._search_current(cache) for view in views) or not self.current(cache):
                return False
            if journal.active and all(
                root.resolved == raw for raw, root in cache.memberships.items()
            ):
                self._search = _WatchedSearch(journal, views, cache)
            else:
                self._watch_search = False
            return True
        finally:
            cache.search_rows.before_read = None
            if self._search is None:
                journal.close()

    def check_temporary_paths(
        self, directories: Mapping[Path, str], reports: Sequence[Path]
    ) -> None:
        """Reject collisions without materializing another union or all path ancestors."""
        prefixes = tuple(os.path.normcase(str(root)) + os.sep for root in directories)
        report_parents = {report.parent for report in reports}
        for path in chain(self.protected, self.candidates):
            if path in directories or os.path.normcase(str(path)).startswith(prefixes):
                for root, kind in directories.items():
                    if path.is_relative_to(root):
                        raise ValueError(f"job_runtime_output_lookup_{kind}_directory_overlap")
            if (
                report_parents
                and path.name.startswith(".report-")
                and path.name.endswith(".tmp")
                and path.parent in report_parents
            ):
                raise ValueError("job_runtime_output_lookup_report_temporary_overlap")

    def declare(self, path: Path, *, directory: bool = False) -> None:
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("job_runtime_output_path_not_exact")
        if any(parent.is_symlink() for parent in (path, *path.parents)):
            raise ValueError("job_runtime_output_symlink_path")
        if path.resolve() != path:
            raise ValueError("job_runtime_output_physical_path_not_exact")
        if path in self.protected:
            raise ValueError("job_runtime_output_input_overlap")
        try:
            observed = path.lstat()
        except FileNotFoundError:
            observed = None
        if observed is not None:
            if stat.S_ISLNK(observed.st_mode):
                raise ValueError("job_runtime_output_symlink_path")
            if (observed.st_dev, observed.st_ino) in self._protected_ids:
                raise ValueError("job_runtime_output_input_overlap")
            if (
                not directory
                and observed.st_nlink > 1
                and any(_same_entry(path, protected) for protected in self.protected)
            ):
                # An input could have been replaced with a different hard
                # link between the pre-publication check and registration.
                raise ValueError("job_runtime_output_input_overlap")
        for protected in self._indirect_inputs:
            if path == protected.resolve() or (
                observed is not None and _same_entry(path, protected)
            ):
                raise ValueError("job_runtime_output_input_overlap")
        if path in self.candidates:
            raise ValueError("job_runtime_output_lookup_conflict")
        if observed is not None and stat.S_ISDIR(observed.st_mode) != directory:
            raise ValueError("job_runtime_output_path_kind_conflict")
        if path in self.files or path in self.directories:
            if (path in self.directories) != directory:
                raise ValueError("job_runtime_output_redeclared_kind")
            return
        parent = path if directory else path.parent
        chain = _physical_chain(parent)
        previous = self._parents.get(parent)
        if previous is not None and previous != chain:
            # A previously absent directory can now exist. Never replace the
            # recorded identity of any component that already existed.
            if not set(previous).issubset(chain):
                raise ValueError("job_runtime_output_parent_changed_during_publish")
        if directory and observed is None:
            self.uncreated_directories.add(path)
        (self.directories if directory else self.files).add(path)
        if previous != chain:
            self._parents[parent] = chain
        self._output_paths[str(path)] = path
        self.output_chains[path] = self._parents[parent]
        if not directory and path.parent == self._result_directory:
            self._history_files.add(path)
            if self._footprint is not None:
                self._footprint.pending.add(path)
        else:
            self._fixed_outputs.add(path)

    def seal_created_directories(self) -> None:
        for path in tuple(self.uncreated_directories):
            if path.exists():
                if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.geteuid():
                    raise ValueError("job_runtime_output_directory_identity_unverifiable")
                chain = _physical_chain(path)
                if not set(self.output_chains[path]).issubset(chain):
                    raise ValueError("job_runtime_output_parent_changed_during_publish")
                self._parents[path] = self.output_chains[path] = chain
                self.uncreated_directories.remove(path)

    def current(self, cache: _ValidationPassCache) -> bool:
        if self._capture is not None:
            raise ValueError("job_runtime_output_namespace_not_issued")
        if self not in cache.verified_views:
            valid = False
            try:
                valid = self._current_uncached(cache)
            finally:
                # Never consume a change from the queue without completing all
                # associated identity checks, even if a later check raises.
                if not valid:
                    self._drop_footprint()
            cache.verified_views[self] = valid
        return cache.verified_views[self]

    def _outputs_to_check(self, cache: _ValidationPassCache) -> Iterable[Path] | None:
        if self._footprint is not None:
            dirty = self._footprint.changed_outputs(self._output_paths, self._history_files, cache)
            if dirty is not None:
                return chain(self._fixed_outputs, dirty)
            self._drop_footprint()
        if self._watch_footprint and (
            len(self._history_files) >= 16
            or len(self.footprint_baseline[str(self.footprint_roots[0])][1]) >= 256
        ):
            root = self.footprint_roots[0]
            journal = DirectoryJournal.open() if cache.plain_directory(str(root)) else None
            if journal is None:
                self._watch_footprint = False
            else:
                self._footprint = _WatchedFootprint(
                    root,
                    self.footprint_baseline[str(root)],
                    self.directories,
                    self._history_files,
                    journal,
                )
        footprint = _search_membership(self.footprint_roots, include_all_names=True)
        if not self.accepts(self.footprint_baseline, footprint, cache):
            return None
        if self._footprint is not None:
            if not self._footprint.covers(footprint[str(self._footprint.root)]):
                self._watch_footprint = False
                self._drop_footprint()
        return self.output_chains

    def _current_uncached(self, cache: _ValidationPassCache) -> bool:
        outputs = self._outputs_to_check(cache)
        if outputs is None:
            return False
        if any(_lookup_path_state(path) != state for path, state in self._exact.items()):
            return False
        for directory, path in self._single_names:
            if cache.plain_directory(directory):
                if not _AbsentDirectory.missing_name(path):
                    return False
            elif not _AbsentDirectory._still_absent(path):
                return False
        watched = self._search
        for group in self._absent:
            if (
                watched is not None
                and cache.verified_views.get(watched)
                and str(group.directory) in watched.clean_absences
                and cache.physical_chain(group.directory) == group.parents
            ):
                continue
            if not group.current(cache):
                return False

        physical_chain = cache.physical_chain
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
            observed_chain = physical_chain(path)
            if observed_chain == chain:
                continue
            current_chain = {row[0]: row[1:] for row in observed_chain}
            if any(current_chain.get(row[0]) != row[1:] for row in chain):
                return False
            if path.is_symlink() and not any(row[0] == str(path) and row[-1] for row in chain):
                return False
        if any(path.exists() for path in self.uncreated_directories):
            return False

        # Parent links and identities are properties of the directory, not
        # of each child result. A new link in a formerly missing component
        # must also invalidate the publication.
        for parent, expected in self._parents.items():
            current = physical_chain(parent)
            if any(stat.S_ISLNK(row[4]) for row in current):
                return False
            if current != expected and not set(expected).issubset(current):
                return False

        indirect_ids: set[tuple[int, int]] = set()
        for path in self._indirect_inputs:
            try:
                st = path.stat()
            except OSError:
                continue
            indirect_ids.add((st.st_dev, st.st_ino))
        uid = os.geteuid()
        if self._last_indirect_ids != indirect_ids:
            outputs = self.output_chains
        for output in outputs:
            try:
                out_stat = cache.output_stat(output)
            except OSError:
                return False
            if out_stat is None:
                continue
            if stat.S_ISLNK(out_stat.st_mode):
                return False
            if stat.S_ISDIR(out_stat.st_mode) != (output in self.directories):
                return False
            if out_stat.st_uid != uid:
                return False
            physical_id = (out_stat.st_dev, out_stat.st_ino)
            if physical_id in self._protected_ids or physical_id in indirect_ids:
                return False
        self._last_indirect_ids = indirect_ids
        return True

    def accepts(
        self,
        baseline: dict[str, _Membership],
        observed: dict[str, _Membership],
        cache: _ValidationPassCache,
    ) -> bool:
        return baseline.keys() == observed.keys() and all(
            self.accepts_root(root, baseline[root], entry, cache)
            for root, entry in observed.items()
        )

    def accepts_root(
        self, root: str, baseline: _Membership, observed: _Membership, cache: _ValidationPassCache
    ) -> bool:
        # Overlapping views share the exact captured and observed objects. Avoid
        # comparing a large directory listing once per view, even on a cache hit.
        key = (self, root, id(baseline))
        if cache.accepted_memberships.get(key) is observed:
            return True
        if observed[0] in {"missing", "not_directory"}:
            return False
        if observed != baseline and not self._only_declared_additions(
            root, baseline, observed, cache
        ):
            return False
        cache.accepted_memberships[key] = observed
        return True

    def _only_declared_additions(
        self, root: str, baseline: _Membership, observed: _Membership, cache: _ValidationPassCache
    ) -> bool:
        old_digest, old_entries = baseline
        digest, entries = observed
        if old_digest != "absent" and digest == "absent":
            return False
        if old_digest == "absent" and digest != "absent" and Path(root) not in self.directories:
            return False
        previous_rows: Iterable[tuple[str, str]] = old_entries
        current_rows: Iterable[tuple[str, str]] = entries
        if isinstance(old_entries, DirectoryListing) and isinstance(entries, DirectoryListing):
            previous_rows, current_rows = old_entries.differences(entries)
        old = dict(previous_rows)
        for name, target in current_rows:
            previous = old.pop(name, None)
            if previous is not None:
                if previous != target:
                    return False
                continue
            path = self._output_paths.get(os.path.join(root, name))
            if path is None or target:
                return False
            try:
                entry_stat = cache.output_stat(path)
            except OSError:
                return False
            if path in self.files:
                if entry_stat is not None and not stat.S_ISREG(entry_stat.st_mode):
                    return False
            elif entry_stat is None or not stat.S_ISDIR(entry_stat.st_mode):
                return False
        return not old


class _RuntimeNamespaceView:
    """A build's original search receipt and its job's shared path observations."""

    def __init__(
        self,
        raw: Mapping[str, str],
        excludes: Iterable[Path],
        protected: Iterable[Path] = (),
        candidates: Iterable[Path] = (),
        *,
        provenance: Iterable[Path] = (),
        footprint_roots: Iterable[Path] = (),
        namespace: _RuntimeNamespace | None = None,
    ) -> None:
        self.raw = dict(raw)
        self.excludes = tuple(excludes)
        if namespace is None:
            self.namespace = _RuntimeNamespace(
                protected, candidates, provenance=provenance, footprint_roots=footprint_roots
            )
        else:
            if protected or candidates or provenance or footprint_roots:
                raise ValueError("job_runtime_output_conflicting_namespace")
            self.namespace = namespace
        self.baseline = self.namespace.capture_view(self.raw, self.excludes)
        if namespace is None:
            self.namespace.capture_candidates()

    @property
    def files(self) -> set[Path]:
        return self.namespace.files

    def declare(self, path: Path, *, directory: bool = False) -> None:
        self.namespace.declare(path, directory=directory)

    def seal_created_directories(self) -> None:
        self.namespace.seal_created_directories()

    def _search_current(self, cache: _ValidationPassCache) -> bool:
        cache.search_rows.baseline = self.namespace._baseline_rows
        observed = cache.search_membership(
            self.raw, exclude_paths=self.excludes, baseline=self.baseline
        )
        return self.namespace.accepts(self.baseline, observed, cache)

    def current(self, expected: Any) -> bool:
        if expected != self.raw:
            return False
        cache = _ACTIVE_PASS_CACHE.get() or _ValidationPassCache()
        if self not in cache.verified_views:
            watched = self.namespace._search
            if (
                watched is not None
                and id(self) in watched.views
                and watched.accepts(self.namespace, cache)
            ):
                return self.namespace.current(cache)
            cache.verified_views[self] = self._search_current(cache) and self.namespace.current(
                cache
            )
        return cache.verified_views[self]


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
