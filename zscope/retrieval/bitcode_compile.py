"""Per-TU compiler operation and dependency-complete artifact validation."""

from __future__ import annotations

import hashlib
import re
import stat
import subprocess
import threading
import tempfile
import time
import logging
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional

from .indexing_identity import (
    atomic_json,
    command_identity,
    bitcode_environment,
    digest_json,
    file_digest,
    parse_depfile,
    include_search_roots,
    compiler_search_directories,
    include_probes_current,
    InputValidator,
)
from .clang_fact_storage import FactDictionary, wire_records
from .indexing_runtime import run_process
from .compiler_compat import (
    POLICY_VERSION,
    POLICY_DIGEST,
    MAX_ATTEMPTS,
    expand_arguments,
    adjust_arguments,
    unknown_options,
    new_report,
    ADAPTER_DIGEST,
    gllvm_diagnostic_environment,
    compiler_diagnostics,
)

logger = logging.getLogger(__name__)


class BitcodeInputValidator(InputValidator):
    _literal_next = re.compile(
        rb"^[ \t]*#[ \t]*(?:if|elif)[ \t]+[^\r\n]*?"
        rb"\b__has_include_next[ \t]*\([ \t]*<([A-Za-z0-9_.+/-]+)>[ \t]*\)",
        re.MULTILINE,
    )

    def __init__(self, exclude_paths: Iterable[Path]):
        super().__init__(exclude_paths)
        self._probe_targets: Dict[str, str] = {}
        self._resource_directories: Dict[str, str] = {}
        self._compiled_dependencies: Dict[str, str] = {}
        self._dependency_paths: Dict[Path, tuple[tuple[int, int, int, int, int], Path]] = {}
        # Compiler processes remain parallel while a single reader handles
        # the shared filesystem and Python work for dependency receipts.
        self.receipt_slots = threading.Lock()

    def resolve_dependency(self, path: Path) -> tuple[Path, tuple[int, int, int, int, int]]:
        version = _file_version(path)
        previous = self._dependency_paths.get(path)
        if previous is not None and previous[0] == version:
            physical = previous[1]
            if path == physical or _file_version(physical) == version:
                return physical, version
        physical = path.resolve(strict=True)
        if physical != path and _file_version(physical) != version:
            raise OSError(f"dependency changed while resolving {path}")
        self._dependency_paths[path] = (version, physical)
        return physical, version

    def compiled_dependency_digest(
        self,
        path: Path,
        started: int,
        *,
        version: Optional[tuple[int, int, int, int, int]] = None,
    ) -> Optional[str]:
        if version is None:
            version = _file_version(path)
        if max(version[-2:]) > started:
            return None

        def snapshot() -> str:
            digest = file_digest(path)
            return digest if _file_version(path) == version else "missing"

        key = str(path) + "\0" + repr(version)
        digest = self._cached("compiled_dependency", self._compiled_dependencies, key, snapshot)
        return digest if digest != "missing" else None

    def resource_directory(self, compiler: str, environment: Mapping[str, str]) -> str:
        def resolve() -> str:
            try:
                result = subprocess.run(
                    [compiler, "-print-resource-dir"],
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=10,
                )
                directory = Path(result.stdout.strip())
                return str(directory.resolve(strict=True)) if directory.is_absolute() else ""
            except (OSError, subprocess.SubprocessError, ValueError):
                return ""

        return self._cached("resource_dir", self._resource_directories, compiler, resolve)

    def forwarding_probes_current(
        self,
        dependencies: Mapping[str, str],
        search: List[Path],
        compiler: str,
        environment: Mapping[str, str],
    ) -> bool:
        positions = {root: index for index, root in enumerate(search)}
        for filename, digest in dependencies.items():

            def targets() -> str:
                contents = Path(filename).read_bytes()
                if hashlib.sha256(contents).hexdigest() != digest:
                    return "?"
                contents = re.sub(rb"\\\r?\n", b"", contents)
                count = contents.count(b"__has_include")
                if not count:
                    return ""
                matches = self._literal_next.findall(contents)
                return (
                    "\n".join(match.decode("ascii") for match in matches)
                    if len(matches) == count
                    else "?"
                )

            result = self._cached(
                "probe_scan", self._probe_targets, filename + "\0" + digest, targets
            )
            if not result:
                continue
            if result == "?":
                return False
            path = Path(filename)
            resource = self.resource_directory(compiler, environment)
            if not resource:
                return False
            include_root = (Path(resource) / "include").resolve(strict=True)
            if not path.is_relative_to(include_root) or path.parent not in positions:
                return False
            for ancestor in (include_root, *include_root.parents):
                info = ancestor.stat()
                if info.st_mode & stat.S_IWOTH and (
                    ancestor == include_root or not info.st_mode & stat.S_ISVTX
                ):
                    return False
            remaining = search[positions[path.parent] + 1 :]
            for header in result.splitlines():
                if Path(header).is_absolute() or ".." in Path(header).parts:
                    return False
                target = next(
                    (root / header for root in remaining if (root / header).is_file()), None
                )
                if target is None or str(target.resolve()) not in dependencies:
                    return False
        return True


def _matching_native_probes(
    receipt: Mapping[str, Any],
    *,
    arguments: List[str],
    search: List[Path],
    dependencies: Dict[str, str],
    validator: BitcodeInputValidator,
    compiler: str,
    environment: Mapping[str, str],
    stderr: str,
) -> Optional[Dict[str, Any]]:
    lookups = receipt.get("include_lookups") or {}
    probes = receipt.get("include_probes")
    effective = receipt.get("argument_adjustments", {}).get("effective_arguments", [])
    version = receipt.get("tool", {}).get("capability", {}).get("clang_version")
    database = receipt.get("compilation_database") or {}
    if (
        not effective
        or effective[1:] != arguments[1:]
        or receipt.get("dependencies") != dependencies
        or lookups.get("complete") is not True
        or not version
        or not re.search(r"\bclang version " + re.escape(version) + r"(?:\s|$)", stderr)
        or [entry.get("path") for entry in lookups.get("search_directories", [])]
        != [str(p) for p in search]
        or not database.get("path")
        or not validator.dependencies({database["path"]: database.get("sha256")})
        or validator.resource_directory(compiler, environment) != lookups.get("resource_directory")
        or not include_probes_current(probes, lookups)
    ):
        return None
    return {"include_probes": probes, "include_lookups": lookups}


def _fresh_native_probes(
    builder: Any, source: Path, directory: Path, arguments: List[str],
    dependencies: Dict[str, str], search: List[Path], stderr: str,
    compiler: str, environment: Mapping[str, str], started: int, deadline: Optional[float],
) -> Optional[Dict[str, Any]]:
    """Re-evaluate probes with the effective bitcode command and the same inputs."""
    tool = builder._native_probe_tool()
    if tool is None:
        return None
    executable, capability = tool
    version = capability.get("clang_version")
    if (
        not version
        or not re.search(r"\bclang version " + re.escape(version) + r"(?:\s|$)", stderr)
        or any(arg.startswith(("-include-pch", "-fmodule", "-include-pth", "-ivfsoverlay"))
               for arg in arguments)
    ):
        return None
    remaining = min(30.0, deadline - time.monotonic()) if deadline else 30.0
    if remaining <= 0:
        return None
    try:
        resource = builder._input_validator.resource_directory(compiler, environment)
        if not resource:
            return None
        resource_include = (Path(resource) / "include").resolve(strict=True)
        if resource_include not in search:
            return None
        native_arguments = arguments
        if not any(arg == "-resource-dir" or arg.startswith("-resource-dir=") for arg in arguments):
            # The indexer and compiler may be installed at different prefixes.
            # Set the resource directory already observed by the compiler.
            native_arguments = [arguments[0], "-resource-dir", resource, *arguments[1:]]
        with tempfile.TemporaryDirectory(prefix="native-probes-", dir=builder.output_dir) as temp:
            folder = Path(temp)
            job = folder / "job.json"
            output = folder / "facts.jsonl.gz"
            atomic_json(job, {
                "source": str(source), "directory": str(directory), "root": str(builder.source_root),
                "arguments": native_arguments, "excludes": [str(builder.source_root)],
            })
            result = run_process(
                [executable, "--job", str(job), "--output", str(output), "--compress", "gzip"],
                cwd=directory, output_prefix=folder / "probe", env=environment, timeout=remaining,
                memory_limit_mb=builder.compile_memory_mb, cancel=builder.cancel,
                label="bitcode-native-probes:" + str(source), log_level=logging.DEBUG,
            )
            if result.returncode or any(result.metrics.get(key) for key in (
                "timed_out", "memory_exceeded", "cancelled",
            )):
                return None
            header: Dict[str, Any] = {}
            footer: Dict[str, Any] = {}
            footer_dictionary: Optional[FactDictionary] = None
            for ordinal, (row, dictionary) in enumerate(wire_records(output)):
                if ordinal == 0:
                    header = row
                footer = row
                footer_dictionary = dictionary
            if not header or not footer:
                return None
            if footer_dictionary is not None:
                footer = footer_dictionary.hydrate(footer)
        if (
            header.get("protocol") != capability["protocol"]
            or header.get("clang_version") != version
            or footer.get("kind") != "complete"
            or not footer.get("success")
            or not footer.get("dependencies_complete")
            or footer.get("dependency_digests") != dependencies
            or footer.get("argument_adjustments", {}).get("effective_arguments") != native_arguments
        ):
            return None
        probes = footer["include_probes"]
        lookups = footer["include_lookups"]
        if not lookups.get("complete"):
            # LibTooling gives the explicit -include stddef.h directive an
            # artificial source location. Require its positively resolved
            # target to appear in this compilation's dependency manifest.
            unknown = [row for row in lookups["queries"] if not row["including_file"]]
            forced = [arguments[index + 1] for index, arg in enumerate(arguments[:-1])
                      if arg == "-include"]
            if (
                lookups.get("unsupported_reasons") != ["unknown_including_file"]
                or forced != ["stddef.h"]
                or len(unknown) != 1
                or unknown[0]["directive"] != "include"
                or unknown[0]["name"] != "stddef.h"
                or unknown[0]["source_spelling"] != '"stddef.h"'
                or not unknown[0]["found"]
                or unknown[0]["target_file"] not in dependencies
            ):
                return None
        if (
            [entry["path"] for entry in lookups["search_directories"]] != [str(p) for p in search]
            or lookups["resource_directory"] != resource
            or not include_probes_current(probes, lookups)
        ):
            return None
        # Both compiler runs must have observed the same search membership.
        # Reject roots modified since compilation, even if names were restored.
        roots = set(search) | {Path(path).parent for path in dependencies}
        if any(root.stat().st_ctime_ns > started for root in roots):
            return None
        for query, lookup in zip(probes["queries"], lookups["probe_lookups"], strict=True):
            owner = Path(query["including_file"])
            if str(owner) not in dependencies:
                return None
            if query["found"]:
                if query["target_file"] not in dependencies:
                    return None
                continue
            name = Path(query["name"])
            if (
                lookup["operator"] != "__has_include_next"
                or name.name != query["name"]
                or owner.parent != resource_include
                or owner.parent not in search
                or not query["angled"]
            ):
                return None
            candidate_roots = search[search.index(owner.parent) + 1:]
            for root in candidate_roots:
                try:
                    (root / name).lstat()
                    return None
                except FileNotFoundError:
                    continue
        return {"include_probes": probes, "include_lookups": lookups,
                "native_probe_origin": "effective_bitcode_command"}
    except (EOFError, OSError, ValueError, KeyError, TypeError, StopIteration):
        return None


def dependency_flags(arguments: List[str], depfile: Path) -> List[str]:
    result: List[str] = []
    skip = False
    for arg in arguments:
        if skip:
            skip = False
        elif arg in {"-MF", "-MT", "-MQ", "-MJ"}:
            skip = True
        elif arg in {"-M", "-MM", "-MD", "-MMD", "-MP", "-MG"} or arg.startswith(
            ("-MF", "-MT", "-MQ", "-MJ", "-Wp,-M")
        ):
            continue
        else:
            result.append(arg)
    return result + ["-MD", "-MF", str(depfile)]


def _file_version(path: Path) -> tuple[int, int, int, int, int]:
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def compile_tu(builder: Any, command: Dict[str, Any], ordinal: int) -> None:
    identity = command_identity(command, builder.compile_commands_path.parent)
    source, directory = Path(identity["source"]), Path(identity["directory"])
    context = digest_json(identity)
    adjustments = new_report(identity)
    attempted = {"source": str(source), "context": context, "status": "planned", "reason": ""}

    def status(value: str, reason: str = "", **extra: Any) -> None:
        with builder._state_lock:
            builder._manifest.setdefault("attempts", {})[context] = {
                **attempted,
                "status": value,
                "reason": reason,
                "argument_adjustments": dict(adjustments),
                **extra,
            }
            builder._manifest_dirty = True
        if value == "failed":
            builder._record_tu_failure(str(source), reason)

    status("planned")
    arguments = list(identity["arguments"])
    if not arguments:
        status("failed", "missing_compile_command")
        return
    cxx = source.suffix.lower() in {".cc", ".cpp", ".cxx"} or "++" in Path(arguments[0]).name
    compiler = builder._matching_compiler(cxx)
    if not compiler:
        status("failed", "matching_llvm_compiler_unavailable")
        return
    ordinary = bool(
        re.fullmatch(
            r"(?:clang\+\+|clang|gcc|g\+\+|cc|c\+\+)(?:-\d+(?:\.\d+)*)?(?:\.exe)?",
            Path(arguments[0]).name,
        )
    )
    # Preserve the wrapper path for complex compile commands. gllvm remains the
    # compatible path, using the verified compiler, and gets its original flags.
    direct = ordinary
    if not ordinary and Path(arguments[0]).name in {"ccache", "sccache", "distcc"}:
        arguments = arguments[1:]
    if not arguments:
        status("failed", "missing_wrapped_compiler")
        return
    arguments[0] = compiler if direct else builder.gclang
    try:
        arguments = expand_arguments(arguments, directory)
    except (OSError, ValueError) as exc:
        status("failed", "response_file_error: " + str(exc))
        return
    injected = builder._inject_flags(arguments)
    unchanged_flags = injected == arguments
    arguments = builder._sanitize_args(injected, str(source), directory)
    arguments, changes = adjust_arguments(arguments)
    adjustments.update(changes)
    adjustments["effective_arguments"] = list(arguments)
    fingerprint = digest_json(
        {
            "schema": builder._MANIFEST_VERSION,
            "command": identity,
            "source_hash": file_digest(source),
            "arguments": arguments,
            "toolchain": builder._tool_identity(),
            "bitcode_environment": bitcode_environment(builder._env),
            "direct": direct,
            "argument_policy": [POLICY_VERSION, POLICY_DIGEST],
            "argument_adapter": ADAPTER_DIGEST,
            "source_validation": 4,
        }
    )
    # Stable context names survive compile-database reordering. The scope module
    # obtains actual paths from _bc_to_src, not a speculative filename.
    final = builder.output_dir / f"tu_{context[:24]}_{source.stem}.o.bc"
    if builder._reuse_bitcode_if_current(final, source, fingerprint, ordinal):
        entry = builder._bitcode_entry(final.resolve())
        adjustments.update(entry.get("argument_adjustments", {}))
        status("reused", bitcode=str(final))
        return
    builder._input_validator.directories(include_search_roots(arguments, directory))
    temporary = final.with_suffix(".partial.bc")
    obj = final.with_suffix(".partial.o")
    depfile = final.with_suffix(".d")
    for stale in (temporary, obj, Path(str(obj) + ".bc"), depfile):
        stale.unlink(missing_ok=True)
    output = temporary if direct else obj
    effective_arguments = arguments
    arguments = dependency_flags(builder._replace_output(arguments, str(output)), depfile)
    if direct:
        arguments += ["-emit-llvm"]
    if "-c" not in arguments:
        arguments.append("-c")
    arguments.append("-v")
    metrics: Dict[str, Any] = {}
    started = time.time_ns()
    try:
        source_version = _file_version(source)
        source_hash = file_digest(source)
        deadline = time.monotonic() + builder.timeout if builder.timeout is not None else None
        environment = dict(builder._env, LC_ALL="C", LANG="C", PWD=str(directory))
        for attempt in range(1, MAX_ATTEMPTS + 1):
            remaining = max(0.0, deadline - time.monotonic()) if deadline is not None else None
            if (remaining is not None and remaining <= 0) or builder.cancel.is_set():
                status(
                    "failed",
                    "compile_cancelled" if builder.cancel.is_set() else "compile_timeout",
                    metrics=metrics,
                )
                return
            for stale in (temporary, obj, Path(str(obj) + ".bc"), depfile):
                stale.unlink(missing_ok=True)
            adjustments["effective_arguments"] = list(arguments)
            diagnostic_dir = final.with_suffix(f".compile.attempt{attempt}.children")
            attempt_env = environment
            if not direct:
                # Old failed logs are never evidence for a later invocation.
                diagnostic_dir.mkdir(parents=True, exist_ok=True)
                for stale_log in diagnostic_dir.glob("clang-*"):
                    if stale_log.is_file():
                        stale_log.unlink()
                attempt_env = gllvm_diagnostic_environment(
                    environment,
                    diagnostic_dir,
                    compiler,
                    builder._matching_compiler(True) or compiler,
                )
            remaining = max(0.0, deadline - time.monotonic()) if deadline is not None else None
            if (remaining is not None and remaining <= 0) or builder.cancel.is_set():
                status(
                    "failed",
                    "compile_cancelled" if builder.cancel.is_set() else "compile_timeout",
                    metrics=metrics,
                )
                return
            process = run_process(
                arguments,
                cwd=directory,
                env=attempt_env,
                output_prefix=final.with_suffix(f".compile.attempt{attempt}"),
                timeout=remaining,
                memory_limit_mb=builder.compile_memory_mb,
                label="bitcode-compile:" + str(source),
                cancel=builder.cancel,
            )
            metrics["compile"] = process.metrics
            metrics.setdefault("compile_attempts", []).append(process.metrics)
            children = compiler_diagnostics(diagnostic_dir) if not direct else []
            diagnosed = (
                sorted(
                    {
                        option
                        for diagnostic in children
                        for option in unknown_options(diagnostic["stderr"], arguments)
                    }
                )
                if not direct
                else unknown_options(process.stderr, arguments)
            )
            adjustments["attempts"].append(
                dict(
                    number=attempt,
                    tool_exit_code=process.returncode,
                    unknown_options=diagnosed,
                    metrics=process.metrics,
                    effective_arguments=list(arguments),
                    compiler_diagnostics=[
                        {key: value for key, value in child.items() if key != "stderr"}
                        for child in children
                    ],
                )
            )
            interrupted = any(
                process.metrics.get(name) for name in ("timed_out", "memory_exceeded", "cancelled")
            )
            child_failed = any(child["exit_code"] != 0 for child in children)
            if not process.returncode and not interrupted and not child_failed:
                break
            retry, changes = adjust_arguments(arguments, diagnosed)
            if (
                attempt < MAX_ATTEMPTS
                and not interrupted
                and diagnosed
                and changes["removed_unknown_options"]
                and retry != arguments
            ):
                adjustments["removed_unknown_options"].extend(changes["removed_unknown_options"])
                logger.debug(
                    "[compiler-arguments] source=%s retry=%d removed=%s",
                    source,
                    attempt,
                    changes["removed_unknown_options"],
                )
                arguments = retry
                continue
            status("failed", "compile_failed", metrics=metrics, stderr=process.stderr[-2000:])
            return
        if not direct:
            extraction = run_process(
                [builder.get_bc, str(obj)],
                cwd=builder.output_dir,
                env=builder._env,
                output_prefix=final.with_suffix(".extract"),
                timeout=60,
                memory_limit_mb=builder.compile_memory_mb,
                label="get-bc:" + str(source),
                cancel=builder.cancel,
            )
            metrics["extract"] = extraction.metrics
            if extraction.returncode or not Path(str(obj) + ".bc").is_file():
                status("failed", "get_bc_failed", metrics=metrics)
                return
            Path(str(obj) + ".bc").replace(temporary)
        if not temporary.is_file() or temporary.stat().st_size == 0:
            status("failed", "bitcode_missing", metrics=metrics)
            return
        with builder._input_validator.receipt_slots:
            dependencies: Dict[str, str] = {}
            complete = False
            try:
                paths = parse_depfile(depfile, directory, resolve=False)
                # Filesystem timestamps can be ahead of the process clock. For the
                # source we have a precompile identity: compare it directly, also
                # detecting same-content rewrites that restore the old mtime.
                # Headers discovered only after compilation retain the time guard.
                if source_hash != file_digest(source) or source_version != _file_version(source):
                    status("failed", "dependency_changed_during_compile", metrics=metrics)
                    return
                for spelled in paths:
                    path, version = builder._input_validator.resolve_dependency(spelled)
                    digest = (
                        source_hash
                        if path == source
                        else builder._input_validator.compiled_dependency_digest(
                            path, started, version=version
                        )
                    )
                    if digest is None:
                        status("failed", "dependency_changed_during_compile", metrics=metrics)
                        return
                    dependencies[str(path)] = digest
                complete = str(source) in dependencies
            except (OSError, ValueError):
                pass
            # gllvm's object and bitcode compilers also interleave their -v include
            # lists. Validate each isolated list, just like unknown-option errors.
            compiler_root_lists = [
                compiler_search_directories(stderr, directory)
                for stderr in (
                    [child["stderr"] for child in children] if not direct else [process.stderr]
                )
            ]
            complete = (
                complete
                and bool(compiler_root_lists)
                and all(roots is not None for roots in compiler_root_lists)
            )
            compiler_roots = [path for roots in compiler_root_lists for path in (roots or [])]
            native_probes: Optional[Dict[str, Any]] = None
            fresh_candidate = complete and direct and attempt == 1
            if complete and direct and unchanged_flags and attempt == 1:
                native_probes = _matching_native_probes(
                    builder._native_probe_receipts.get(context, {}),
                    arguments=effective_arguments,
                    search=compiler_roots,
                    dependencies=dependencies,
                    validator=builder._input_validator,
                    compiler=compiler,
                    environment=environment,
                    stderr=process.stderr,
                )
            if complete and native_probes is None:
                try:
                    unique_lists = {tuple(roots or []) for roots in compiler_root_lists}
                    complete = all(
                        builder._input_validator.forwarding_probes_current(
                            dependencies,
                            list(roots),
                            compiler,
                            environment,
                        )
                        for roots in unique_lists
                    )
                except (OSError, ValueError):
                    complete = False
            search_roots = include_search_roots(
                arguments, directory, dependencies, dependencies_resolved=True
            )
            search_roots.extend(compiler_roots)
        if not complete and fresh_candidate:
            native_probes = _fresh_native_probes(
                builder, source, directory, effective_arguments, dependencies, compiler_roots,
                process.stderr, compiler, environment, started, deadline,
            )
            complete = native_probes is not None
        temporary.replace(final)
        with builder._state_lock:
            builder._bc_to_src[final.resolve()] = source
            builder._bc_compile_index[final.resolve()] = ordinal
        builder._record_bitcode_manifest(
            final.resolve(),
            source,
            fingerprint,
            dependencies=dependencies,
            dependencies_complete=complete,
            search_directories=builder._input_validator.directories(search_roots),
            command=identity,
            argument_adjustments=adjustments,
            metrics=metrics,
            **(native_probes or {}),
        )
        status(
            "compiled",
            "" if complete else "dependency_manifest_incomplete",
            bitcode=str(final),
            metrics=metrics,
        )
    except (OSError, ValueError) as exc:
        status("failed", str(exc), metrics=metrics)
