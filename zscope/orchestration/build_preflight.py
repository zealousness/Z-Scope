"""Linux build checks shared by the project assistant, schedules and scans."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from collections import Counter, deque
from contextlib import suppress
from pathlib import Path
from typing import Any, Iterator, TextIO

from ..config.config import ConfigLoader
from ..config.project_env import project_id
from ..retrieval.compile_commands_prepare import (
    managed_dir_for,
    _lock,
    _write,
    apply_compile_flags,
    original_database,
    sanitize_make_arguments,
)
from ..retrieval.compile_preflight import CheckTool, compiler_offset, preflight, probe_arguments
from ..retrieval.compiler_compat import expand_arguments, adjust_arguments
from ..retrieval.indexing_identity import (
    atomic_json,
    command_arguments,
    command_identity,
    digest_json,
    load_commands,
    source_path,
)
from .jobs.identity import probe_process, read_process_start_ticks, system_boot_id


def _finding(category: str, **evidence: Any) -> dict[str, Any]:
    return {"category": category, **evidence}


def _quick_source_allowed(
    source_path: Path,
    *,
    include_paths: list[Any],
    exclude_paths: list[Any],
) -> bool:
    candidates = {source_path.absolute()}
    try:
        candidates.add(source_path.resolve())
    except OSError:
        pass

    def _matches(configured: list[Any]) -> bool:
        for raw in configured:
            base = Path(raw)
            roots = {base.absolute()}
            try:
                roots.add(base.resolve())
            except OSError:
                pass
            if any(cand.is_relative_to(root) for cand in candidates for root in roots):
                return True
        return False

    if exclude_paths and _matches(exclude_paths):
        return False
    if include_paths and not _matches(include_paths):
        return False
    return True


def _failure(row: dict[str, Any]) -> dict[str, Any]:
    stderr = str(row.get("stderr", ""))[-2000:]
    adjustments = row.get("argument_adjustments") or {}
    options = {
        flag
        for attempt in adjustments.get("attempts", [])
        for flag in attempt.get("unknown_options", [])
    }
    options.update(
        re.findall(
            r"(?:unknown|unsupported|unrecognized).*?(?:argument|option)[^'\n]*'([^']+)'", stderr
        )
    )
    metrics = (row.get("metrics") or {}).get("compile", {})
    reason = str(row.get("reason", ""))
    if metrics.get("memory_exceeded") or metrics.get("timed_out") or "memory" in reason:
        category = "svf_memory_or_scale_exceeded"
    elif options:
        category = "unsupported_compiler_flags"
    else:
        category = "missing_headers_or_source_error"
    return _finding(
        category,
        file=row.get("source"),
        command_id=row.get("context"),
        options=sorted(options),
        reason=reason,
        stderr=stderr,
        arguments=adjustments.get("effective_arguments", []),
    )


_BUILD_ERROR_RE = re.compile(
    r"(?:^|\s)(?:fatal\s+)?error:|"
    r"\*\*\*\s+\[|"
    r"undefined reference to|"
    r"multiple definition of|"
    r"cannot stat\b|"
    r"No such file or directory|"
    r"Permission denied|"
    r"Command failed|"
    r"Segmentation fault|"
    r"\bKilled\b",
    re.IGNORECASE,
)


def _scan_log_lines(log: TextIO) -> Iterator[tuple[str, bool]]:
    # Compiler commands can have very long physical lines. Keep a short
    # preview while scanning the rest in fixed-size pieces.
    size = 64 * 1024
    while part := log.readline(size):
        preview = part[:400].rstrip("\n")
        match = _BUILD_ERROR_RE.search(part)
        if match and match.end() > 320:
            preview = "…" + part[max(0, match.start() - 80) : match.start() + 319].rstrip("\n")
        while len(part) == size and not part.endswith("\n"):
            overlap = part[-256:]
            part = log.readline(size)
            if match is None and part:
                segment = overlap + part
                match = _BUILD_ERROR_RE.search(segment, 1)
                if match:
                    preview = "…" + segment[
                        max(0, match.start() - 80) : match.start() + 319
                    ].rstrip("\n")
        yield preview, match is not None


def _extract_log_error_excerpts(
    log_path: Path, max_matches: int = 12, context_lines: int = 1
) -> list[str]:
    excerpts: list[str] = []
    excerpt: list[str] = []
    preceding: deque[tuple[int, str]] = deque(maxlen=context_lines)
    hits = end = 0
    try:
        with log_path.open(encoding="utf-8", errors="replace") as log:
            for number, (text, matched) in enumerate(_scan_log_lines(log), 1):
                if matched and hits < max_matches:
                    if excerpt and number - context_lines > end + 1:
                        excerpts.append("\n".join(excerpt))
                        excerpt = []
                        end = 0
                    excerpt.extend(line for line_no, line in preceding if line_no > end)
                    end = number + context_lines
                    hits += 1
                line = f"L{number}: {text}"
                if number <= end:
                    excerpt.append(line)
                if hits >= max_matches and number >= end:
                    break
                preceding.append((number, line))
    except OSError:
        return excerpts
    if excerpt:
        excerpts.append("\n".join(excerpt))
    return excerpts


def _compile_row_merge_key(row: dict[str, Any]) -> tuple[str, str, str]:
    directory = Path(row["directory"])
    file_path = str(source_path(row, directory))
    output = str(row.get("output") or "")
    if output:
        return (str(directory), file_path, f"out:{(directory / output).resolve()}")
    return (str(directory), file_path, "args:" + "\0".join(command_arguments(row)))


def _merge_compile_rows(
    existing: list[dict[str, Any]], incoming: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    merged = {_compile_row_merge_key(row): row for row in existing}
    merged.update((_compile_row_merge_key(row), row) for row in incoming)
    return list(merged.values())


def _resolve_compile_directories(rows: list[dict[str, Any]], base: Path) -> None:
    for row in rows:
        row["directory"] = str((base / (row.get("directory") or ".")).resolve())


def _database_stamp(path: Path) -> tuple[int, int, int, int] | None:
    with suppress(FileNotFoundError):
        stat = path.stat()
        return stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns
    return None


class BuildPreflightService:
    def __init__(self, config_path: Path):
        from ..common.layout import preflight_dir

        self.path = Path(config_path).resolve()
        self.root = self.path.parent
        self.state = preflight_dir(self.root, self.path)

    def quick(self) -> dict[str, Any]:
        config = ConfigLoader.load(str(self.path), read_only=True)
        if config.project.language == "java" or config.indexing.backend == "regex":
            return {
                "state": "ready",
                "level": "quick",
                "applicable": False,
                "sampled_contexts": 0,
                "total_contexts": 0,
            }
        db = config.project.compile_commands_path
        checks: list[dict[str, Any]] = []
        diagnostics: list[dict[str, Any]] = []
        samples: set[tuple[str, ...]] = set()
        if not db or not db.is_file():
            diagnostics.append(_finding("missing_compile_db", path=str(db or "")))
        else:
            try:
                # Use original arguments even after another preparation published an adapted database.
                from ..retrieval.compile_commands_prepare import original_database

                rows = load_commands(original_database(db))
                if not rows:
                    raise ValueError("Compilation database contains no translation units")
                matched_rows = 0
                for row in rows:
                    identity = command_identity(row, db.parent)
                    cwd, source = Path(identity["directory"]), identity["source"]
                    if not _quick_source_allowed(
                        Path(source),
                        include_paths=config.project.include_paths,
                        exclude_paths=config.project.exclude_paths,
                    ):
                        continue
                    matched_rows += 1
                    expanded = expand_arguments(identity["arguments"], cwd)
                    sanitized, _ = sanitize_make_arguments(
                        expanded[compiler_offset(expanded) :], source, cwd
                    )
                    adjusted = apply_compile_flags(sanitized, config.indexing.compile_flags)
                    arguments, cxx = probe_arguments(adjusted, source, cwd)
                    key = (*arguments, str(cwd))
                    if key in samples:
                        continue
                    samples.add(key)
                    if len(samples) > 4:
                        continue
                    from ..retrieval.llvm_toolchain import matching_clang

                    compiler = matching_clang(
                        config.indexing.llvm_link_path, cxx=cxx
                    ) or shutil.which("clang++" if cxx else "clang")
                    if not compiler:
                        raise ValueError("Clang compiler unavailable for header preflight")
                    probe = preflight(
                        CheckTool("clang", compiler), arguments, cwd, dict(os.environ)
                    )
                    flags_ok = probe["status"] == "verified"
                    sample = {
                        "file": source,
                        "command_id": digest_json(identity),
                        "parameters_passed": flags_ok,
                        "headers_reachable": None,
                        "arguments": adjusted,
                    }
                    if flags_ok:
                        command, _ = adjust_arguments(
                            arguments,
                            probe["removed_unknown_options"],
                            unknown_scopes=probe["unknown_scopes"],
                        )
                        pos = command.index("/dev/null", command.index("-fsyntax-only"))
                        command[pos - 1 : pos + 1] = ["-E", source, "-o", os.devnull]
                        run = subprocess.run(
                            [compiler, *command[1:]],
                            cwd=cwd,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE,
                            text=True,
                            errors="replace",
                            timeout=5,
                        )
                        sample["headers_reachable"] = run.returncode == 0
                        if run.returncode:
                            diagnostics.append(
                                _finding(
                                    "missing_headers_or_source_error",
                                    **sample,
                                    stderr=run.stderr[-2000:],
                                )
                            )
                    else:
                        attempt = probe["attempts"][-1]
                        evidence = attempt.get("evidence", [])
                        diagnostics.append(
                            _finding(
                                "unsupported_compiler_flags",
                                **sample,
                                options=attempt.get("unknown", []),
                                stderr=str(evidence or attempt.get("reason", ""))[-2000:],
                            )
                        )
                    checks.append(sample)
                if matched_rows == 0:
                    raise ValueError(
                        "No compilation database entries remain after include_paths/exclude_paths filtering"
                    )
            except (ValueError, OSError, KeyError, IndexError, subprocess.SubprocessError) as exc:
                diagnostics.append(_finding("missing_headers_or_source_error", reason=str(exc)))
        headers = [row["headers_reachable"] for row in checks]
        result = {
            "state": "needs_attention" if diagnostics else "ready",
            "level": "quick",
            "parameters_passed": bool(checks) and all(c["parameters_passed"] for c in checks),
            "headers_reachable": (
                False if False in headers else True if headers and all(headers) else None
            ),
            "samples": checks,
            "sampled_contexts": len(checks),
            "total_contexts": len(samples),
            "diagnostics": diagnostics,
        }
        with _lock(self.state):
            atomic_json(self.state / "quick.json", result)
        return result

    def _deep(self, scan_depth: str | None = None) -> dict[str, Any]:
        from ..config.function_entry import FunctionEntry, FunctionListLoader
        from ..retrieval.build_llvm import BitcodeBuilder
        from ..retrieval.knowledge_db import KnowledgeDB
        from ..retrieval.svf_analyzer import SvfAnalyzer

        config = ConfigLoader.load(str(self.path), read_only=True, scan_depth=scan_depth)
        from .adaptive_spec import AdaptiveSpecPlanner

        AdaptiveSpecPlanner().apply(config)
        idx, project = config.indexing, config.project
        if idx.backend != "unified":
            return {"state": "ready", "svf_skipped": True, "backend": idx.backend}
        db = project.compile_commands_path
        if db is None or not db.is_file():
            return {
                "state": "needs_attention",
                "diagnostics": [_finding("missing_compile_db", path=str(db))],
            }
        builder = BitcodeBuilder(
            self.root,
            db,
            gclang_path=idx.gclang_path,
            get_bc_path=idx.get_bc_path,
            llvm_link_path=idx.llvm_link_path,
            timeout=idx.svf_timeout,
            compile_flags=idx.compile_flags,
            max_compile_workers=config.concurrency.index_workers,
        )
        entries = (
            FunctionListLoader.load(project.entry_functions_list)
            if project.entry_functions_list
            else []
        )
        if not entries and project.entry_function:
            entries = [
                FunctionEntry(
                    project.entry_function,
                    file_path=project.entry_file_path,
                    signature=project.entry_signature,
                )
            ]
        knowledge = KnowledgeDB(idx.knowledge_db_path)
        try:
            if not entries and idx.svf_scope != "full" and getattr(project, "entry_discovery", None):
                ed_cfg = project.entry_discovery
                try:
                    has_funcs = bool(
                        knowledge._conn.execute("SELECT 1 FROM functions LIMIT 1").fetchone()
                    )
                except Exception:
                    has_funcs = False
                if has_funcs and getattr(ed_cfg, "enabled", True):
                    from ..retrieval.clang_backend import ClangBackend
                    from ..retrieval.code_index import CodeIndex
                    from .entry_discovery import EntryDiscovery

                    readonly_backend = ClangBackend.attach_readonly(
                        knowledge,
                        source_path=self.root,
                        compile_commands_path=str(db),
                        include_paths=project.include_paths,
                        exclude_paths=project.exclude_paths,
                    )
                    ci = CodeIndex(
                        self.root,
                        db,
                        source_root=self.root,
                        indexing_config=idx,
                        backend=readonly_backend,
                        include_paths=project.include_paths,
                        exclude_paths=project.exclude_paths,
                        wait_for_cpg=True,
                        defer_svf=True,
                    )
                    try:
                        discovered = EntryDiscovery(
                            ci,
                            max_functions=ed_cfg.max_functions,
                            interface_files=list(ed_cfg.interface_files or []) or None,
                            project_root=self.root,
                            source_root=self.root,
                            search_root=ed_cfg.search_root,
                            publish_callbacks=False,
                        ).discover(max_candidates=int(ed_cfg.max_entries or 2000))
                        entries = discovered.to_function_entries()
                    finally:
                        ci.close()
            analyzer = SvfAnalyzer(
                knowledge,
                heap_limit_mb=idx.svf_heap_limit_mb,
                scope=idx.svf_scope,
                entry_depth=idx.svf_entry_depth,
                max_selected_tus=idx.svf_max_selected_tus,
                fallback=idx.svf_fallback,
                always_include=idx.svf_always_include,
                symbol_closure=idx.svf_symbol_closure,
                exclusive_pools=idx.svf_exclusive_pools,
                shared_pools=idx.svf_shared_pools,
            )
            groups = analyzer._load_groups_config(self.root, idx.svf_groups_config)
            only = (
                analyzer._plan_lazy_bitcode(
                    builder=builder, groups=groups, scope_entries=entries, project_root=self.root
                )
                if idx.lazy_bitcode or analyzer._lazy_bitcode_enabled()
                else None
            )
            outputs = analyzer._build_bitcode(
                builder,
                groups=groups,
                scope_entries=entries,
                project_root=self.root,
                only_sources=only,
            )
        finally:
            knowledge.close()
        manifest = builder._manifest
        diagnostics = [
            _failure(row)
            for row in manifest.get("attempts", {}).values()
            if row.get("status") == "failed" or row.get("reason") == "insufficient_compile_memory"
        ]
        targets = manifest.get("observed_link_groups", [])
        for group, conflicts in manifest.get("duplicate_external_symbols", {}).items():
            for conflict in conflicts:
                providers = conflict["providers"]
                for item in providers:
                    item["targets"] = [
                        t for t in targets if item["command_id"] in t["effective_commands"]
                    ]
                diagnostics.append(
                    _finding(
                        "duplicate_external_symbols",
                        group=group,
                        **conflict,
                        coverage={
                            "before": len(providers),
                            "after_excluding_one": len(providers) - 1,
                            "after_separate_targets": None,
                        },
                    )
                )
        for group, failure in manifest.get("link_errors", {}).items():
            metrics = failure["metrics"]
            limited = any(m.get("memory_exceeded") or m.get("timed_out") for m in metrics)
            diagnostics.append(
                _finding(
                    (
                        "svf_memory_or_scale_exceeded"
                        if limited
                        else "missing_headers_or_source_error"
                    ),
                    group=group,
                    **failure,
                )
            )
        budget_skip_findings = [
            _finding(
                "svf_memory_or_scale_exceeded",
                group=skip.get("group_name"),
                input_bc_bytes=skip.get("input_bc_bytes"),
                max_cluster_bc_bytes=skip.get("max_cluster_bc_bytes"),
                reason=skip.get("reason") or "skipped_memory_budget",
            )
            for skip in (manifest.get("memory_budget_skips", []) or [])
            if isinstance(skip, dict)
        ]
        if not outputs and budget_skip_findings:
            diagnostics.extend(budget_skip_findings)
        if (not outputs or builder.failed_links or builder.failed_tus) and not diagnostics:
            diagnostics.append(
                _finding(
                    "missing_headers_or_source_error",
                    failed_links=builder.failed_links,
                    failed_tus=builder.failed_tus,
                )
            )
        state = "needs_attention" if diagnostics else "ready"
        if outputs and budget_skip_findings:
            diagnostics.extend(budget_skip_findings)
        diagnostics.extend(
            _finding("duplicate_external_symbols", **row)
            for row in manifest.get("resolved_link_conflicts", [])
        )
        return {
            "state": state,
            "outputs": {k: str(v) for k, v in outputs.items()},
            "diagnostics": diagnostics,
            "targets": targets,
            "reused_groups": sorted(builder.reused_linked_groups),
        }

    def _status(self, kind: str, scan_depth: str | None = None) -> dict[str, Any]:
        if kind == "deep":
            latest = self.state / "latest_deep.json"
            if scan_depth is None and latest.is_file():
                scan_depth = json.loads(latest.read_bytes())["scan_depth"]
            if scan_depth is not None:
                kind = "deep-" + scan_depth
        path = self.state / (kind + ".json")
        if not path.exists():
            return {}
        data: dict[str, Any] = json.loads(path.read_bytes())
        if data.get("state") == "checking" and (
            data.get("boot_id") != system_boot_id()
            or probe_process(data["pid"], expected_start_ticks=data["ticks"]) is False
        ):
            return {**data, "state": "needs_attention", "error": "build worker stopped"}
        return data

    def launch(self, kind: str, **args: Any) -> dict[str, Any]:
        if kind == "compile_db":
            command = args.get("command")
            if (
                not isinstance(command, list)
                or not command
                or not all(isinstance(v, str) for v in command)
            ):
                raise ValueError("A build argv array is required")
            tool = Path(command[0])
            cwd = (self.root / args.get("directory", ".")).resolve(strict=True)
            if not cwd.is_relative_to(self.root) or not cwd.is_dir():
                raise ValueError("Choose a build directory inside the selected project")
            interpreters = {"bash", "sh", "python", "python3"}
            if tool.name in interpreters:
                if len(command) < 2 or command[1].startswith("-"):
                    raise ValueError("Provide an interpreter followed by a project script")
                script = (cwd / command[1]).resolve(strict=True)
                if not script.is_relative_to(self.root) or not script.is_file():
                    raise ValueError("Choose a script inside the selected project")
                args["command"] = [command[0], str(script), *command[2:]]
            elif tool.name not in {
                "cmake",
                "meson",
                "make",
                "gmake",
                "ninja",
                "bear",
                "scons",
                "intercept-build",
            }:
                script = (cwd / tool).resolve(strict=True)
                if (
                    not script.is_relative_to(self.root)
                    or not script.is_file()
                    or not os.access(script, os.X_OK)
                ):
                    raise ValueError("Select a build tool or executable project build script")
                args["command"] = [str(script), *command[1:]]
        if kind == "deep":
            from .adaptive_spec import AdaptiveSpecPlanner

            config = ConfigLoader.load(
                str(self.path), read_only=True, scan_depth=args.get("scan_depth")
            )
            args["scan_depth"] = config.scan.depth
            spec = AdaptiveSpecPlanner().plan(config)
        with _lock(self.state):
            if kind == "deep":
                atomic_json(self.state / "latest_deep.json", {"scan_depth": args["scan_depth"]})
                kind = "deep-" + args["scan_depth"]
                if spec.backend != "unified" or spec.state != "ready":
                    skipped = {
                        "state": spec.state,
                        "svf_skipped": spec.backend != "unified",
                        "backend": spec.backend,
                        "coverage_notes": spec.coverage_notes,
                    }
                    if spec.state != "ready":
                        skipped["diagnostics"] = [
                            _finding(
                                "svf_memory_or_scale_exceeded",
                                workers=spec.workers,
                                resources=spec.resources,
                            )
                        ]
                    atomic_json(self.state / (kind + ".json"), skipped)
                    return skipped
            current = self._status(kind)
            if current.get("state") == "checking":
                if current.get("args") != args:
                    raise ValueError("Another build is already running with different arguments")
                return current
            run_id = uuid.uuid4().hex
            log_path = self.state / (kind + "-" + run_id + ".log")
            with log_path.open("wb") as log:
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "zscope.orchestration.build_preflight",
                        str(self.path),
                        kind,
                        run_id,
                    ],
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
            result = {
                "state": "checking",
                "kind": kind,
                "run_id": run_id,
                "pid": proc.pid,
                "ticks": read_process_start_ticks(proc.pid),
                "boot_id": system_boot_id(),
                "args": args,
                "log_path": str(log_path),
            }
            atomic_json(self.state / (kind + ".json"), result)
            return result

    def _generate_database(
        self, command: list[str], cwd: Path, run_id: str, *, append: bool = False
    ) -> dict[str, Any]:
        config = ConfigLoader.load(str(self.path), read_only=True)
        configured = config.project.compile_commands_path
        if configured is None:
            raise ValueError("A C/C++ build target with a compilation database is required")
        dest = configured.resolve()
        # Some build tools and project scripts write directly to the configured
        # database. Serialize the capture as well as the read/merge/publication.
        with _lock(managed_dir_for(dest, self.root)):
            previous = _database_stamp(dest)
            existing_rows: list[dict[str, Any]] = []
            backup: bytes | None = None
            mode = (dest.stat().st_mode & 0o777) if previous is not None else 0o600
            if append and previous is not None:
                existing_rows = load_commands(original_database(configured))
                _resolve_compile_directories(existing_rows, configured.parent)
                backup = dest.read_bytes()
            try:
                source, rows = self._capture_database(command, cwd, run_id, configured, append=append)
                captured_count = len(rows)
                if append or source.resolve() != dest:
                    _resolve_compile_directories(rows, source.parent)
                    rows = _merge_compile_rows(existing_rows, rows) if append else rows
                    _write(
                        dest,
                        (json.dumps(rows, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                        mode=mode,
                    )
            except BaseException:
                if append and _database_stamp(dest) != previous:
                    if backup is None:
                        dest.unlink(missing_ok=True)
                    else:
                        _write(dest, backup, mode=mode)
                raise
        return {
            "state": "ready",
            "compile_commands": str(configured),
            "generated_from": str(source),
            "captured_commands": captured_count,
            "total_commands": len(rows),
            "appended": bool(append and existing_rows),
        }

    def _capture_database(
        self, command: list[str], cwd: Path, run_id: str, dest: Path, *, append: bool
    ) -> tuple[Path, list[dict[str, Any]]]:
        tool = Path(command[0]).name
        candidates: list[Path] = []
        capture: Path | None = None
        if tool == "cmake" and not any(
            arg in command for arg in ("--build", "--install", "-E", "-P")
        ):
            if not any("CMAKE_EXPORT_COMPILE_COMMANDS" in arg for arg in command):
                command = [*command, "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"]
            directory = cwd
            for pos, arg in enumerate(command[:-1]):
                if arg == "-B":
                    directory = cwd / command[pos + 1]
            for arg in command:
                if arg.startswith("-B") and len(arg) > 2:
                    directory = cwd / arg[2:]
            candidates.append(directory / "compile_commands.json")
        elif tool == "meson" and command[1:2] == ["setup"]:
            # Meson emits the database next to meson-private in its build directory.
            candidates.extend(
                cwd / arg / "compile_commands.json"
                for arg in command[2:]
                if not arg.startswith("-")
            )
        elif tool in {"make", "gmake", "ninja"} and shutil.which("bear"):
            self.state.mkdir(parents=True, exist_ok=True)
            capture = self.state / ("capture-" + run_id + ".json")
            command = ["bear", "--output", str(capture), "--", *command]
            candidates.append(capture)
        elif tool == "bear" and "--output" in command:
            candidates.append(cwd / command[command.index("--output") + 1])
        candidates = list(dict.fromkeys([*candidates, cwd / "compile_commands.json", dest]))
        prior = {path: _database_stamp(path) for path in candidates}
        try:
            subprocess.run(command, check=True, cwd=cwd, stdin=subprocess.DEVNULL)
        except subprocess.CalledProcessError as exc:
            if capture is not None and capture.is_file():
                try:
                    partial_rows = load_commands(capture)
                except Exception:
                    partial_rows = []
                if partial_rows:
                    raise RuntimeError(
                        f"Build command exited with code {exc.returncode} after compiling "
                        f"{len(partial_rows)} commands (partial capture saved at {capture}). "
                        "Inspect build.diagnostics error_excerpts before retrying; re-running make "
                        "without cleaning (e.g. make clean or make -B) will skip already-built "
                        "objects already compiled by the failed run. Recover those commands "
                        "from the saved capture or rebuild them before retrying."
                    ) from exc
            raise
        for source in candidates:
            stamp = _database_stamp(source)
            if stamp is None:
                continue
            if (append or capture is not None) and stamp == prior[source]:
                continue
            rows = load_commands(source)
            if rows:
                return source, rows
        raise ValueError(
            "Build finished without compilation commands. Check the build directory or rerun a compile target with bear."
        )

    def execute(self, kind: str, run_id: str) -> None:
        with _lock(self.state):
            current = self._status(kind)
            if current.get("run_id") != run_id:
                return
        revision = None
        try:
            if kind.startswith("deep-"):
                from .jobs.fingerprint import compute_input_fingerprint

                depth = current["args"]["scan_depth"]
                revision = compute_input_fingerprint(self.path, scan_depth=depth)["sha256"]
                result = self._deep(depth)
                result["input_revision"] = revision
                if compute_input_fingerprint(self.path, scan_depth=depth)["sha256"] != revision:
                    result.update(
                        state="needs_attention",
                        error="Build inputs changed during preflight. Run deep preflight again.",
                    )
            else:
                command = current["args"]["command"]
                cwd = (self.root / current["args"].get("directory", ".")).resolve(strict=True)
                if not cwd.is_relative_to(self.root):
                    raise ValueError("Build directory leaves selected project")
                result = self._generate_database(
                    command, cwd, run_id, append=bool(current["args"].get("append", False))
                )
        except Exception as exc:
            result = {"state": "needs_attention", "error": str(exc)}
            if revision is not None:
                result["input_revision"] = revision
        with _lock(self.state):
            if self._status(kind).get("run_id") == run_id:
                atomic_json(self.state / (kind + ".json"), {**current, **result})

    def diagnostics(self, scan_depth: str | None = None) -> dict[str, Any]:
        if scan_depth is not None and scan_depth not in {"fast", "balanced", "deep"}:
            raise ValueError("Invalid scan depth")
        result = {kind: self._status(kind, scan_depth) for kind in ("quick", "deep", "compile_db")}
        counts: Counter[str] = Counter()
        for phase in result.values():
            for row in phase.get("diagnostics", []):
                counts.update(row.get("options", []))
            if phase.get("log_path"):
                log_file = Path(phase["log_path"])
                with log_file.open("rb") as log:
                    log.seek(max(0, os.fstat(log.fileno()).st_size - 4096))
                    phase["log_tail"] = log.read().decode(errors="replace")
                if phase.get("state") == "needs_attention" or phase.get("error"):
                    excerpts = _extract_log_error_excerpts(log_file)
                    if excerpts:
                        phase["error_excerpts"] = excerpts
        return {**result, "frequent_options": counts.most_common()}


if __name__ == "__main__":
    BuildPreflightService(Path(sys.argv[1])).execute(sys.argv[2], sys.argv[3])
