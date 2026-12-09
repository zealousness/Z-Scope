"""Run SVF tools and import their results into KnowledgeDB."""

from __future__ import annotations

import hashlib
import inspect
import json
from contextvars import copy_context
from ..common.scan_profile import current_profile, timed
import logging
import math
import os
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, cast

from ..config.function_entry import FunctionEntry
from .bitcode_scope import BitcodeScopeConfig
from .build_llvm import BitcodeBuilder
from .knowledge_db import KnowledgeDB
from .svf_parser import SvfOutputMapper
from .svf_runner import SvfResult, SvfRunner
from .indexing_identity import atomic_json, digest_json, command_identity
from .indexing_runtime import admitted_workers, heartbeat, observed
from .llvm_toolchain import svf_identity

logger = logging.getLogger(__name__)

_MIB = 1024 * 1024


def _memory_factor(tool: str) -> float:
    if tool == "saber":
        default = 550.0
        raw = os.environ.get("Z_SCOPE_SVF_SABER_MEMORY_FACTOR", "")
    else:
        default = 450.0
        raw = os.environ.get("Z_SCOPE_SVF_WPA_MEMORY_FACTOR",
                             os.environ.get("Z_SCOPE_SVF_BC_MEMORY_FACTOR", ""))
    try:
        factor = float(raw) if raw.strip() else default
    except ValueError:
        return default
    return max(0.0, factor) if math.isfinite(factor) else default


def _cluster_byte_limit(heap_limit_mb: int, tool: str) -> Optional[int]:
    factor = _memory_factor(tool)
    return int(max(2.0, heap_limit_mb * 0.75 / factor) * _MIB) if factor else None


class SvfAnalyzer:
    """Build bitcode, run SVF, and write indirect-call/Saber data."""

    MATERIALIZATION_SCHEMA_VERSION = 2
    MATERIALIZATION_STATE_KEY = "svf_db_materialization"

    def __init__(
        self,
        db: KnowledgeDB,
        svf_bin_dir: str = "",
        gclang_path: str = "gclang",
        get_bc_path: str = "get-bc",
        llvm_link_path: str = "llvm-link",
        heap_limit_mb: int = 32768,
        timeout: Optional[float] = 1800.0,
        scope: str = "auto",
        entry_depth: int = 4,
        max_selected_tus: int = 200,
        fallback: str = "full",
        always_include: Optional[List[str]] = None,
        symbol_closure: bool = True,
        exclusive_pools: Optional[List[Dict[str, Any]]] = None,
        shared_pools: Optional[List[Dict[str, Any]]] = None,
        parallel_workers: int = 1,
        lazy_bitcode: bool = False,
        compile_workers: Optional[int] = None,
        compile_flags: Optional[Dict[str, Any]] = None,
    ):
        self.lazy_bitcode = lazy_bitcode
        self.compile_workers = compile_workers
        self.compile_flags = compile_flags or {}
        self._db = db
        self._svf_bin_dir = svf_bin_dir
        self._gclang = gclang_path
        self._get_bc = get_bc_path
        self._llvm_link = llvm_link_path
        self._heap_limit = heap_limit_mb
        self._timeout = timeout
        self._scope_config = BitcodeScopeConfig(
            mode=scope,
            entry_depth=entry_depth,
            max_selected_tus=max_selected_tus,
            fallback=fallback,
            always_include=list(always_include or []),
            symbol_closure=symbol_closure,
            exclusive_pools=list(exclusive_pools or []),
            shared_pools=list(shared_pools or []),
            max_cluster_bc_bytes=_cluster_byte_limit(heap_limit_mb, "ander"),
            max_saber_cluster_bc_bytes=_cluster_byte_limit(heap_limit_mb, "saber"),
        )
        self._parallel_workers = max(1, int(parallel_workers or 1))
        self._project_root: Optional[Path] = None
        # group -> BitcodeBuilder.group_tu_identities(); the producer-side build
        # identity that lets a signal be attributed to a compile command.
        self._group_identities: Dict[str, Dict[str, Any]] = {}
        self._compile_preparation: Any = None

    @observed("svf-validate-build-analyze-import")
    def run(
        self,
        source_path: Path,
        project_root: Path,
        compile_commands_path: Optional[Path] = None,
        svf_groups_config: str = "",
        entry_functions: Optional[Sequence[Any]] = None,
    ) -> bool:
        if not compile_commands_path:
            logger.warning("No compile_commands_path, skipping SVF")
            return False

        self._project_root = Path(project_root)
        self._group_identities = {}

        try:
            if self._compile_preparation is None:
                from .compile_commands_prepare import prepare_compile_commands
                from .compile_preflight import discover_tools

                self._compile_preparation = prepare_compile_commands(
                    Path(compile_commands_path),
                    discover_tools(llvm_link=self._llvm_link, gclang=self._gclang),
                    workers=self.compile_workers or self._parallel_workers,
                    compile_flags=self.compile_flags,
                )
            else:
                self._compile_preparation.validate()
            self.__dict__.pop("_analysis_tools", None)
            runner = SvfRunner(
                svf_bin_dir=self._svf_bin_dir,
                heap_limit_mb=self._heap_limit,
                timeout=self._timeout,
            )
            validate = getattr(runner, "validate_llvm", None)
            if callable(validate):
                validate(self._llvm_link)
            groups = self._load_groups_config(project_root, svf_groups_config)
            normalized_entries = self._normalize_entry_functions(entry_functions)
            scope_entries = list(entry_functions or normalized_entries)
            cache_fingerprint = self._compute_aggregate_hash(
                compile_commands_path,
                groups,
                self._cache_config(),
                normalized_entries,
            )
            materialization_current = self._materialization_current(project_root)
            # Always validate the bitcode dependency manifests before considering
            # analysis reuse. A source-only hash cannot validate changed headers.
            builder = BitcodeBuilder(
                source_root=source_path,
                compile_commands_path=compile_commands_path,
                gclang_path=self._gclang,
                get_bc_path=self._get_bc,
                llvm_link_path=self._llvm_link,
                timeout=self._timeout,
            )
            builder._compile_preparation = self._compile_preparation
            builder.max_compile_workers = self.compile_workers
            only_sources: Optional[Set[str]] = None
            if self._scope_config.mode in {"auto", "entry"} and scope_entries:
                count_commands = getattr(builder, "translation_unit_count", lambda: 0)
                lazy = self._lazy_bitcode_enabled(self.lazy_bitcode or count_commands() > 300)
            else:
                lazy = False
            if lazy:
                only_sources = self._plan_lazy_bitcode(
                    builder=builder,
                    groups=groups,
                    scope_entries=scope_entries,
                    project_root=project_root,
                )
            bc_paths = self._build_bitcode(
                builder,
                groups=groups,
                scope_entries=scope_entries,
                project_root=project_root,
                explicit_groups_config=bool(svf_groups_config),
                only_sources=only_sources,
            )
            manifest = getattr(builder, "_manifest", {})
            budget_skips = manifest.get("memory_budget_skips", [])
            failed_tus = list(getattr(builder, "failed_tus", []))
            bitcode_complete = not failed_tus and not getattr(builder, "failed_links", [])
            self._group_identities = {}
            identities = getattr(builder, "group_tu_identities", None)
            if callable(identities):
                for group in bc_paths:
                    try:
                        self._group_identities[group] = cast(Dict[str, Any], identities(group))
                    except Exception as exc:  # attribution is additive, never fatal
                        logger.warning(
                            "SVF build identity unavailable for group %s: %s", group, exc
                        )
            if failed_tus:
                logger.warning(
                    "Bitcode build incomplete: %d translation unit(s) failed; "
                    "SVF source cache will not be marked complete",
                    len(failed_tus),
                )

            if not bc_paths or not bitcode_complete:
                logger.warning("SVF inputs incomplete; preserving published analysis facts")
                self._record_budget_skips(budget_skips)
                self._save_run_report(builder, bc_paths)
                return False

            artifact_fingerprint = self._compute_artifact_hash(
                bc_paths,
                groups,
                self._cache_config(),
                normalized_entries,
            )
            old_artifact_hash = self._db.get_metadata("svf_artifact_hash")
            if (
                artifact_fingerprint
                and artifact_fingerprint == old_artifact_hash
                and materialization_current
                and not budget_skips
            ):
                logger.info(
                    "SVF incremental: merged bitcode fingerprint unchanged; "
                    "reusing cached SVF data"
                )
                if cache_fingerprint and bitcode_complete:
                    self._db.set_svf_hash(cache_fingerprint)
                elif not bitcode_complete:
                    logger.info(
                        "SVF incremental: bitcode build is incomplete; "
                        "leaving source cache fingerprint unset"
                    )
                self._save_run_report(builder, bc_paths, cache_hit=True)
                return True
            had_timeout = self._run_split_svf(runner, bc_paths, project_root)
            self._record_budget_skips(budget_skips)
            self._save_run_report(builder, bc_paths)

            if had_timeout or budget_skips:
                logger.warning(
                    "SVF analysis or materialization failed; cache fingerprint will not be updated"
                )
                return False

            self._mark_materialization_complete(bc_paths)

            if cache_fingerprint and bitcode_complete:
                self._db.set_svf_hash(cache_fingerprint)
            elif not bitcode_complete:
                logger.warning(
                    "SVF analysis used partial bitcode; cache fingerprint will not be updated "
                    "so failed translation unit(s) are retried next run"
                )
            if artifact_fingerprint:
                self._db.set_metadata("svf_artifact_hash", artifact_fingerprint)
            return True
        except Exception as exc:
            logger.error("SVF analysis failed: %s", exc)
            return False

    def _record_budget_skips(self, skips: Sequence[Dict[str, Any]]) -> None:
        by_tool: Dict[str, int] = {}
        for record in skips:
            group = record["group_name"]
            tool = "saber" if self._is_saber_group(group) else "ander"
            self._write_tool_status(
                tool, group, "", status="skipped_memory_budget", timed_out=False,
                metrics={
                    "input_bc_bytes": record["input_bc_bytes"],
                    "max_cluster_bc_bytes": record["max_cluster_bc_bytes"],
                },
            )
            by_tool[tool] = by_tool.get(tool, 0) + 1
        for tool, count in by_tool.items():
            key = "svf_run_stats:" + tool
            stats = json.loads(self._db.get_metadata(key) or "{}")
            stats.update(complete=False, prelink_skipped_memory_budget=count)
            self._db.set_metadata(key, json.dumps(stats, sort_keys=True))

    def _save_run_report(
        self, builder: Any, paths: Dict[str, Path], *, cache_hit: bool = False
    ) -> None:
        output = getattr(builder, "output_dir", None)
        if output is None:
            return
        build_manifest = getattr(builder, "_manifest", {})
        group_entries = build_manifest.get("group_entries", {})
        stages = {}
        for tool in ("ander", "saber"):
            groups = {
                group: path
                for group, path in paths.items()
                if (group.startswith("saber:")) == (tool == "saber")
            }
            if cache_hit:
                if profile := current_profile():
                    for _ in groups:
                        profile.tool("wpa" if tool == "ander" else "saber", 0.0, hit=True)
                stats = {
                    "tool": tool,
                    "planned_tasks": len(groups),
                    "executed": 0,
                    "cache_reused": len(groups),
                    "completed": len(groups),
                    "import_seconds": 0.0,
                    "complete": True,
                }
                self._db.set_metadata("svf_run_stats:" + tool, json.dumps(stats, sort_keys=True))
            else:
                stats = json.loads(self._db.get_metadata("svf_run_stats:" + tool) or "{}")
            stages[tool] = {
                "stats": stats,
                "tasks": [
                    {
                        "group": group,
                        "bitcode": str(path),
                        "bitcode_sha256": self._file_hash(path),
                        "entries": group_entries.get(group, []),
                        **self._load_tool_status(tool, group),
                    }
                    for group, path in groups.items()
                ] + [
                    {
                        "group": record["group_name"], "entries": record["entries"],
                        **self._load_tool_status(tool, record["group_name"]),
                    }
                    for record in build_manifest.get("memory_budget_skips", [])
                    if self._is_saber_group(record["group_name"]) == (tool == "saber")
                ],
            }
        atomic_json(
            Path(output) / "svf_run_report.json",
            {
                "schema": "zscope.svf-run.v1",
                "scope": "selected bitcode analysis tasks",
                "manifest_sha256": self._file_hash(Path(output) / "bitcode_manifest.json"),
                "stages": stages,
                "full_cache_hit": cache_hit,
            },
        )

    @staticmethod
    def _lazy_bitcode_enabled(default: bool = False) -> bool:
        value = os.environ.get("Z_SCOPE_SVF_LAZY_BITCODE", "").strip().lower()
        if value in {"0", "false", "no", "off"}:
            return False
        return default or value in {
            "1",
            "true",
            "yes",
            "on",
        }

    @timed("bitcode_build_s")
    def _plan_lazy_bitcode(
        self,
        *,
        builder: Any,
        groups: Dict[str, List[str]],
        scope_entries: Sequence[Any],
        project_root: Path,
    ) -> Optional[Set[str]]:
        """Compute the scope plan before compiling; None keeps the full build."""
        try:
            return cast(
                Optional[Set[str]],
                builder.plan_required_sources(
                    groups=groups,
                    scope_config=self._scope_config,
                    entry_functions=scope_entries,
                    knowledge_db=self._db,
                    project_root=project_root,
                    auto_entry_clusters=(self._scope_config.mode != "full" and bool(scope_entries)),
                ),
            )
        except Exception as exc:
            logger.warning("SVF lazy bitcode planning failed; compiling all TUs: %s", exc)
            return None

    @timed("bitcode_build_s")
    def _build_bitcode(
        self,
        builder: Any,
        *,
        groups: Dict[str, List[str]],
        scope_entries: Sequence[Any],
        project_root: Path,
        explicit_groups_config: bool = False,
        only_sources: Optional[Set[str]] = None,
    ) -> Dict[str, Path]:
        """Call BitcodeBuilder with scope kwargs when the implementation supports them."""
        params: Mapping[str, inspect.Parameter]
        try:
            params = inspect.signature(builder.build).parameters
        except (TypeError, ValueError):
            params = {}
        supports_scope_kwargs = "scope_config" in params or any(
            param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()
        )
        if not supports_scope_kwargs:
            return cast(Dict[str, Path], builder.build(groups=groups))
        build_kwargs: Dict[str, Any] = dict(
            groups=groups,
            scope_config=self._scope_config,
            entry_functions=scope_entries,
            knowledge_db=self._db,
            project_root=project_root,
            auto_entry_clusters=(self._scope_config.mode != "full" and bool(scope_entries)),
            saber_groups=True,
        )
        supports_only_sources = "only_sources" in params or any(
            param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()
        )
        if only_sources is not None and supports_only_sources:
            build_kwargs["only_sources"] = only_sources
        return cast(Dict[str, Path], builder.build(**build_kwargs))

    def _run_split_svf(
        self,
        runner: Any,
        bc_paths: Dict[str, Path],
        project_root: Path,
    ) -> bool:
        wpa_paths = {
            name: path for name, path in bc_paths.items() if not self._is_saber_group(name)
        }
        saber_paths = {name: path for name, path in bc_paths.items() if self._is_saber_group(name)}
        if hasattr(self._db, "purge_svf_data_except"):
            self._db.purge_svf_data_except(set(wpa_paths) | set(saber_paths))

        return self._run_tool_lanes(runner, {"ander": wpa_paths, "saber": saber_paths}, project_root)

    def _run_wpa_groups(self, runner: Any, wpa_paths: Dict[str, Path], project_root: Path) -> bool:
        return self._run_tool_groups("ander", runner, wpa_paths, project_root)

    @staticmethod
    def _wpa_memory_factor() -> float:
        return _memory_factor("ander")

    def _wpa_memory_budget_exceeded(self, bc_path: Path) -> bool:
        return self._memory_budget_exceeded("ander", bc_path)

    def _memory_budget_exceeded(self, tool: str, bc_path: Path) -> bool:
        factor = _memory_factor(tool)
        try:
            return Path(bc_path).stat().st_size * factor > self._heap_limit * _MIB
        except OSError:
            return False

    def _saber_worker_count(self, group_count: int) -> int:
        return admitted_workers(self._parallel_workers, group_count, self._heap_limit)

    def _run_saber_groups(
        self, runner: Any, saber_paths: Dict[str, Path], project_root: Path
    ) -> bool:
        return self._run_tool_groups("saber", runner, saber_paths, project_root)

    def _run_tool_groups(
        self, tool: str, runner: Any, paths: Dict[str, Path], project_root: Path
    ) -> bool:
        return self._run_tool_lanes(runner, {tool: paths}, project_root)

    def _run_tool_lanes(
        self, runner: Any, lanes: Dict[str, Dict[str, Path]], project_root: Path,
    ) -> bool:
        from ..orchestration.jobs.scheduler_hook import report_job_phase, report_job_progress

        started = time.monotonic()
        stats: Dict[str, Dict[str, Any]] = {
            tool: {"tool": tool, "planned_tasks": len(paths), "executed": 0,
                   "cache_reused": 0, "deduplicated": 0, "completed": 0,
                   "import_seconds": 0.0}
            for tool, paths in lanes.items()
        }
        failed: Set[str] = set()
        pending: Dict[tuple[str, str], List[tuple[str, Path]]] = {}
        total = sum(map(len, lanes.values()))
        if total:
            report_job_phase(
                "indexing_svf_wpa" if lanes.get("ander") else "indexing_svf_saber",
                message=f"running SVF on {total} bitcode group(s)", total=total, unit="svf_groups",
            )
        for tool, paths in lanes.items():
            for group, path in paths.items():
                if not path.is_file():
                    self._write_tool_status(tool, group, "", status="input_missing", timed_out=False)
                    failed.add(tool)
                    continue
                fingerprint = self._tool_artifact_fingerprint(tool, group, path)
                status = self._load_tool_status(tool, group)
                artifact = self._validated_replay_artifact(tool, group, fingerprint, status, project_root)
                if artifact is None:
                    status = self._content_artifact_status(project_root, fingerprint)
                    artifact = self._validated_replay_artifact(tool, group, fingerprint, status, project_root)
                if artifact:
                    if not self._materialization_marker_valid(tool, group, fingerprint, artifact[1]):
                        import_started = time.monotonic()
                        imported = self._materialize_group(tool, group, fingerprint, *artifact)
                        stats[tool]["import_seconds"] += time.monotonic() - import_started
                        if not imported:
                            failed.add(tool)
                            continue
                    self._write_tool_status(
                        tool, group, fingerprint, status="success", timed_out=False,
                        artifact_path=artifact[2], artifact_hash=artifact[1], metrics=status.get("metrics", {}),
                    )
                    if profile := current_profile():
                        profile.tool("wpa" if tool == "ander" else "saber", 0.0, hit=True)
                    stats[tool]["cache_reused"] += 1
                    stats[tool]["completed"] += 1
                    continue
                if self._memory_budget_exceeded(tool, path):
                    self._write_tool_status(
                        tool, group, fingerprint, status="skipped_memory_budget", timed_out=False
                    )
                    failed.add(tool)
                    continue
                pending.setdefault((tool, fingerprint), []).append((group, path))

        ordered = sorted(pending, key=lambda key: pending[key][0][1].stat().st_size, reverse=True)
        modes: Dict[tuple[str, str], List[str]] = {}
        for key in ordered:
            tool, fingerprint = key
            if tool == "saber" and callable(getattr(runner, "run_saber_checker", None)):
                try:
                    modes[key] = runner.saber_modes(project_root / ".zscope_svf_cache" / fingerprint)
                except (OSError, subprocess.TimeoutExpired):
                    modes[key] = [""]
            else:
                modes[key] = [""]
        # Checker processes and WPA share a single reservation in the global
        # admission calculation. Only this coordinator publishes DB rows.
        workers = admitted_workers(self._parallel_workers, sum(map(len, modes.values())), self._heap_limit)
        if pending and not workers:
            for (tool, fingerprint), aliases in pending.items():
                for group, _ in aliases:
                    self._write_tool_status(tool, group, fingerprint,
                                            status="insufficient_memory", timed_out=False)
                failed.add(tool)
            logger.error("SVF has no worker within the available-memory budget")

        def execute(key: tuple[str, str], mode: str) -> SvfResult:
            tool, fingerprint = key
            _, path = pending[key][0]
            output = project_root / ".zscope_svf_cache" / fingerprint
            if tool == "ander":
                return cast(SvfResult, runner.run_ander(path, output))
            if mode:
                return cast(SvfResult, runner.run_saber_checker(mode, path, output))
            return cast(SvfResult, runner.run_saber(path, output))

        def publish(key: tuple[str, str], result: SvfResult) -> None:
            tool, fingerprint = key
            aliases = pending[key]
            stage = stats[tool]
            stage["executed"] += 1
            stage["deduplicated"] += len(aliases) - 1
            artifact_path = None
            if result.success and not result.timed_out:
                if tool == "saber":
                    artifact_path = self._write_saber_artifact(
                        project_root / ".zscope_svf_cache" / fingerprint, result.bugs
                    )
                elif result.output_file and Path(result.output_file).is_file():
                    artifact_path = Path(result.output_file)
            if artifact_path is None:
                failed.add(tool)
                for group, _ in aliases:
                    self._write_tool_status(
                        tool, group, fingerprint, status="timed_out" if result.timed_out else "failed",
                        timed_out=result.timed_out, result=result,
                    )
                return
            artifact_hash = self._file_hash(artifact_path)
            relative = self._relative_artifact_path(artifact_path, project_root)
            self._save_content_artifact_status(project_root, fingerprint, relative, artifact_hash, result)
            for group, _ in aliases:
                self._write_tool_status(
                    tool, group, fingerprint, status="success", timed_out=False, result=result,
                    artifact_path=relative, artifact_hash=artifact_hash,
                )
                import_started = time.monotonic()
                imported = self._materialize_group(tool, group, fingerprint, artifact_path, artifact_hash, relative)
                stage["import_seconds"] += time.monotonic() - import_started
                if not imported:
                    failed.add(tool)
                stage["completed"] += int(imported)

        if workers:
            with heartbeat("svf-tools", stats), ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="zscope-svf"
            ) as pool:
                # Submit the first checker of each group alongside WPA, then
                # the rest so small groups can make progress across both tools.
                futures = {
                    pool.submit(copy_context().run, execute, key, modes[key][ordinal]): (key, modes[key][ordinal])
                    for ordinal in range(max(map(len, modes.values()))) for key in ordered
                    if ordinal < len(modes[key])
                }
                collected: Dict[tuple[str, str], Dict[str, SvfResult]] = {}
                try:
                    for future in as_completed(futures):
                        key, mode = futures[future]
                        try:
                            result = future.result()
                        except Exception as exc:
                            result = SvfResult(tool=key[0], stderr=str(exc))
                        if mode:
                            parts = collected.setdefault(key, {})
                            parts[mode] = result
                            if len(parts) != len(modes[key]):
                                continue
                            ordered_parts = {name: parts[name] for name in modes[key]}
                            del collected[key]
                            result = SvfRunner.assemble_saber(
                                ordered_parts, project_root / ".zscope_svf_cache" / key[1]
                            )
                        publish(key, result)
                        completed = sum(stage["completed"] for stage in stats.values())
                        report_job_progress(completed=completed, total=total,
                                            active=min(workers, total - completed), unit="svf_groups", force=True)
                except BaseException:
                    cancel = getattr(runner, "cancel_event", None)
                    if cancel is not None:
                        cancel.set()
                    for future in futures:
                        future.cancel()
                    raise
        if total:
            report_job_progress(completed=sum(stage["completed"] for stage in stats.values()),
                                total=total, active=0, unit="svf_groups", force=True)
        for tool, stage in stats.items():
            stage.update(workers=workers if lanes[tool] else 0, complete=tool not in failed,
                         wall_seconds=time.monotonic() - started)
            self._db.set_metadata("svf_run_stats:" + tool, json.dumps(stage, sort_keys=True))
            logger.info("[svf-stage] %s", stage)
        return bool(failed)

    @staticmethod
    def _content_artifact_status(project_root: Path, fingerprint: str) -> Dict[str, Any]:
        try:
            value = json.loads(
                (project_root / ".zscope_svf_cache" / fingerprint / "complete.json").read_text(
                    encoding="utf-8"
                )
            )
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    @staticmethod
    def _save_content_artifact_status(
        project_root: Path, fingerprint: str, path: str, digest: str, result: SvfResult
    ) -> None:
        atomic_json(
            project_root / ".zscope_svf_cache" / fingerprint / "complete.json",
            {
                "artifact_fingerprint": fingerprint,
                "status": "success",
                "artifact_path": path,
                "artifact_hash": digest,
                "metrics": getattr(result, "metrics", {}),
            },
        )

    @staticmethod
    def _is_saber_group(group_name: str) -> bool:
        return str(group_name).startswith("saber:")

    @staticmethod
    def _safe_output_suffix(group_name: str) -> str:
        return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in str(group_name))

    @staticmethod
    def _tool_status_key(tool: str, group_name: str) -> str:
        return f"svf_tool_status:{tool}:{group_name}"

    @staticmethod
    def _materialization_marker_key(tool: str, group_name: str) -> str:
        return f"svf_db_import:{tool}:{group_name}"

    def _load_tool_status(self, tool: str, group_name: str) -> Dict[str, Any]:
        raw = self._db.get_metadata(self._tool_status_key(tool, group_name))
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _tool_status_success(self, tool: str, group_name: str, artifact_fingerprint: str) -> bool:
        data = self._load_tool_status(tool, group_name)
        return (
            data.get("status") == "success"
            and data.get("artifact_fingerprint") == artifact_fingerprint
        )

    def _write_tool_status(
        self,
        tool: str,
        group_name: str,
        artifact_fingerprint: str,
        *,
        status: str,
        timed_out: bool,
        result: Optional[SvfResult] = None,
        artifact_path: str = "",
        artifact_hash: str = "",
        metrics: Optional[Dict[str, Any]] = None,
    ) -> None:
        payload = {
            "artifact_fingerprint": artifact_fingerprint,
            "status": status,
            "timed_out": timed_out,
            "updated_at": time.time(),
            "artifact_path": artifact_path,
            "artifact_hash": artifact_hash,
            "output_hash": artifact_hash,
            "metrics": getattr(result, "metrics", {}) if result else (metrics or {}),
            "error": str(getattr(result, "stderr", ""))[-2000:] if result else "",
        }
        self._db.set_metadata(
            self._tool_status_key(tool, group_name),
            json.dumps(payload, sort_keys=True),
        )

    def _validated_replay_artifact(
        self,
        tool: str,
        group_name: str,
        artifact_fingerprint: str,
        status: Dict[str, Any],
        project_root: Path,
    ) -> Optional[tuple[Path, str, str]]:
        if (
            status.get("status") != "success"
            or status.get("artifact_fingerprint") != artifact_fingerprint
        ):
            return None
        raw_path = str(status.get("artifact_path") or "")
        if raw_path:
            candidate = Path(raw_path)
            artifact_path = candidate if candidate.is_absolute() else project_root / candidate
        elif tool == "ander":
            artifact_path = self._ander_artifact_path(project_root, group_name)
        else:
            return None
        expected_hash = str(status.get("artifact_hash") or status.get("output_hash") or "")
        if not expected_hash or not artifact_path.is_file():
            return None
        actual_hash = self._file_hash(artifact_path)
        if actual_hash != expected_hash:
            logger.warning(
                "SVF resume: event=artifact_invalid tool=%s group=%s expected=%s actual=%s",
                tool,
                group_name,
                expected_hash[:12],
                actual_hash[:12],
            )
            return None
        return (
            artifact_path,
            actual_hash,
            self._relative_artifact_path(artifact_path, project_root),
        )

    def _materialization_marker_valid(
        self,
        tool: str,
        group_name: str,
        artifact_fingerprint: str,
        artifact_hash: str,
    ) -> bool:
        raw = self._db.get_metadata(self._materialization_marker_key(tool, group_name))
        if not raw:
            return False
        try:
            marker = json.loads(raw)
            row_count = int(marker.get("imported_row_count"))
            marker_generation = int(marker.get("db_generation", -1))
        except (json.JSONDecodeError, TypeError, ValueError, AttributeError):
            return False
        return (
            marker.get("schema_version") == self.MATERIALIZATION_SCHEMA_VERSION
            and marker.get("artifact_fingerprint") == artifact_fingerprint
            and marker.get("artifact_hash") == artifact_hash
            and marker_generation == self._db.get_svf_db_generation()
            and row_count >= 0
        )

    @observed("svf-import")
    def _materialize_group(
        self,
        tool: str,
        group_name: str,
        artifact_fingerprint: str,
        artifact_path: Path,
        artifact_hash: str,
        artifact_relpath: str,
    ) -> bool:
        started = time.monotonic()
        try:
            bugs: List[Dict[str, Any]] = []
            if tool == "saber":
                data = json.loads(artifact_path.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or not isinstance(data.get("bugs"), list):
                    raise ValueError("invalid Saber replay artifact")
                if not all(isinstance(item, dict) for item in data["bugs"]):
                    raise ValueError("invalid Saber bug entry")
                bugs = list(data["bugs"])

            generation = self._db.get_svf_db_generation()
            if self._compile_preparation is not None:
                self._compile_preparation.validate()
            with self._db.svf_materialization_transaction():
                self._db.purge_svf_data(group=group_name, commit=False)
                mapper = SvfOutputMapper(
                    self._db,
                    svf_group=group_name,
                    project_root=self._project_root,
                    tu_identities=self._group_identities.get(group_name),
                )
                if tool == "ander":
                    row_count = mapper.import_callgraph(artifact_path, commit=False)
                else:
                    row_count = mapper.import_saber_bugs(bugs, commit=False)
                marker = {
                    "schema_version": self.MATERIALIZATION_SCHEMA_VERSION,
                    "artifact_fingerprint": artifact_fingerprint,
                    "artifact_path": artifact_relpath,
                    "artifact_hash": artifact_hash,
                    "imported_row_count": int(row_count),
                    "db_generation": generation,
                    "imported_at": time.time(),
                    "import_seconds": time.monotonic() - started,
                }
                self._db.set_metadata(
                    self._materialization_marker_key(tool, group_name),
                    json.dumps(marker, sort_keys=True),
                    commit=False,
                )
            logger.info(
                "[svf-import] tool=%s group=%s rows=%d wall_seconds=%.3f",
                tool,
                group_name,
                row_count,
                time.monotonic() - started,
            )
            return True
        except Exception as exc:
            logger.warning(
                "SVF materialization failed: event=recovery_failed tool=%s group=%s error=%s",
                tool,
                group_name,
                exc,
            )
            return False

    def _materialization_current(self, project_root: Path) -> bool:
        raw = self._db.get_metadata(self.MATERIALIZATION_STATE_KEY)
        if not raw:
            return False
        try:
            state = json.loads(raw)
            groups = state.get("groups")
        except (json.JSONDecodeError, TypeError, AttributeError):
            return False
        generation = self._db.get_svf_db_generation()
        try:
            state_generation = int(state.get("db_generation", -1))
        except (TypeError, ValueError):
            return False
        if (
            state.get("schema_version") != self.MATERIALIZATION_SCHEMA_VERSION
            or state_generation != generation
            or not isinstance(groups, list)
        ):
            return False
        for item in groups:
            if not isinstance(item, dict):
                return False
            tool = str(item.get("tool") or "")
            group_name = str(item.get("group") or "")
            raw_marker = self._db.get_metadata(self._materialization_marker_key(tool, group_name))
            try:
                marker = json.loads(raw_marker)
            except (json.JSONDecodeError, TypeError):
                return False
            try:
                marker_generation = int(marker.get("db_generation", -1))
            except (TypeError, ValueError, AttributeError):
                return False
            if (
                marker.get("schema_version") != self.MATERIALIZATION_SCHEMA_VERSION
                or marker_generation != generation
            ):
                return False
            try:
                row_count = int(marker.get("imported_row_count"))
            except (TypeError, ValueError, AttributeError):
                return False
            artifact_fingerprint = str(marker.get("artifact_fingerprint") or "")
            artifact_hash = str(marker.get("artifact_hash") or "")
            artifact_relpath = str(marker.get("artifact_path") or "")
            status = self._load_tool_status(tool, group_name)
            if (
                row_count < 0
                or not artifact_fingerprint
                or not artifact_hash
                or not artifact_relpath
                or status.get("status") != "success"
                or status.get("artifact_fingerprint") != artifact_fingerprint
                or str(status.get("artifact_hash") or status.get("output_hash") or "")
                != artifact_hash
            ):
                return False
            artifact_path = Path(artifact_relpath)
            if not artifact_path.is_absolute():
                artifact_path = project_root / artifact_path
            if not artifact_path.is_file() or self._file_hash(artifact_path) != artifact_hash:
                return False
        return True

    def _mark_materialization_complete(self, bc_paths: Dict[str, Path]) -> None:
        generation = self._db.get_svf_db_generation()
        groups = [
            {
                "tool": "saber" if self._is_saber_group(group_name) else "ander",
                "group": group_name,
            }
            for group_name in sorted(bc_paths)
        ]
        for item in groups:
            raw = self._db.get_metadata(
                self._materialization_marker_key(item["tool"], item["group"])
            )
            if not raw:
                raise RuntimeError(
                    f"missing SVF materialization marker for {item['tool']}:{item['group']}"
                )
            marker = json.loads(raw)
            if int(marker.get("db_generation", -1)) != generation:
                raise RuntimeError(
                    f"stale SVF materialization marker for {item['tool']}:{item['group']}"
                )
        payload = {
            "schema_version": self.MATERIALIZATION_SCHEMA_VERSION,
            "db_generation": generation,
            "groups": groups,
            "updated_at": time.time(),
        }
        self._db.set_metadata(
            self.MATERIALIZATION_STATE_KEY,
            json.dumps(payload, sort_keys=True),
        )

    @staticmethod
    def _relative_artifact_path(artifact_path: Path, project_root: Path) -> str:
        return Path(
            os.path.relpath(Path(artifact_path).resolve(), Path(project_root).resolve())
        ).as_posix()

    def _ander_artifact_path(self, project_root: Path, group_name: str) -> Path:
        group_suffix = f"_{group_name}" if group_name != "default" else ""
        return project_root / f".zscope_svf{group_suffix}" / "callgraph_final.dot"

    def _write_saber_artifact(
        self,
        output_dir: Path,
        bugs: Sequence[Dict[str, Any]],
    ) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        normalized = sorted(
            (dict(item) for item in bugs),
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")),
        )
        payload = {
            "schema_version": self.MATERIALIZATION_SCHEMA_VERSION,
            "bugs": normalized,
        }
        artifact_path = output_dir / "saber_results.json"
        temporary_path = output_dir / (
            f".{artifact_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            temporary_path.write_text(
                json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n",
                encoding="utf-8",
            )
            temporary_path.replace(artifact_path)
        finally:
            if temporary_path.exists():
                temporary_path.unlink()
        return artifact_path

    def _tool_artifact_fingerprint(self, tool: str, group_name: str, bc_path: Path) -> str:
        payload = {
            "schema": 2,
            "tool": tool,
            "options": (
                ["-ander", "-dump-callgraph"]
                if tool == "ander"
                else ["separate-checkers-v2", "-leak", "-dfree", "-fileck-if-supported"]
            ),
            "bc_hash": self._file_hash(Path(bc_path)),
            "identity": self._analysis_identity(),
        }
        return digest_json(payload)

    def _analysis_identity(self) -> Dict[str, Any]:
        if not hasattr(self, "_analysis_tools"):
            self._analysis_tools = svf_identity(self._svf_bin_dir)
        return self._analysis_tools

    @staticmethod
    def _file_hash(path: Path) -> str:
        digest = hashlib.sha256()
        try:
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError:
            digest.update(b"__missing__")
        return digest.hexdigest()

    def _run_one_wpa_group(
        self,
        runner: Any,
        group_name: str,
        bc_path: Path,
        project_root: Path,
    ) -> SvfResult:
        logger.info("Running WPA analysis for group '%s' using %s", group_name, bc_path)
        group_suffix = f"_{group_name}" if group_name != "default" else ""
        output_dir = project_root / f".zscope_svf{group_suffix}"
        return cast(SvfResult, runner.run_ander(bc_path, output_dir))

    @staticmethod
    def _load_groups_config(project_root: Path, svf_groups_config: str) -> Dict[str, List[str]]:
        groups: Dict[str, List[str]] = {"default": []}
        if not svf_groups_config:
            return groups

        groups_path = Path(svf_groups_config)
        if not groups_path.is_absolute():
            groups_path = project_root / groups_path
        if not groups_path.exists():
            logger.warning("SVF groups config not found: %s", groups_path)
            return groups
        try:
            with open(groups_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return {str(k): list(v or []) for k, v in data.items()}
        except (json.JSONDecodeError, OSError, TypeError) as exc:
            logger.error("Failed to parse SVF groups config %s: %s", groups_path, exc)
        return groups

    def _cache_config(self) -> Dict[str, Any]:
        return {
            "cache_schema_version": 7,
            "lazy_bitcode": self._lazy_bitcode_enabled(self.lazy_bitcode),
            "lazy_bitcode_override": os.environ.get("Z_SCOPE_SVF_LAZY_BITCODE", ""),
            "cluster_byte_budgets": [self._scope_config.max_cluster_bc_bytes,
                                     self._scope_config.max_saber_cluster_bc_bytes],
            "memory_factors": [_memory_factor("ander"), _memory_factor("saber")],
            "tool_identity": self._analysis_identity(),
            "svf_bin_dir": str(self._svf_bin_dir or ""),
            "gclang_path": str(self._gclang),
            "get_bc_path": str(self._get_bc),
            "llvm_link_path": str(self._llvm_link),
            "scope": self._scope_config.mode,
            "entry_depth": self._scope_config.entry_depth,
            "max_selected_tus": self._scope_config.max_selected_tus,
            "fallback": self._scope_config.fallback,
            "always_include": self._scope_config.always_include,
            "symbol_closure": self._scope_config.symbol_closure,
            "exclusive_pools": self._scope_config.exclusive_pools,
            "shared_pools": self._scope_config.shared_pools,
            "execution_lanes": "shared_wpa_and_saber_checkers",
        }

    @staticmethod
    def _normalize_entry_functions(entries: Optional[Sequence[Any]]) -> List[str]:
        if not entries:
            return []
        normalized: List[str] = []
        seen = set()
        for entry in entries:
            name = entry.function_name if isinstance(entry, FunctionEntry) else entry
            if not name:
                continue
            name = str(name)
            if name in seen:
                continue
            seen.add(name)
            normalized.append(name)
        return normalized

    @staticmethod
    def _compute_aggregate_hash(
        compile_commands_path: Path,
        groups_config: Optional[Dict] = None,
        execution_config: Optional[Dict[str, Any]] = None,
        entry_functions: Optional[Sequence[str]] = None,
        *,
        sort_entry_functions: bool = True,
    ) -> str:
        try:
            with open(compile_commands_path, "r", encoding="utf-8") as f:
                commands = json.load(f)
        except (json.JSONDecodeError, OSError):
            return ""

        c_exts = {".c", ".cc", ".cpp", ".cxx"}
        source_files = []
        for cmd in commands:
            src = cmd.get("file", "")
            if Path(src).suffix.lower() in c_exts:
                src_path = Path(src)
                if not src_path.is_absolute():
                    src_path = Path(cmd.get("directory", ".")) / src_path
                source_files.append(src_path.resolve())
        source_files.sort()

        agg = hashlib.sha256()
        agg.update(
            json.dumps(
                [command_identity(row, compile_commands_path.parent) for row in commands],
                sort_keys=True,
            ).encode()
        )
        if groups_config:
            agg.update(json.dumps(groups_config, sort_keys=True).encode("utf-8"))
        if execution_config:
            agg.update(json.dumps(execution_config, sort_keys=True).encode("utf-8"))
        if entry_functions:
            entries = list(entry_functions)
            if sort_entry_functions:
                entries = sorted(entries)
            agg.update(json.dumps(entries, sort_keys=True).encode("utf-8"))

        for fp in source_files:
            agg.update(str(fp).encode("utf-8"))
            try:
                with open(fp, "rb") as f:
                    for chunk in iter(lambda: f.read(8192), b""):
                        agg.update(chunk)
            except OSError:
                agg.update(b"__missing__")
        return agg.hexdigest()[:32]

    @staticmethod
    def _compute_artifact_hash(
        bc_paths: Dict[str, Path],
        groups_config: Optional[Dict] = None,
        execution_config: Optional[Dict[str, Any]] = None,
        entry_functions: Optional[Sequence[str]] = None,
    ) -> str:
        agg = hashlib.sha256()
        if groups_config:
            agg.update(json.dumps(groups_config, sort_keys=True).encode("utf-8"))
        if execution_config:
            agg.update(json.dumps(execution_config, sort_keys=True).encode("utf-8"))
        if entry_functions:
            agg.update(json.dumps(sorted(entry_functions), sort_keys=True).encode("utf-8"))
        for group_name, path in sorted(bc_paths.items()):
            agg.update(str(group_name).encode("utf-8"))
            agg.update(str(Path(path).resolve()).encode("utf-8"))
            try:
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(8192), b""):
                        agg.update(chunk)
            except OSError:
                agg.update(b"__missing__")
        return agg.hexdigest()[:32]
