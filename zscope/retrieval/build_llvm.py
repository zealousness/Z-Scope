"""
LLVM Bitcode builder — wraps gllvm/wllvm to produce whole-program .bc from compile_commands.json.

流程：
1. 读取 compile_commands.json
2. 用 gclang 替换原始编译器，注入 -g -O0
3. 编译每个 TU 为 .o（内嵌 bitcode）
4. get-bc 提取 .bc，llvm-link 合并为单一 .bc
"""

import json
from ..common.scan_profile import current_profile
import logging
import os
import hashlib
import re
import shlex
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

from .bitcode_scope import (
    BitcodeScopeConfig,
    BitcodeScopePlan,
    BitcodeSymbols,
    ENTRY_CLUSTER_STRATEGY_VERSION,
    EntryBitcodeCluster,
    EntryBitcodeSelector,
    ExclusivePoolClassifier,
    LlvmNmSymbolReader,
)
from .indexing_identity import (
    atomic_json,
    dependencies_current,
    executable_identity,
    command_identity,
    digest_json,
    InputValidator,
    include_probes_current,
)
from .bitcode_compile import BitcodeInputValidator
from .knowledge_db import KnowledgeDB
from .indexing_runtime import admitted_workers, run_process, observed
from .llvm_toolchain import matching_clang

logger = logging.getLogger(__name__)


class BitcodeBuilder:
    """从 compile_commands.json 构建全程序 LLVM bitcode。"""

    # compile_commands.json 中需要跳过的 -D 宏（通常含未展开的 Make 函数）
    _SKIP_DEFINE_NAMES = {
        "__FILENAME__",
        "__VOSFILENAME__",
    }
    _DEFAULT_EXCLUSIVE_POOL = "default"
    _MANIFEST_VERSION = 3
    _LINK_MANIFEST_VERSION = 3

    def __init__(
        self,
        source_root: Path,
        compile_commands_path: Path,
        output_dir: Optional[Path] = None,
        gclang_path: str = "gclang",
        get_bc_path: str = "get-bc",
        llvm_link_path: str = "llvm-link",
        timeout: Optional[float] = 1800.0,
        compile_flags: Optional[Dict[str, Any]] = None,
        max_compile_workers: Optional[int] = None,
    ):
        self.source_root = Path(source_root).resolve()
        self.compile_commands_path = Path(compile_commands_path).resolve()
        # 在 WSL 中，/mnt/ 路径上的 NTFS 文件系统与 gclang 的 objcopy 不兼容
        # 自动重定向到 Linux 原生临时目录
        default_out = self.source_root / ".zscope_bc"
        if output_dir is None and str(self.source_root).startswith("/mnt/"):
            import tempfile

            context = hashlib.sha256(str(self.source_root).encode()).hexdigest()[:24]
            default_out = Path(tempfile.gettempdir()) / (
                "zscope_bc_" + str(getattr(os, "getuid", lambda: 0)()) + "_" + context
            )
            logger.info("WSL detected: using native temp dir for bitcode: %s", default_out)
        self.output_dir = Path(output_dir or default_out).resolve()
        self.gclang = gclang_path
        self.get_bc = get_bc_path
        self.llvm_link = llvm_link_path
        self.timeout = timeout
        self.compile_flags = compile_flags or {}
        self.max_compile_workers = max_compile_workers
        # Map of generated .bc Path -> original c_src_path
        self._bc_to_src: Dict[Path, Path] = {}
        self._bc_compile_index: Dict[Path, int] = {}
        self._env = self._make_gllvm_env()
        self._manifest_path = self.output_dir / "bitcode_manifest.json"
        self._manifest: Dict[str, Any] = {}
        self._manifest_dirty = False
        self._state_lock = threading.Lock()
        self.reused_linked_groups: set[str] = set()
        self.failed_tus: List[Dict[str, str]] = []
        self.compile_memory_mb = max(256, int(os.environ.get("Z_SCOPE_BITCODE_MEMORY_MB", "4096")))
        self._compilers: Dict[bool, Optional[str]] = {}
        self._tools_identity: Optional[Dict[str, Any]] = None
        self._llvm_link_identity: Optional[Dict[str, Any]] = None
        self._llvm_nm_identity: Optional[tuple[str, str]] = None
        self._group_inputs: Dict[str, List[Path]] = {}
        self._linked_inputs_by_path: Dict[str, List[Path]] = {}
        self._physical_link_inputs: Dict[str, List[Path]] = {}
        self._identical_variant_aliases: Dict[str, List[Dict[str, str]]] = {}
        self._link_duplicate_symbols: Dict[str, List[Dict[str, Any]]] = {}
        self.failed_links: List[str] = []
        self.cancel = threading.Event()
        self._compile_preparation: Any = None
        self._input_validator = BitcodeInputValidator([self.output_dir])
        self._native_probe_receipts: Dict[str, Dict[str, Any]] = {}
        self._fresh_probe_indexer: Optional[tuple[str, Dict[str, Any]]] = None
        self._fresh_probe_path = ""
        self._fresh_probe_checked = False
        self._validation_receipts: Dict[Path, Dict[str, Any]] = {}

    def _matching_compiler(self, cxx: bool) -> Optional[str]:
        with self._state_lock:
            if cxx not in self._compilers:
                compiler = matching_clang(self.llvm_link, cxx=cxx, environment=self._env)
                self._compilers[cxx] = compiler
                if compiler:
                    self._env["LLVM_CXX_NAME" if cxx else "LLVM_CC_NAME"] = compiler
            return self._compilers[cxx]

    def _tool_identity(self) -> Dict[str, Any]:
        self._matching_compiler(False)
        self._matching_compiler(True)
        with self._state_lock:
            if self._tools_identity is None:
                self._tools_identity = {
                    name: executable_identity(path)
                    for name, path in {
                        "clang": self._compilers.get(False) or "clang-unavailable",
                        "clang++": self._compilers.get(True) or "clang++-unavailable",
                        "gclang": self.gclang,
                        "get-bc": self.get_bc,
                        "llvm-link": self.llvm_link,
                    }.items()
                }
            return self._tools_identity

    def _link_tool_identity(self) -> Dict[str, Any]:
        with self._state_lock:
            if self._llvm_link_identity is None:
                if self._tools_identity is not None and "llvm-link" in self._tools_identity:
                    self._llvm_link_identity = self._tools_identity["llvm-link"]
                else:
                    self._llvm_link_identity = executable_identity(self.llvm_link)
            return self._llvm_link_identity

    @staticmethod
    def _make_gllvm_env() -> dict:
        """构建 gllvm 所需的环境变量（LLVM_COMPILER, LLVM_CC_NAME）。"""
        env = os.environ.copy()
        # 确保关键系统路径在 PATH 中（WSL 最小 shell 可能缺失）
        path = env.get("PATH", "")
        for d in ["/usr/bin", "/usr/local/bin", "/usr/sbin"]:
            if d not in path:
                path = d + ":" + path
        env["PATH"] = path
        # gllvm 需要 LLVM_COMPILER 指明编译器家族
        if "LLVM_COMPILER" not in env:
            env["LLVM_COMPILER"] = "clang"
        return env

    @observed("bitcode-build-link")
    def build(
        self,
        groups: Optional[Dict[str, List[str]]] = None,
        *,
        scope_config: Optional[BitcodeScopeConfig] = None,
        entry_functions: Optional[Sequence[Any]] = None,
        knowledge_db: Optional[Any] = None,
        project_root: Optional[Path] = None,
        auto_entry_clusters: bool = False,
        saber_groups: bool = False,
        saber_full_group: bool = False,
        only_sources: Optional[Set[str]] = None,
    ) -> Dict[str, Path]:
        """执行完整构建流程，返回各分组合并后的 .bc 路径字典。

        groups: 可选的分组配置，格式 {"group_name": ["exclude_file1.c", ...]}
        only_sources: 惰性构建的 scope 计划（源文件集合）。仅编译计划内的 TU；
            None 表示全量编译。选择与链接仍发生在实际编译出的 .bc 上。
        """
        from .compile_commands_prepare import _lock

        with _lock(self.output_dir):
            return self._build_locked(groups, scope_config, entry_functions, knowledge_db,
                                      project_root, auto_entry_clusters, saber_groups, saber_full_group, only_sources)

    def _build_locked(self, groups, scope_config, entry_functions, knowledge_db, project_root,
                      auto_entry_clusters, saber_groups, saber_full_group, only_sources) -> Dict[str, Path]:
        self._manifest = self._load_manifest()
        self._recover_tu_checkpoints()
        self._manifest_dirty = False
        self._bc_to_src.clear()
        self._bc_compile_index.clear()
        self._physical_link_inputs.clear()
        self._identical_variant_aliases.clear()
        self._link_duplicate_symbols.clear()
        self.reused_linked_groups.clear()
        self.failed_tus.clear()
        self._compilers.clear()
        self._tools_identity = None
        self._llvm_link_identity = None
        self._llvm_nm_identity = None
        self._env = self._make_gllvm_env()
        self.cancel.clear()
        self._input_validator = BitcodeInputValidator([self.output_dir])
        self._native_probe_receipts = {}
        self._validation_receipts.clear()
        if (
            isinstance(knowledge_db, KnowledgeDB)
            and knowledge_db.get_metadata("clang_fact_frontend") == "batch"
        ):
            self._native_probe_receipts = {
                row["command_id"]: row
                for row in knowledge_db.get_build_contexts()
                if row.get("status") == "indexed" and row.get("dependencies_complete")
            }
        self._fresh_probe_path = next(
            (row["tool"]["path"] for row in self._native_probe_receipts.values()
             if row.get("tool", {}).get("path")),
            "zscope-clang-indexer",
        )
        self._fresh_probe_checked = False
        self._fresh_probe_indexer = None
        self.failed_links.clear()
        self._group_inputs.clear()
        self._linked_inputs_by_path.clear()
        started = time.monotonic()
        build_saber_groups = saber_groups or saber_full_group

        commands = self._load_compile_commands()
        all_commands = commands
        commands = list(
            {
                digest_json(command_identity(row, self.compile_commands_path.parent)): row
                for row in commands
            }.values()
        )
        if not commands:
            logger.error("No compile commands loaded")
            return {}

        planned_commands = commands
        if only_sources is not None:
            commands = self._filter_commands_for_scope_plan(commands, only_sources)
            if not commands:
                logger.warning("Scope plan matched no compile commands; falling back to full build")
                commands = self._load_compile_commands()

        logger.info("Building bitcode for %d translation units", len(commands))
        selected = {
            digest_json(command_identity(row, self.compile_commands_path.parent))
            for row in commands
        }
        self._manifest["attempts"] = {
            digest_json(command_identity(row, self.compile_commands_path.parent)): {
                "source": command_identity(row, self.compile_commands_path.parent)["source"],
                "status": (
                    "planned"
                    if digest_json(command_identity(row, self.compile_commands_path.parent))
                    in selected
                    else "not_selected"
                ),
                "reason": (
                    ""
                    if digest_json(command_identity(row, self.compile_commands_path.parent))
                    in selected
                    else "existing_scope_selection"
                ),
            }
            for row in all_commands
        }
        self._manifest["link_errors"] = {}
        self._manifest["analysis_tasks"] = []
        self._manifest["memory_budget_skips"] = []
        self._manifest["group_entries"] = {}
        self._manifest["symbol_coverage"] = {
            "lazy": only_sources is not None and len(commands) < len(planned_commands),
            "initial_tus": len(commands),
            "supplemented_sources": [],
            "groups": {},
        }
        self._supplement_commands: Dict[Path, List[tuple[int, dict]]] = {}
        self._supplement_attempted: Set[Path] = set()
        self._supplement_definitions: Dict[str, Set[Path]] = {}
        self._scope_db = knowledge_db
        self._scope_exclusions: Sequence[str] = ()
        self._scope_observed = False
        if self._manifest["symbol_coverage"]["lazy"]:
            for index, command in enumerate(planned_commands):
                source = self._resolve_source_file(command["file"], command["directory"])
                self._supplement_commands.setdefault(source, []).append((index, command))
        self._manifest_dirty = True
        self._save_manifest()

        # 逐 TU 编译
        workers = self._build_worker_count(len(commands), self.max_compile_workers)
        logger.info("Building bitcode with %d gclang worker(s)", workers)
        if not workers:
            for cmd in commands:
                self._record_tu_failure(cmd.get("file", ""), "insufficient_compile_memory")
            for context in selected:
                self._manifest["attempts"][context].update(
                    status="not_executed", reason="insufficient_compile_memory"
                )
            self._manifest["analysis_tasks"] = []
            self._manifest_dirty = True
            self._save_manifest()
            return {}
        from ..orchestration.jobs.scheduler_hook import report_job_phase, report_job_progress

        report_job_phase(
            "indexing_bitcode",
            message=f"compiling LLVM bitcode for {len(commands)} translation unit(s)",
            total=len(commands),
            unit="bitcode_tus",
        )
        compiled_done = 0
        if workers == 1:
            for idx, cmd in enumerate(commands):
                self._compile_tu(cmd, idx)
                self._checkpoint_context(cmd)
                compiled_done += 1
                report_job_progress(
                    completed=compiled_done,
                    total=len(commands),
                    active=min(workers, len(commands) - compiled_done),
                    unit="bitcode_tus",
                )
        else:
            with ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="zscope-gclang"
            ) as executor:
                futures = {
                    executor.submit(self._compile_tu, cmd, idx): cmd
                    for idx, cmd in enumerate(commands)
                }
                try:
                    for future in as_completed(futures):
                        try:
                            future.result()
                        except Exception as exc:
                            logger.warning("Bitcode worker failed: %s", exc)
                            command = futures[future]
                            context = digest_json(
                                command_identity(command, self.compile_commands_path.parent)
                            )
                            with self._state_lock:
                                self._manifest["attempts"][context].update(
                                    status="failed", reason="worker_exception:" + str(exc)
                                )
                                self._manifest_dirty = True
                            self._record_tu_failure(
                                command.get("file", ""), "worker_exception:" + str(exc)
                            )
                        self._checkpoint_context(futures[future])
                        compiled_done += 1
                        report_job_progress(
                            completed=compiled_done,
                            total=len(commands),
                            active=min(workers, len(commands) - compiled_done),
                            unit="bitcode_tus",
                        )

                except BaseException:
                    self.cancel.set()
                    for future in futures:
                        future.cancel()
                    raise
        report_job_progress(
            completed=compiled_done,
            total=len(commands),
            active=0,
            unit="bitcode_tus",
            force=True,
        )

        if self._compile_preparation is not None:
            self._compile_preparation.validate()
        if not self._bc_to_src:
            self._manifest["analysis_tasks"] = []
            self._manifest_dirty = True
            self._save_manifest()
            logger.error("No .bc files produced")
            return {}

        # 准备分组及排除列表
        if not groups:
            groups = {"default": []}

        selector: Optional[EntryBitcodeSelector] = None
        scope_entry_names = self._entry_names(entry_functions or [])
        project_root_path = Path(project_root or self.source_root)
        if scope_config and scope_config.mode != "full" and entry_functions and knowledge_db:
            selector = EntryBitcodeSelector(
                db=knowledge_db,
                source_root=self.source_root,
                project_root=project_root_path,
                config=scope_config,
            )
        pool_classifier = ExclusivePoolClassifier(
            source_root=self.source_root,
            project_root=project_root_path,
            pools=scope_config.exclusive_pools if scope_config else [],
            shared_pools=scope_config.shared_pools if scope_config else [],
        )
        symbol_reader = selector.symbol_reader if selector else LlvmNmSymbolReader()
        if isinstance(symbol_reader, LlvmNmSymbolReader):
            self._prepare_symbol_summaries(symbol_reader)

        results: Dict[str, Path] = {}
        # 为每组过滤并合并 bc 文件
        target_parts = self._observed_groups(project_root_path)
        group_specs = [
            (name if not target else (target if name == "default" else f"{name}__{target}"), excludes, members)
            for name, excludes in groups.items()
            for target, members in target_parts.items()
        ]
        if group_specs:
            report_job_phase(
                "indexing_bitcode_link",
                message=f"linking {len(group_specs)} LLVM bitcode group(s)",
                total=len(group_specs),
                unit="bitcode_groups",
            )
        for group_index, (group_name, exclude_list, members) in enumerate(group_specs, start=1):
            logger.info(
                "Preparing bitcode group '%s' (excluding %d pattern(s))",
                group_name,
                len(exclude_list),
            )
            previous_selected_bcs = self._load_previous_scope_plan_bcs(
                group_name,
                Path(project_root or self.source_root),
            )

            group_bcs = []
            bc_items = sorted(
                self._bc_to_src.items(),
                key=lambda item: self._bc_compile_index.get(item[0], len(commands)),
            )
            for bc_path, src_path in bc_items:
                src_name = src_path.name
                if (members is not None and bc_path not in members) or any(ex in src_name for ex in exclude_list):
                    continue
                group_bcs.append(bc_path)

            if not group_bcs:
                logger.warning("No .bc files left for group '%s' after exclusions", group_name)
                continue
            candidate_group_bcs = list(group_bcs)
            self._scope_exclusions = exclude_list
            self._scope_observed = members is not None

            selected_items: List[
                tuple[str, List[Path], Optional[BitcodeScopePlan], Optional[set[str]], bool]
            ] = []
            if selector and auto_entry_clusters:
                cluster_prefix = (
                    "entry_cluster" if group_name == "default" else f"{group_name}__entry_cluster"
                )
                clusters = self._load_or_build_entry_clusters(
                    selector=selector,
                    group_name=group_name,
                    group_prefix=cluster_prefix,
                    candidate_bcs=group_bcs,
                    bc_to_src=self._bc_to_src,
                    entries=entry_functions or [],
                    scope_config=scope_config,
                )
                for cluster in clusters:
                    logger.info(
                        "SVF bitcode scope for group '%s': %d/%d .bc selected%s",
                        cluster.group_name,
                        len(cluster.selected_bcs),
                        len(group_bcs),
                        (
                            f" (fallback={cluster.plan.fallback_reason})"
                            if cluster.plan.fallback_reason
                            else ""
                        ),
                    )
                    selected_items.append(
                        (cluster.group_name, cluster.selected_bcs, cluster.plan, None, True)
                    )
            elif selector:
                selected_bcs, plan = selector.select(
                    group_name=group_name,
                    candidate_bcs=group_bcs,
                    bc_to_src=self._bc_to_src,
                    entries=entry_functions or [],
                )
                logger.info(
                    "SVF bitcode scope for group '%s': %d/%d .bc selected%s",
                    group_name,
                    len(selected_bcs),
                    len(group_bcs),
                    f" (fallback={plan.fallback_reason})" if plan.fallback_reason else "",
                )
                selected_items.append(
                    (group_name, selected_bcs, plan, previous_selected_bcs, False)
                )
            elif scope_config and pool_classifier.enabled:
                plan = self._full_scope_plan(group_name, scope_entry_names, group_bcs)
                selected_items.append((group_name, group_bcs, plan, previous_selected_bcs, False))
            else:
                selected_items.append((group_name, group_bcs, None, previous_selected_bcs, False))

            if build_saber_groups and selector and scope_config:
                self._build_saber_merge_groups(
                    results=results,
                    selector=selector,
                    source_group_name=group_name,
                    candidate_bcs=candidate_group_bcs,
                    bc_to_src=self._bc_to_src,
                    entries=entry_functions or [],
                    pool_classifier=pool_classifier,
                    symbol_reader=symbol_reader,
                    scope_config=scope_config,
                )

            for (
                selected_group_name,
                selected_bcs,
                selected_plan,
                reuse_bcs,
                direct_link,
            ) in selected_items:
                if not selected_bcs:
                    self._record_scope_skips(selected_group_name, selected_plan)
                    logger.warning("No .bc files selected for group '%s'", selected_group_name)
                    continue
                if direct_link:
                    selected_bcs = self._audit_and_supplement(
                        selected_group_name, selected_bcs, pool_classifier, symbol_reader,
                        scope_config.max_cluster_bc_bytes if scope_config else None,
                    )
                    if self._skip_oversized_group(
                        selected_group_name, selected_bcs, selected_plan,
                        scope_config.max_cluster_bc_bytes if scope_config else None,
                    ):
                        continue
                    merged = self._link_all(
                        selected_bcs,
                        selected_group_name,
                        previous_selected_bcs=reuse_bcs,
                        symbol_reader=symbol_reader,
                    )
                    if merged:
                        results[selected_group_name] = merged
                        self._record_group_entries(selected_group_name, selected_plan)
                    if selected_plan:
                        duplicate_symbols = self._link_duplicate_symbols.get(
                            selected_group_name, []
                        )
                        if duplicate_symbols:
                            selected_plan.duplicate_symbols = duplicate_symbols
                            selected_plan.skipped_variants.append(
                                {
                                    "group_name": selected_group_name,
                                    "exclusive_pool": "",
                                    "reason": "observed_link_target_required",
                                    "duplicate_symbols": duplicate_symbols,
                                }
                            )
                        self._write_scope_plan(selected_plan)
                    continue
                link_variants, duplicate_symbols = self._exclusive_pool_link_variants(
                    group_name=selected_group_name,
                    bc_files=selected_bcs,
                    all_bcs=candidate_group_bcs,
                    bc_to_src=self._bc_to_src,
                    pool_classifier=pool_classifier,
                    symbol_reader=symbol_reader,
                )
                if selected_plan:
                    selected_plan.duplicate_symbols = duplicate_symbols

                for variant in link_variants:
                    variant_name = str(variant["group_name"])
                    variant_bcs = self._audit_and_supplement(
                        variant_name, list(variant["bc_files"]), pool_classifier, symbol_reader,
                        scope_config.max_cluster_bc_bytes if scope_config else None,
                    )
                    if self._skip_oversized_group(
                        variant_name, variant_bcs, selected_plan,
                        scope_config.max_cluster_bc_bytes if scope_config else None,
                    ):
                        continue
                    if selected_plan:
                        selected_plan.link_variants.append(
                            {
                                "group_name": variant_name,
                                "exclusive_pool": variant.get("exclusive_pool", ""),
                                "shared_pools": list(variant.get("shared_pools") or []),
                                "selected_bcs": self._format_paths(variant_bcs),
                                "excluded_pools": list(variant.get("excluded_pools") or []),
                                "dependency_closure_added": list(
                                    variant.get("dependency_closure_added") or []
                                ),
                                "excluded_conflicting_bcs": list(
                                    variant.get("excluded_conflicting_bcs") or []
                                ),
                            }
                        )
                    merged = self._link_all(
                        variant_bcs,
                        variant_name,
                        previous_selected_bcs=(
                            reuse_bcs if variant_name == selected_group_name else None
                        ),
                        symbol_reader=symbol_reader,
                    )
                    if merged:
                        results[variant_name] = merged
                        self._record_group_entries(variant_name, selected_plan)
                        continue
                    if selected_plan:
                        remaining_duplicates = self._link_duplicate_symbols.get(
                            variant_name, []
                        )
                        selected_plan.skipped_variants.append(
                            {
                                "group_name": variant_name,
                                "exclusive_pool": variant.get("exclusive_pool", ""),
                                "reason": (
                                    "observed_link_target_required"
                                    if remaining_duplicates
                                    else "llvm-link_failed"
                                ),
                                "duplicate_symbols": remaining_duplicates
                                or self._duplicate_external_symbols(
                                    variant_bcs, symbol_reader
                                ),
                            }
                        )

                if selected_plan:
                    self._write_scope_plan(selected_plan)
            report_job_progress(
                completed=group_index,
                total=len(group_specs),
                active=max(0, len(group_specs) - group_index),
                unit="bitcode_groups",
                force=True,
            )

        completed_inputs = {
            str(path.resolve()): self._linked_inputs_by_path.get(str(path.resolve()), [])
            for path in results.values()
        }
        task_identities = {
            name: self.group_tu_identities(name, completed_inputs[str(path.resolve())])
            for name, path in results.items()
        }
        self._manifest["analysis_tasks"] = [
            {
                "group": name,
                "tool": "saber" if name.startswith("saber:") else "wpa",
                "bitcode": str(path),
                "inputs": [str(p) for p in completed_inputs[str(path.resolve())]],
                "input_tus": [
                    str(self._bc_to_src[p.resolve()])
                    for p in completed_inputs[str(path.resolve())]
                    if p.resolve() in self._bc_to_src
                ],
                "input_command_ids": list(task_identities[name]["command_ids"]),
                "variant_sources": dict(task_identities[name]["variant_sources"]),
                "scope": scope_config.mode if scope_config else "full",
                "bitcode_hash": self._file_hash(path),
            }
            for name, path in results.items()
        ]
        self._manifest["wall_seconds"] = time.monotonic() - started
        self._revalidate_compile_inputs()
        from .link_targets import receipt_status

        for target in self._manifest.get("observed_link_groups", []):
            try:
                current = json.loads(Path(target["basis"]).read_bytes())
                valid = current["target_id"] == target["target_id"] and receipt_status(current) == "current"
            except (KeyError, TypeError, OSError, ValueError):
                valid = False
            if not valid:
                self.failed_links.append("changed_link_receipt:" + target["group"])
                results.clear()
        self._manifest["duplicate_external_symbols"] = self._link_duplicate_symbols
        self._manifest["failed_links"] = self.failed_links
        self._manifest_dirty = True
        self._save_manifest()
        from .indexing_inventory import inventory

        atomic_json(
            self.output_dir / "indexing_inventory.json",
            inventory(self.compile_commands_path, self.output_dir, self._manifest),
        )
        return results

    def _remember_validation_receipt(self, path: Path, entry: Dict[str, Any]) -> None:
        if entry.get("dependencies_complete"):
            self._validation_receipts[path] = {
                key: entry[key] for key in (
                    "dependencies", "search_directories",
                    "include_probes", "include_lookups",
                ) if key in entry
            }

    def _native_probe_tool(self) -> Optional[tuple[str, Dict[str, Any]]]:
        from .clang_batch import find_indexer

        with self._state_lock:
            if self._fresh_probe_path and not self._fresh_probe_checked:
                self._fresh_probe_indexer = find_indexer(self._fresh_probe_path)
                self._fresh_probe_checked = True
            return self._fresh_probe_indexer

    def _revalidate_compile_inputs(self) -> None:
        validator = InputValidator([self.output_dir])
        owners: Dict[tuple[str, str, str], Set[Path]] = {}
        bad: Set[Path] = set()
        for path, receipt in self._validation_receipts.items():
            for kind in ("dependencies", "search_directories"):
                for filename, sha in receipt.get(kind, {}).items():
                    owners.setdefault((kind, filename, sha), set()).add(path)
            if receipt.get("include_lookups") is not None and not include_probes_current(
                receipt.get("include_probes"), receipt["include_lookups"]
            ):
                bad.add(path)

        def check(key: tuple[str, str, str]) -> bool:
            kind, filename, sha = key
            if kind == "dependencies":
                return validator.dependencies({filename: sha})
            return validator.searches({filename: sha})

        if owners:
            workers = max(1, admitted_workers(8, len(owners), 128))
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="zscope-bitcode-audit") as pool:
                for key, valid in zip(owners, pool.map(check, owners), strict=True):
                    if not valid:
                        bad.update(owners[key])
        attempts = {attempt.get("bitcode"): attempt for attempt in self._manifest["attempts"].values()}
        for path in sorted(bad):
            reason = "dependency_changed_before_analysis"
            self._record_tu_failure(str(self._bc_to_src[path]), reason)
            attempt = attempts.get(str(path))
            if attempt is not None:
                attempt.update(status="failed", reason=reason)

    def _record_group_entries(self, group: str, plan: Optional[BitcodeScopePlan]) -> None:
        self._manifest["group_entries"][group] = plan.entries if plan else []

    def _record_scope_skips(self, group: str, plan: Optional[BitcodeScopePlan]) -> None:
        if plan:
            self._manifest["memory_budget_skips"].extend(
                {**row, "group_name": group} for row in plan.skipped_variants
                if row["reason"] == "skipped_memory_budget"
            )
            self._write_scope_plan(plan)

    def _missing_project_symbols(
        self, bitcode: Sequence[Path], symbol_reader: Any,
    ) -> Dict[str, Set[Path]]:
        undefined: Set[str] = set()
        defined: Set[str] = set()
        for path in bitcode:
            symbols = symbol_reader.read_symbols(path)
            undefined.update(symbols.undefined)
            defined.update(symbols.defined)
        missing = undefined - defined
        uncached = sorted(missing - self._supplement_definitions.keys())
        names = {symbol: symbol for symbol in uncached}
        mangled = [symbol for symbol in uncached if symbol.startswith("_Z")]
        if mangled:
            tool = shutil.which(str(Path(self.llvm_link).with_name("llvm-cxxfilt")))
            if tool:
                try:
                    result = subprocess.run(
                        [tool], input="\n".join(mangled), text=True,
                        capture_output=True, check=True, timeout=10,
                    )
                    names.update({
                        symbol: decoded.partition("(")[0]
                        for symbol, decoded in zip(mangled, result.stdout.splitlines(), strict=True)
                    })
                except (OSError, subprocess.SubprocessError, ValueError):
                    pass
        definitions: Dict[str, Set[Path]] = {}
        db = self._scope_db
        unique_names = sorted(set(names.values()))
        if unique_names:
            function_files = db.get_function_files_batch(unique_names)
            for name in unique_names:
                definitions[name] = {
                    self._resolve_source_file(file_path, str(self.source_root))
                    for file_path in function_files.get(name, ())
                }
            for row in db.get_global_definitions_batch(unique_names):
                if row.get("definition_kind") in {"definition", "tentative_definition"} and row.get("file_path"):
                    definitions[row["name"]].add(
                        self._resolve_source_file(row["file_path"], str(self.source_root))
                    )
        self._supplement_definitions.update({
            symbol: definitions[name] for symbol, name in names.items()
        })
        return {symbol: self._supplement_definitions[symbol] for symbol in sorted(missing)
                if self._supplement_definitions[symbol]}

    def _audit_and_supplement(
        self, group: str, selected: List[Path], classifier: ExclusivePoolClassifier,
        symbol_reader: Any, byte_limit: Optional[int],
    ) -> List[Path]:
        coverage = self._manifest["symbol_coverage"]
        if not coverage["lazy"] or not selected or not isinstance(self._scope_db, KnowledgeDB):
            return selected
        missing = self._missing_project_symbols(selected, symbol_reader)
        additions: List[Path] = []
        report = {"initial_missing": {name: self._format_paths(paths) for name, paths in missing.items()},
                  "remaining_missing": sorted(missing), "supplemented_sources": []}
        coverage["groups"][group] = report
        if self._scope_observed or not missing:
            return selected
        size = sum(path.stat().st_size for path in selected)
        selected_sources = {self._bc_to_src[path] for path in selected}
        pools = {classifier.pool_for_source(source) for source in selected_sources} - {""}
        candidates: Dict[Path, Set[str]] = {}
        for symbol, providers in missing.items():
            viable = {p for p in providers if p in self._supplement_commands}
            if len(viable) == 1:
                source = next(iter(viable))
                candidates.setdefault(source, set()).add(symbol)
        attempts = 0
        for source, symbols in sorted(candidates.items()):
            if byte_limit is not None and size >= byte_limit:
                break
            commands = self._supplement_commands[source]
            if (
                source in selected_sources or len(commands) != 1
                or any(part in source.name for part in self._scope_exclusions)
                or (classifier.pool_for_source(source) or "") not in pools | {""}
                or classifier.shared_conflicts_for_source(source).intersection(pools)
            ):
                continue
            existing = [path for path, owner in self._bc_to_src.items() if owner == source]
            if not existing and source not in self._supplement_attempted:
                if attempts >= 16 or len(self._supplement_attempted) >= 64:
                    continue
                self._supplement_attempted.add(source)
                attempts += 1
                index, command = commands[0]
                self._compile_tu(command, index)
                self._checkpoint_context(command)
                existing = [path for path, owner in self._bc_to_src.items() if owner == source]
                if existing:
                    coverage["supplemented_sources"].append(self._format_path(source))
            if len(existing) != 1:
                continue
            path = existing[0]
            if isinstance(symbol_reader, LlvmNmSymbolReader) and path not in symbol_reader.verified_symbols:
                self._prepare_symbol_summaries(symbol_reader, [path])
            byte_count = path.stat().st_size
            if byte_limit is not None and size + byte_count > byte_limit:
                continue
            if not symbols.intersection(symbol_reader.read_symbols(path).defined):
                continue
            if self._duplicate_external_symbols([*selected, *additions, path], symbol_reader):
                continue
            additions.append(path)
            size += byte_count
        if additions:
            report["supplemented_sources"] = self._format_paths(self._bc_to_src[path] for path in additions)
            report["remaining_missing"] = sorted(
                self._missing_project_symbols([*selected, *additions], symbol_reader)
            )
        return [*selected, *additions]

    def _skip_oversized_group(
        self, group: str, paths: Sequence[Path], plan: Optional[BitcodeScopePlan],
        byte_limit: Optional[int],
    ) -> bool:
        if byte_limit is None:
            return False
        size = sum(path.stat().st_size for path in set(paths))
        if size <= byte_limit:
            return False
        record = {
            "group_name": group, "reason": "skipped_memory_budget",
            "input_bc_bytes": size, "max_cluster_bc_bytes": byte_limit,
            "entries": plan.entries if plan else [],
        }
        self._manifest["memory_budget_skips"].append(record)
        if plan:
            plan.skipped_variants.append(record)
            self._write_scope_plan(plan)
        logger.info("Skipping SVF group %s: %d bytes of bitcode exceeds %d", group, size, byte_limit)
        return True

    def _diagnostic_context(self, bitcode: Path, link_target: dict[str, Any] | None = None) -> dict[str, Any]:
        from .build_context import BuildContext

        entry = self._bitcode_entry(bitcode)
        command = entry.get("command")
        if not command:
            return {"build_context_id": None}
        context = BuildContext.create(command, tool=self._tool_identity(), dependencies=entry.get("dependencies", {}),
                                      dependencies_complete=entry.get("dependencies_complete", False), link_target=link_target)
        return {"build_context_id": context.context_id, "effective_command_id": context.command_id,
                "directory": command["directory"], "arguments": command["arguments"]}

    def _observed_groups(self, root: Path) -> dict[str, set[Path] | None]:
        from .link_targets import DIRECTORY, receipt_status

        evidence = []
        providers: dict[str, dict[str, dict[str, Any]]] = {}
        matched: dict[str, set[Path] | None] = {}
        remaining = set(self._bc_to_src)
        records = sorted((root / DIRECTORY).glob("*.json"))
        if records:
            by_command = {
                digest_json(self._bitcode_entry(bc).get("command")): bc for bc in remaining
            }
            # A prepared TU may have a different driver spelling from the one
            # used to generate the real ELF. Bind the original row by receipt ordinal.
            prep = self._compile_preparation
            if prep is not None:
                backup = Path(prep.real_path).parent / ".zscope-compile-commands" / "original" / (prep.original_digest + ".json")
                original = json.loads(backup.read_bytes())
                effective = json.loads(Path(prep.real_path).read_bytes())
                for old, new in zip(original, effective, strict=True):
                    base = self.compile_commands_path.parent
                    bc = by_command.get(digest_json(command_identity(new, base)))
                    if bc is not None:
                        by_command[digest_json(command_identity(old, base))] = bc
            for path in records:
                try:
                    record = json.loads(path.read_bytes())
                    if not isinstance(record, dict) or receipt_status(record) != "current":
                        continue
                except (ValueError, OSError, TypeError):
                    continue
                commands = {member["command_id"] for member in record["members"]}
                members = {by_command[key] for key in commands if key in by_command}
                if not members:
                    continue
                target = self._safe_group_suffix(Path(record["output"]).name) + "_" + record["target_id"][:12]
                for member in record["members"]:
                    if member["command_id"] not in by_command:
                        continue
                    context = self._diagnostic_context(by_command[member["command_id"]])
                    for symbol, kind in member["symbols"].items():
                        if kind not in {"T", "D", "B", "R", "S", "G"}:
                            continue
                        row = providers.setdefault(symbol, {}).setdefault(member["command_id"], {
                            "source": member["command"]["source"], "command_id": member["command_id"],
                            **context, "targets": [], "basis": [],
                        })
                        row["targets"].append(record["output"])
                        row["basis"].append(str(path))
                matched[target] = members
                remaining -= members
                evidence.append({"group": target, "target_id": record["target_id"],
                                 "output": record["output"], "basis": str(path),
                                 "recorded_commands": sorted(commands), "selected_members": len(members),
                                 "effective_commands": sorted(digest_json(self._bitcode_entry(bc)["command"]) for bc in members),
                                 "sources": sorted(str(self._bc_to_src[bc]) for bc in members)})
        self._manifest["resolved_link_conflicts"] = [
            {"symbol": symbol, "providers": list(rows.values()), "resolved": True,
             "coverage": {"before": len(rows), "after_separate_targets": len(rows),
                          "after_excluding_one": len(rows) - 1}}
            for symbol, rows in providers.items() if len(rows) > 1 and
            len({target for row in rows.values() for target in row["targets"]}) ==
            sum(len(row["targets"]) for row in rows.values())
        ]
        self._manifest["observed_link_groups"] = evidence
        if not matched:
            return {"": None}
        if remaining:
            matched["unattributed"] = remaining
        return matched

    def _filter_commands_for_scope_plan(
        self,
        commands: Sequence[dict],
        only_sources: Set[str],
    ) -> List[dict]:
        """Keep only the compile commands whose source is in the scope plan."""
        planned = {str(Path(source).resolve()) for source in only_sources}
        selected: List[dict] = []
        for cmd in commands:
            src_file = str(cmd.get("file") or "")
            directory = str(cmd.get("directory") or self.source_root)
            try:
                resolved = self._resolve_source_file(src_file, directory)
            except (OSError, ValueError):
                continue
            if str(resolved) in planned:
                selected.append(cmd)
        logger.info(
            "Lazy bitcode scope plan: %d/%d translation unit(s) required",
            len(selected),
            len(commands),
        )
        return selected

    def plan_required_sources(
        self,
        *,
        groups: Optional[Dict[str, List[str]]] = None,
        scope_config: Optional[BitcodeScopeConfig] = None,
        entry_functions: Optional[Sequence[Any]] = None,
        knowledge_db: Optional[Any] = None,
        project_root: Optional[Path] = None,
        auto_entry_clusters: bool = False,
    ) -> Optional[Set[str]]:
        """Return the union of scope-selected source files WITHOUT compiling.

        Prospective bitcode paths and KnowledgeDB facts are sufficient for
        reachability planning. Symbol closure and byte budgets apply only
        after the selected translation units have been compiled.

        Returns None whenever planning cannot bound the build (full mode, no
        selector inputs, empty plan) so the caller keeps the full compile.
        """
        commands = self._load_compile_commands()
        if not commands or knowledge_db is None or scope_config is None:
            return None
        if scope_config.mode == "full" or not entry_functions:
            return None

        selector = EntryBitcodeSelector(
            db=knowledge_db,
            source_root=self.source_root,
            project_root=Path(project_root or self.source_root),
            config=replace(scope_config, symbol_closure=False, max_cluster_bc_bytes=None),
        )
        bc_to_src: Dict[Path, Path] = {}
        all_sources: Set[Path] = set()
        for idx, cmd in enumerate(commands):
            src_file = str(cmd.get("file") or "")
            directory = str(cmd.get("directory") or self.source_root)
            try:
                resolved = self._resolve_source_file(src_file, directory)
            except (OSError, ValueError):
                continue
            context = digest_json(command_identity(cmd, self.compile_commands_path.parent))
            prospective_bc = self.output_dir / f"tu_{context[:24]}_{Path(src_file).stem}.o.bc"
            bc_to_src[prospective_bc] = resolved
            all_sources.add(resolved)
        if not bc_to_src:
            return None

        required: Set[Path] = set()
        for group_name, exclude_list in (groups or {"default": []}).items():
            group_bcs = [
                bc
                for bc, src in bc_to_src.items()
                if not any(ex in Path(src).name for ex in (exclude_list or []))
            ]
            if not group_bcs:
                continue
            if auto_entry_clusters:
                clusters = selector.cluster_entries(
                    group_prefix=f"plan_{group_name}",
                    candidate_bcs=group_bcs,
                    bc_to_src=bc_to_src,
                    entries=entry_functions,
                )
                selected_bcs: List[Path] = [
                    Path(bc).resolve() for cluster in clusters for bc in cluster.selected_bcs
                ]
            else:
                selected, _plan = selector.select(
                    group_name=f"plan_{group_name}",
                    candidate_bcs=group_bcs,
                    bc_to_src=bc_to_src,
                    entries=entry_functions,
                )
                selected_bcs = [Path(bc).resolve() for bc in selected]
            for bc in selected_bcs:
                src = bc_to_src.get(bc)
                if src is not None:
                    required.add(src)

        required.update(selector._always_include_sources(all_sources))
        if not required:
            return None
        logger.info(
            "SVF lazy bitcode plan: %d/%d source file(s) required by scope",
            len(required),
            len(all_sources),
        )
        return {str(src) for src in required}

    def translation_unit_count(self) -> int:
        return len({
            digest_json(command_identity(row, self.compile_commands_path.parent))
            for row in self._load_compile_commands()
        })

    def _load_or_build_entry_clusters(
        self,
        *,
        selector: EntryBitcodeSelector,
        group_name: str,
        group_prefix: str,
        candidate_bcs: Sequence[Path],
        bc_to_src: Dict[Path, Path],
        entries: Sequence[Any],
        scope_config: Optional[BitcodeScopeConfig],
    ) -> List[EntryBitcodeCluster]:
        fingerprint = self._entry_cluster_layout_fingerprint(
            group_name=group_name,
            candidate_bcs=candidate_bcs,
            bc_to_src=bc_to_src,
            entries=entries,
            scope_config=scope_config,
        )
        layout_path = self.output_dir / f"entry_cluster_layout_{group_name}.json"
        clusters = self._load_entry_cluster_layout(layout_path, fingerprint, entries)
        if clusters is not None:
            logger.info(
                "Reusing unchanged SVF entry cluster layout for group '%s' (%d cluster(s))",
                group_name,
                len(clusters),
            )
            return clusters

        clusters = selector.cluster_entries(
            group_prefix=group_prefix,
            candidate_bcs=candidate_bcs,
            bc_to_src=bc_to_src,
            entries=entries,
        )
        self._write_entry_cluster_layout(layout_path, fingerprint, clusters)
        return clusters

    def _entry_cluster_layout_fingerprint(
        self,
        *,
        group_name: str,
        candidate_bcs: Sequence[Path],
        bc_to_src: Dict[Path, Path],
        entries: Sequence[Any],
        scope_config: Optional[BitcodeScopeConfig],
    ) -> str:
        config_payload = {
            "group_name": group_name,
            "entry_cluster_strategy": ENTRY_CLUSTER_STRATEGY_VERSION,
            "compile_commands_hash": self._file_hash(self.compile_commands_path),
            "source_aggregate_hash": self._source_aggregate_hash(candidate_bcs, bc_to_src),
            "candidate_bitcode_hashes": [
                self._manifest.get("bitcode", {}).get(str(path), {}).get("bitcode_hash")
                for path in candidate_bcs
            ],
            "scope": getattr(scope_config, "mode", ""),
            "entry_depth": getattr(scope_config, "entry_depth", 0),
            "max_selected_tus": getattr(scope_config, "max_selected_tus", 0),
            "max_cluster_bc_bytes": getattr(scope_config, "max_cluster_bc_bytes", None),
            "fallback": getattr(scope_config, "fallback", ""),
            "always_include": list(getattr(scope_config, "always_include", []) or []),
            "symbol_closure": bool(getattr(scope_config, "symbol_closure", False)),
            "exclusive_pools": list(getattr(scope_config, "exclusive_pools", []) or []),
            "shared_pools": list(getattr(scope_config, "shared_pools", []) or []),
            "entries": [
                {
                    "function_name": str(getattr(entry, "function_name", entry) or ""),
                    "file_path": str(getattr(entry, "file_path", "") or ""),
                }
                for entry in entries
            ],
            "candidates": [
                {
                    "bc": str(Path(bc).resolve()),
                    "src": (
                        str(Path(bc_to_src.get(Path(bc).resolve(), "")).resolve())
                        if bc_to_src.get(Path(bc).resolve())
                        else ""
                    ),
                    "hash": self._file_hash(Path(bc).resolve()),
                }
                for bc in candidate_bcs
            ],
        }
        return hashlib.sha256(
            json.dumps(config_payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()

    def _source_aggregate_hash(
        self,
        candidate_bcs: Sequence[Path],
        bc_to_src: Dict[Path, Path],
    ) -> str:
        digest = hashlib.sha256()
        source_paths = sorted(
            {
                Path(src).resolve()
                for bc in candidate_bcs
                for src in [bc_to_src.get(Path(bc).resolve())]
                if src
            },
            key=lambda path: str(path),
        )
        for src_path in source_paths:
            digest.update(str(src_path).encode("utf-8"))
            digest.update(self._file_hash(src_path).encode("utf-8"))
        return digest.hexdigest()

    def _load_entry_cluster_layout(
        self,
        layout_path: Path,
        fingerprint: str,
        entries: Sequence[Any],
    ) -> Optional[List[EntryBitcodeCluster]]:
        if not layout_path.exists():
            return None
        try:
            data = json.loads(layout_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, TypeError):
            return None
        if not isinstance(data, dict) or data.get("fingerprint") != fingerprint:
            return None
        raw_clusters = data.get("clusters")
        if not isinstance(raw_clusters, list):
            return None
        entry_by_name = {
            str(getattr(entry, "function_name", entry) or ""): entry for entry in entries
        }
        clusters: List[EntryBitcodeCluster] = []
        for raw in raw_clusters:
            if not isinstance(raw, dict):
                return None
            group_name = str(raw.get("group_name") or "")
            raw_bcs = raw.get("selected_bcs")
            raw_plan = raw.get("plan")
            if not group_name or not isinstance(raw_bcs, list) or not isinstance(raw_plan, dict):
                return None
            selected_bcs = [Path(str(path)).resolve() for path in raw_bcs]
            plan = BitcodeScopePlan(
                group_name=group_name,
                mode=str(raw_plan.get("mode") or ""),
                entries=[str(value) for value in raw_plan.get("entries") or []],
                selected_sources=[str(value) for value in raw_plan.get("selected_sources") or []],
                selected_bcs=[str(value) for value in raw_plan.get("selected_bcs") or []],
                reachable_functions=[
                    str(value) for value in raw_plan.get("reachable_functions") or []
                ],
                unresolved_entries=[
                    str(value) for value in raw_plan.get("unresolved_entries") or []
                ],
                symbol_closure_added=[
                    str(value) for value in raw_plan.get("symbol_closure_added") or []
                ],
                fallback_reason=str(raw_plan.get("fallback_reason") or ""),
                exclusive_pool=str(raw_plan.get("exclusive_pool") or ""),
                duplicate_symbols=list(raw_plan.get("duplicate_symbols") or []),
                link_variants=list(raw_plan.get("link_variants") or []),
                skipped_variants=list(raw_plan.get("skipped_variants") or []),
            )
            clusters.append(
                EntryBitcodeCluster(
                    group_name=group_name,
                    entries=[entry_by_name.get(name, name) for name in plan.entries],
                    selected_bcs=selected_bcs,
                    plan=plan,
                )
            )
        return clusters

    def _write_entry_cluster_layout(
        self,
        layout_path: Path,
        fingerprint: str,
        clusters: Sequence[EntryBitcodeCluster],
    ) -> None:
        payload = {
            "fingerprint": fingerprint,
            "clusters": [
                {
                    "group_name": cluster.group_name,
                    "entries": [
                        str(getattr(entry, "function_name", entry) or "")
                        for entry in cluster.entries
                    ],
                    "selected_bcs": [str(Path(path).resolve()) for path in cluster.selected_bcs],
                    "plan": cluster.plan.to_dict(),
                }
                for cluster in clusters
            ],
        }
        try:
            layout_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            logger.debug("Failed to write SVF entry cluster layout %s: %s", layout_path, exc)

    def _build_saber_merge_groups(
        self,
        *,
        results: Dict[str, Path],
        selector: EntryBitcodeSelector,
        source_group_name: str,
        candidate_bcs: Sequence[Path],
        bc_to_src: Dict[Path, Path],
        entries: Sequence[Any],
        pool_classifier: ExclusivePoolClassifier,
        symbol_reader: Any,
        scope_config: BitcodeScopeConfig,
    ) -> None:
        selected_bcs, plan = selector.select(
            group_name=source_group_name,
            candidate_bcs=candidate_bcs,
            bc_to_src=bc_to_src,
            entries=entries,
        )
        limit = scope_config.max_saber_cluster_bc_bytes
        selections = [(source_group_name, selected_bcs, plan)]
        if limit is not None and sum(bc.stat().st_size for bc in selected_bcs) > limit:
            config = replace(scope_config, max_cluster_bc_bytes=limit)
            saber_selector = EntryBitcodeSelector(
                db=selector.db, source_root=selector.source_root,
                project_root=selector.project_root, config=config,
                symbol_reader=symbol_reader,
            )
            clusters = self._load_or_build_entry_clusters(
                selector=saber_selector,
                group_name=f"saber_{source_group_name}",
                group_prefix=f"saber_cluster_{source_group_name}",
                candidate_bcs=candidate_bcs, bc_to_src=bc_to_src,
                entries=entries, scope_config=config,
            )
            if clusters:
                selections = [(c.group_name, c.selected_bcs, c.plan) for c in clusters]
        for name, selected, scope in selections:
            self._link_saber_selection(
                results, name, selected, scope, candidate_bcs, bc_to_src,
                pool_classifier, symbol_reader, limit,
            )

    def _link_saber_selection(
        self, results: Dict[str, Path], source_group_name: str, selected_bcs: List[Path],
        plan: BitcodeScopePlan, candidate_bcs: Sequence[Path], bc_to_src: Dict[Path, Path],
        pool_classifier: ExclusivePoolClassifier, symbol_reader: Any, limit: Optional[int],
    ) -> None:
        logger.info(
            "SVF Saber scope for group '%s': %d/%d .bc selected%s",
            source_group_name,
            len(selected_bcs),
            len(candidate_bcs),
            f" (fallback={plan.fallback_reason})" if plan.fallback_reason else "",
        )
        if not selected_bcs:
            self._record_scope_skips(f"saber:{source_group_name}", plan)
            logger.warning("No .bc files selected for Saber group '%s'", source_group_name)
            return
        if self._skip_oversized_group(f"saber:{source_group_name}", selected_bcs, plan, limit):
            return
        link_variants, duplicate_symbols = self._exclusive_pool_link_variants(
            group_name=source_group_name,
            bc_files=selected_bcs,
            all_bcs=candidate_bcs,
            bc_to_src=bc_to_src,
            pool_classifier=pool_classifier,
            symbol_reader=symbol_reader,
        )
        plan.duplicate_symbols = duplicate_symbols
        for variant in link_variants:
            variant_name = str(variant["group_name"])
            group = f"saber:{variant_name}"
            variant_bcs = self._audit_and_supplement(
                group, list(variant["bc_files"]), pool_classifier, symbol_reader, limit
            )
            if self._skip_oversized_group(group, variant_bcs, plan, limit):
                continue
            plan.link_variants.append(
                {
                    "group_name": variant_name,
                    "exclusive_pool": variant.get("exclusive_pool", ""),
                    "shared_pools": list(variant.get("shared_pools") or []),
                    "selected_bcs": self._format_paths(variant_bcs),
                    "excluded_pools": list(variant.get("excluded_pools") or []),
                    "dependency_closure_added": list(variant.get("dependency_closure_added") or []),
                    "excluded_conflicting_bcs": list(variant.get("excluded_conflicting_bcs") or []),
                }
            )
            merged = self._link_all(variant_bcs, variant_name, symbol_reader=symbol_reader)
            if merged:
                results[group] = merged
                self._record_group_entries(group, plan)
                continue
            plan.skipped_variants.append(
                {
                    "group_name": variant_name,
                    "exclusive_pool": variant.get("exclusive_pool", ""),
                    "reason": "llvm-link_failed",
                    "duplicate_symbols": self._duplicate_external_symbols(
                        variant_bcs,
                        symbol_reader,
                    ),
                }
            )
        saber_plan = BitcodeScopePlan(
            group_name=f"saber_{source_group_name}",
            mode=plan.mode,
            entries=plan.entries,
            selected_sources=plan.selected_sources,
            selected_bcs=plan.selected_bcs,
            reachable_functions=plan.reachable_functions,
            unresolved_entries=plan.unresolved_entries,
            symbol_closure_added=plan.symbol_closure_added,
            fallback_reason=plan.fallback_reason,
            exclusive_pool=plan.exclusive_pool,
            duplicate_symbols=plan.duplicate_symbols,
            link_variants=plan.link_variants,
            skipped_variants=plan.skipped_variants,
        )
        self._write_scope_plan(saber_plan)

    def _write_scope_plan(self, plan: BitcodeScopePlan) -> None:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        plan_path = self.output_dir / f"bitcode_scope_{plan.group_name}.json"
        plan_path.write_text(
            json.dumps(plan.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    def _full_scope_plan(
        self,
        group_name: str,
        entry_names: Sequence[str],
        bc_files: Sequence[Path],
    ) -> BitcodeScopePlan:
        sources = [self._bc_to_src.get(Path(bc).resolve()) for bc in bc_files]
        return BitcodeScopePlan(
            group_name=group_name,
            mode="full",
            entries=list(entry_names),
            selected_sources=self._format_paths(p for p in sources if p),
            selected_bcs=self._format_paths(bc_files),
        )

    @staticmethod
    def _entry_names(entries: Sequence[Any]) -> List[str]:
        names: List[str] = []
        seen: set[str] = set()
        for entry in entries:
            name = getattr(entry, "function_name", entry)
            if not name:
                continue
            name_text = str(name)
            if name_text in seen:
                continue
            seen.add(name_text)
            names.append(name_text)
        return names

    def _exclusive_pool_link_variants(
        self,
        *,
        group_name: str,
        bc_files: Sequence[Path],
        all_bcs: Sequence[Path],
        bc_to_src: Dict[Path, Path],
        pool_classifier: ExclusivePoolClassifier,
        symbol_reader: Any,
    ) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        bc_list = [Path(bc).resolve() for bc in bc_files]
        all_bc_list = [Path(bc).resolve() for bc in all_bcs]
        if not pool_classifier.enabled:
            return [
                {
                    "group_name": group_name,
                    "exclusive_pool": "",
                    "bc_files": bc_list,
                    "excluded_pools": [],
                }
            ], []

        pool_by_bc = {bc: pool_classifier.pool_for_bc(bc, bc_to_src) for bc in all_bc_list}
        shared_pools_by_bc = {
            bc: pool_classifier.shared_pools_for_bc(bc, bc_to_src) for bc in all_bc_list
        }
        shared_conflicts_by_bc = {
            bc: pool_classifier.shared_conflicts_for_bc(bc, bc_to_src) for bc in all_bc_list
        }
        symbols_by_bc = {bc: self._read_symbols(symbol_reader, bc) for bc in all_bc_list}
        effective_pool_by_bc = {
            bc: self._effective_exclusive_pool(pool_by_bc.get(bc, "")) for bc in all_bc_list
        }
        duplicates = self._duplicate_external_symbols(
            bc_list,
            symbol_reader,
            effective_pool_by_bc,
            shared_pools_by_bc=shared_pools_by_bc,
            symbols_by_bc=symbols_by_bc,
        )
        split_pools: set[str] = set()
        conflict_provider_bcs: set[Path] = set()
        for item in duplicates:
            pools = {str(provider.get("exclusive_pool") or "") for provider in item["providers"]}
            if len(pools) > 1:
                split_pools.update(pools)
                for provider in item["providers"]:
                    provider_bc = Path(str(provider.get("bc") or "")).resolve()
                    if provider_bc:
                        conflict_provider_bcs.add(provider_bc)

        if len(split_pools) <= 1:
            concrete_pools = {pool for pool in pool_by_bc.values() if pool}
            exclusive_pool = next(iter(concrete_pools), "")
            return [
                {
                    "group_name": group_name,
                    "exclusive_pool": exclusive_pool if len(concrete_pools) == 1 else "",
                    "bc_files": bc_list,
                    "excluded_pools": [],
                }
            ], duplicates

        variants: List[Dict[str, Any]] = []
        for pool_name in self._ordered_effective_pools(pool_classifier, split_pools):
            seed_bcs = [
                bc
                for bc in bc_list
                if self._bc_allowed_in_effective_pool(
                    bc,
                    pool_name,
                    pool_by_bc,
                    shared_conflicts_by_bc,
                    conflict_provider_bcs,
                )
            ]
            variant_bcs, dependency_added = self._expand_variant_dependencies(
                seed_bcs=seed_bcs,
                all_bcs=all_bc_list,
                pool_name=pool_name,
                pool_by_bc=pool_by_bc,
                shared_pools_by_bc=shared_pools_by_bc,
                shared_conflicts_by_bc=shared_conflicts_by_bc,
                conflict_provider_bcs=conflict_provider_bcs,
                symbols_by_bc=symbols_by_bc,
            )
            variant_shared_pools = sorted(
                {
                    shared_pool
                    for bc in variant_bcs
                    for shared_pool in shared_pools_by_bc.get(Path(bc).resolve(), [])
                }
            )
            variants.append(
                {
                    "group_name": f"{group_name}__{self._safe_group_suffix(pool_name)}",
                    "exclusive_pool": pool_name,
                    "shared_pools": variant_shared_pools,
                    "bc_files": variant_bcs,
                    "excluded_pools": [
                        pool
                        for pool in self._ordered_effective_pools(pool_classifier, split_pools)
                        if pool != pool_name
                    ],
                    "dependency_closure_added": dependency_added,
                    "excluded_conflicting_bcs": self._excluded_conflicting_bcs(
                        all_bc_list,
                        pool_name,
                        pool_by_bc,
                        shared_conflicts_by_bc,
                        conflict_provider_bcs,
                    ),
                }
            )
        logger.warning(
            "SVF group '%s' has cross-pool duplicate external symbols; split into %d variants: %s",
            group_name,
            len(variants),
            ", ".join(str(variant["group_name"]) for variant in variants),
        )
        return variants, duplicates

    def _expand_variant_dependencies(
        self,
        *,
        seed_bcs: Sequence[Path],
        all_bcs: Sequence[Path],
        pool_name: str,
        pool_by_bc: Dict[Path, str],
        shared_pools_by_bc: Dict[Path, List[str]],
        shared_conflicts_by_bc: Dict[Path, set[str]],
        conflict_provider_bcs: set[Path],
        symbols_by_bc: Dict[Path, BitcodeSymbols],
    ) -> tuple[List[Path], List[str]]:
        selected = {Path(bc).resolve() for bc in seed_bcs}
        allowed_bcs = [
            Path(bc).resolve()
            for bc in all_bcs
            if self._bc_allowed_in_effective_pool(
                Path(bc).resolve(),
                pool_name,
                pool_by_bc,
                shared_conflicts_by_bc,
                conflict_provider_bcs,
            )
        ]
        providers: Dict[str, List[Path]] = {}
        for bc in allowed_bcs:
            for symbol in symbols_by_bc.get(bc, BitcodeSymbols()).defined:
                providers.setdefault(symbol, []).append(bc)
        for symbol, provider_bcs in list(providers.items()):
            providers[symbol] = sorted(
                provider_bcs,
                key=lambda provider: self._dependency_provider_rank(
                    provider,
                    pool_name,
                    pool_by_bc,
                    shared_pools_by_bc,
                ),
            )

        added: set[Path] = set()
        changed = True
        while changed:
            changed = False
            unresolved: set[str] = set()
            defined: set[str] = set()
            for bc in selected:
                symbols = symbols_by_bc.get(bc, BitcodeSymbols())
                unresolved.update(symbols.undefined)
                defined.update(symbols.defined)
            for symbol in sorted(unresolved - defined):
                for provider in providers.get(symbol, []):
                    if provider in selected:
                        continue
                    selected.add(provider)
                    added.add(provider)
                    changed = True
                    break

        ordered = [Path(bc).resolve() for bc in all_bcs if Path(bc).resolve() in selected]
        return ordered, self._format_paths(added)

    def _dependency_provider_rank(
        self,
        bc: Path,
        pool_name: str,
        pool_by_bc: Dict[Path, str],
        shared_pools_by_bc: Dict[Path, List[str]],
    ) -> tuple[int, str]:
        configured_pool = pool_by_bc.get(Path(bc).resolve(), "")
        if configured_pool == pool_name:
            return (0, Path(bc).as_posix())
        if shared_pools_by_bc.get(Path(bc).resolve(), []):
            return (1, Path(bc).as_posix())
        if not configured_pool:
            return (2, Path(bc).as_posix())
        return (3, Path(bc).as_posix())

    def _bc_allowed_in_effective_pool(
        self,
        bc: Path,
        pool_name: str,
        pool_by_bc: Dict[Path, str],
        shared_conflicts_by_bc: Dict[Path, set[str]],
        conflict_provider_bcs: set[Path],
    ) -> bool:
        bc = Path(bc).resolve()
        configured_pool = pool_by_bc.get(bc, "")
        if configured_pool:
            return configured_pool == pool_name
        if pool_name in shared_conflicts_by_bc.get(bc, set()):
            return False
        if pool_name == self._DEFAULT_EXCLUSIVE_POOL:
            return True
        return bc not in conflict_provider_bcs

    def _excluded_conflicting_bcs(
        self,
        all_bcs: Sequence[Path],
        pool_name: str,
        pool_by_bc: Dict[Path, str],
        shared_conflicts_by_bc: Dict[Path, set[str]],
        conflict_provider_bcs: set[Path],
    ) -> List[str]:
        excluded = []
        for bc in all_bcs:
            resolved = Path(bc).resolve()
            if self._bc_allowed_in_effective_pool(
                resolved,
                pool_name,
                pool_by_bc,
                shared_conflicts_by_bc,
                conflict_provider_bcs,
            ):
                continue
            if pool_name in shared_conflicts_by_bc.get(resolved, set()):
                excluded.append(resolved)
        return self._format_paths(excluded)

    def _effective_exclusive_pool(self, pool_name: str) -> str:
        return pool_name or self._DEFAULT_EXCLUSIVE_POOL

    def _ordered_effective_pools(
        self,
        pool_classifier: ExclusivePoolClassifier,
        pools: Iterable[str],
    ) -> List[str]:
        wanted = {self._effective_exclusive_pool(pool) for pool in pools}
        ordered = [
            pool
            for pool in pool_classifier.ordered_pool_names(wanted)
            if pool != self._DEFAULT_EXCLUSIVE_POOL
        ]
        if self._DEFAULT_EXCLUSIVE_POOL in wanted:
            ordered.insert(0, self._DEFAULT_EXCLUSIVE_POOL)
        return ordered

    def _duplicate_external_symbols(
        self,
        bc_files: Sequence[Path],
        symbol_reader: Any,
        pool_by_bc: Optional[Dict[Path, str]] = None,
        *,
        shared_pools_by_bc: Optional[Dict[Path, List[str]]] = None,
        symbols_by_bc: Optional[Dict[Path, BitcodeSymbols]] = None,
    ) -> List[Dict[str, Any]]:
        providers: Dict[str, List[Path]] = {}
        for bc in bc_files:
            resolved_bc = Path(bc).resolve()
            symbols = (
                symbols_by_bc.get(resolved_bc, BitcodeSymbols())
                if symbols_by_bc is not None
                else self._read_symbols(symbol_reader, resolved_bc)
            )
            for symbol in symbols.external_defined:
                providers.setdefault(symbol, []).append(resolved_bc)

        duplicates: List[Dict[str, Any]] = []
        for symbol, provider_bcs in sorted(providers.items()):
            if len(provider_bcs) <= 1:
                continue
            duplicates.append(
                {
                    "symbol": symbol,
                    "providers": [
                        {
                            **self._diagnostic_context(provider),
                            "bc": self._format_path(provider),
                            "command_id": digest_json(self._bitcode_entry(provider)["command"]) if self._bitcode_entry(provider).get("command") else None,
                            "source": self._format_path(self._bc_to_src.get(provider)),
                            "exclusive_pool": (pool_by_bc or {}).get(provider, ""),
                            "shared_pools": list((shared_pools_by_bc or {}).get(provider, [])),
                        }
                        for provider in provider_bcs
                    ],
                }
            )
        return duplicates

    @staticmethod
    def _read_symbols(symbol_reader: Any, bc_path: Path) -> BitcodeSymbols:
        try:
            symbols = symbol_reader.read_symbols(bc_path)
        except Exception as exc:
            logger.debug("Failed to read bitcode symbols from %s: %s", bc_path, exc)
            return BitcodeSymbols()
        if isinstance(symbols, BitcodeSymbols):
            return symbols
        return BitcodeSymbols(
            defined=set(getattr(symbols, "defined", set()) or set()),
            undefined=set(getattr(symbols, "undefined", set()) or set()),
            external_defined=set(getattr(symbols, "external_defined", set()) or set()),
        )

    @staticmethod
    def _safe_group_suffix(value: str) -> str:
        suffix = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value or "").strip())
        return suffix.strip("._-") or "pool"

    @staticmethod
    def _format_path(path: Optional[Path]) -> str:
        if path is None or not str(path):
            return ""
        return Path(path).resolve().as_posix()

    @classmethod
    def _format_paths(cls, paths: Iterable[Path]) -> List[str]:
        return sorted({cls._format_path(Path(path)) for path in paths if str(path)})

    def _load_manifest(self) -> Dict[str, Any]:
        if not self._manifest_path.exists():
            return {"version": self._MANIFEST_VERSION, "bitcode": {}}
        try:
            with open(self._manifest_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError) as exc:
            logger.debug("Ignoring unreadable bitcode manifest %s: %s", self._manifest_path, exc)
            return {"version": self._MANIFEST_VERSION, "bitcode": {}}
        if not isinstance(data, dict) or data.get("version") != self._MANIFEST_VERSION:
            return {"version": self._MANIFEST_VERSION, "bitcode": {}}
        bitcode = data.get("bitcode", {})
        if not isinstance(bitcode, dict):
            bitcode = {}
        linked = data.get("linked", {})
        if not isinstance(linked, dict):
            linked = {}
        return {
            "version": self._MANIFEST_VERSION,
            "bitcode": bitcode,
            "linked": linked,
            "attempts": data.get("attempts", {}),
            "analysis_tasks": data.get("analysis_tasks", []),
            "linked_artifacts": data.get("linked_artifacts", {}),
        }

    def _save_manifest(self) -> None:
        if not self._manifest_dirty:
            return
        try:
            with self._state_lock:
                atomic_json(self._manifest_path, self._manifest)
        except OSError as exc:
            logger.debug("Failed to write bitcode manifest %s: %s", self._manifest_path, exc)

    @staticmethod
    def _checkpoint_stub(entry: Dict[str, Any], path: Path, digest: str) -> Dict[str, Any]:
        return {
            **{
                key: entry.get(key)
                for key in ("fingerprint", "bitcode_hash", "source", "dependencies_complete")
            },
            "checkpoint": str(path),
            "checkpoint_hash": digest,
        }

    def _recover_tu_checkpoints(self) -> None:
        # Each finished TU is independently recoverable even if the aggregate
        # manifest was not rewritten before interruption. Load one at a time.
        for path in (self.output_dir / "tu-checkpoints").glob("*.json"):
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                if value.get("schema") != self._MANIFEST_VERSION:
                    continue
                entry = value["entry"]
                self._manifest.setdefault("bitcode", {})[value["bitcode"]] = self._checkpoint_stub(
                    entry, path, self._file_hash(path)
                )
            except (OSError, ValueError, KeyError, TypeError):
                continue

    def _checkpoint_context(self, command: Dict[str, Any]) -> None:
        context = digest_json(command_identity(command, self.compile_commands_path.parent))
        with self._state_lock:
            attempt = dict(self._manifest.get("attempts", {}).get(context, {}))
            bitcode = attempt.get("bitcode")
            entry = dict(self._manifest.get("bitcode", {}).get(bitcode, {}))
        if not bitcode or not entry or entry.get("checkpoint"):
            return
        path = self.output_dir / "tu-checkpoints" / (context + ".json")
        atomic_json(
            path,
            {
                "schema": self._MANIFEST_VERSION,
                "entry": entry,
                "bitcode": bitcode,
                "attempt": attempt,
            },
        )
        with self._state_lock:
            self._manifest["bitcode"][bitcode] = self._checkpoint_stub(
                entry, path, self._file_hash(path)
            )

    def _bitcode_entry(self, path: Path) -> Dict[str, Any]:
        with self._state_lock:
            entry = dict(self._manifest.get("bitcode", {}).get(str(path.resolve()), {}))
        checkpoint = entry.get("checkpoint")
        if not checkpoint:
            return entry
        try:
            if self._file_hash(Path(checkpoint)) != entry.get("checkpoint_hash"):
                return {}
            value = json.loads(Path(checkpoint).read_text(encoding="utf-8"))
            return dict(value["entry"]) if value.get("schema") == self._MANIFEST_VERSION else {}
        except (OSError, ValueError, TypeError, KeyError):
            return {}

    def _prepare_symbol_summaries(
        self, reader: LlvmNmSymbolReader, paths: Optional[Iterable[Path]] = None
    ) -> None:
        if self._llvm_nm_identity is not None and self._llvm_nm_identity[0] == reader.llvm_nm_path:
            identity = self._llvm_nm_identity[1]
        else:
            identity = digest_json({"tool": executable_identity(reader.llvm_nm_path), "parser": 1})
            self._llvm_nm_identity = (reader.llvm_nm_path, identity)
        fields = ("defined", "undefined", "external_defined")
        pending: Dict[Path, str] = {}
        target_paths = self._bc_to_src if paths is None else paths
        for path in target_paths:
            stub = self._manifest["bitcode"].get(str(path), {})
            bitcode_hash = stub.get("bitcode_hash")
            if not bitcode_hash:
                continue
            summary = self._bitcode_entry(path).get("symbol_summary") or {}
            if (
                isinstance(summary, dict)
                and summary.get("bitcode_hash") == bitcode_hash
                and summary.get("llvm_nm_identity") == identity
                and all(
                    isinstance(summary.get(field), list)
                    and all(isinstance(name, str) for name in summary[field])
                    for field in fields
                )
            ):
                reader.verified_symbols[path] = BitcodeSymbols(
                    **{field: set(summary[field]) for field in fields}
                )
            else:
                pending[path] = bitcode_hash

        updated = False
        for path, symbols in reader.read_symbols_batch(pending).items():
            bitcode_hash = pending[path]
            if self._file_hash(path) != bitcode_hash:
                continue
            reader.verified_symbols[path] = symbols
            stub = self._manifest["bitcode"][str(path)]
            if not stub.get("checkpoint"):
                continue
            checkpoint = Path(stub["checkpoint"])
            contents = checkpoint.read_bytes()
            if hashlib.sha256(contents).hexdigest() != stub["checkpoint_hash"]:
                continue
            value = json.loads(contents)
            entry = value["entry"]
            entry["symbol_summary"] = {
                "bitcode_hash": bitcode_hash,
                "llvm_nm_identity": identity,
                **{field: sorted(getattr(symbols, field)) for field in fields},
            }
            atomic_json(checkpoint, value)
            self._manifest["bitcode"][str(path)] = self._checkpoint_stub(
                entry, checkpoint, self._file_hash(checkpoint)
            )
            updated = True
        if updated:
            self._manifest_dirty = True
            self._save_manifest()

    def _linked_group_fingerprint(self, bc_files: Sequence[Path]) -> str:
        payload = {
            "version": self._LINK_MANIFEST_VERSION,
            "llvm_link": self._link_tool_identity(),
            "inputs": [
                {
                    "path": str(Path(path).resolve()),
                    "hash": self._file_hash(path),
                }
                for path in bc_files
            ],
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def _reuse_linked_bitcode_if_current(
        self,
        merged_path: Path,
        group_name: str,
        fingerprint: str,
        bc_files: Sequence[Path],
        previous_selected_bcs: Optional[set[str]] = None,
    ) -> bool:
        resolved_merged = merged_path.resolve()
        with self._state_lock:
            entry = dict(
                self._manifest.get("linked_artifacts", {}).get(fingerprint)
                or self._manifest.get("linked", {}).get(group_name, {})
            )
        if (
            entry.get("fingerprint") == fingerprint
            and resolved_merged.exists()
            and entry.get("bitcode_hash") == self._file_hash(resolved_merged)
        ):
            if profile := current_profile():
                profile.tool("llvm_link", 0.0, hit=True)
            self.reused_linked_groups.add(group_name)
            logger.info("Reusing unchanged merged bitcode %s", resolved_merged)
            return True

        return False

    def group_tu_identities(
        self,
        group_name: str,
        inputs: Optional[Sequence[Path]] = None,
    ) -> Dict[str, Any]:
        """Per-TU compile-command identities of one linked group.

        ``command_id`` is ``digest_json(command_identity(...))`` — the same key
        the batch indexer stores as ``BuildContext.command_id`` — so a signal
        consumer can resolve a location to real compilation instances instead of
        guessing from the file name. A source that appears under more than one
        command id inside the group is reported in ``variant_sources``; callers
        must treat those as ambiguous rather than pick one.
        """

        rows: List[Dict[str, Any]] = []
        for bc in inputs if inputs is not None else self._group_inputs.get(group_name, []):
            path = Path(bc)
            entry = self._bitcode_entry(path)
            command = entry.get("command")
            source = self._bc_to_src.get(path.resolve())
            if not isinstance(command, dict) or source is None:
                continue
            rows.append(
                {
                    "source": self._format_path(source),
                    "command_id": digest_json(command),
                    "dependencies_complete": bool(entry.get("dependencies_complete")),
                }
            )
        return {
            "tus": rows,
            "command_ids": sorted({row["command_id"] for row in rows}),
            "variant_sources": self._variant_sources(rows),
        }

    @staticmethod
    def _variant_sources(rows: Sequence[Dict[str, Any]]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for row in rows:
            counts[str(row["source"])] = counts.get(str(row["source"]), 0) + 1
        return {source: count for source, count in counts.items() if count > 1}

    def _record_linked_bitcode_manifest(
        self,
        merged_path: Path,
        group_name: str,
        fingerprint: str,
    ) -> None:
        resolved_merged = merged_path.resolve()
        # ``group_tu_identities`` reads the per-TU manifest entry, and that read
        # takes ``_state_lock`` itself; computing it inside this block would
        # self-deadlock a non-reentrant lock.
        identities = self.group_tu_identities(group_name)
        with self._state_lock:
            linked = self._manifest.setdefault("linked", {})
            linked[group_name] = {
                "fingerprint": fingerprint,
                "bitcode_hash": self._file_hash(resolved_merged),
                "path": str(resolved_merged),
                "inputs": [str(p) for p in self._group_inputs.get(group_name, [])],
                "physical_inputs": [
                    str(p) for p in self._physical_link_inputs.get(group_name, [])
                ],
                "identical_source_variant_aliases": list(
                    self._identical_variant_aliases.get(group_name, [])
                ),
                "command_ids": list(identities["command_ids"]),
            }
            self._manifest.setdefault("linked_artifacts", {})[fingerprint] = dict(
                linked[group_name]
            )
            self._manifest_dirty = True

    def _load_previous_scope_plan_bcs(self, group_name: str, base_dir: Path) -> set[str]:
        plan_path = self.output_dir / f"bitcode_scope_{group_name}.json"
        if not plan_path.exists():
            return set()
        try:
            with open(plan_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError, TypeError):
            return set()
        selected = data.get("selected_bcs") if isinstance(data, dict) else None
        if not isinstance(selected, list):
            return set()
        paths: set[str] = set()
        for raw in selected:
            if not raw:
                continue
            path = Path(str(raw))
            if not path.is_absolute():
                path = Path(base_dir).resolve() / path
            paths.add(str(path.resolve()))
        return paths

    def _load_compile_commands(self) -> List[dict]:
        """加载并过滤 compile_commands.json。"""
        if self._compile_preparation is None and self.compile_commands_path.is_file():
            from .compile_commands_prepare import prepare_compile_commands
            from .compile_preflight import discover_tools

            self._compile_preparation = prepare_compile_commands(
                self.compile_commands_path,
                discover_tools(llvm_link=self.llvm_link, gclang=self.gclang),
                compile_flags=self.compile_flags,
                workers=self.max_compile_workers or 4,
            )
        elif self._compile_preparation is not None:
            self._compile_preparation.validate()
        try:
            with open(self.compile_commands_path, "r", encoding="utf-8") as f:
                commands = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            logger.error("Failed to load compile_commands.json: %s", e)
            return []

        # 只保留 C/C++ 源文件
        c_exts = {".c", ".cc", ".cpp", ".cxx"}
        filtered = []
        for cmd in commands:
            src = cmd.get("file", "")
            if Path(src).suffix.lower() in c_exts:
                filtered.append(cmd)
        return filtered

    def _compile_tu(self, cmd: dict, idx: int) -> None:
        from .bitcode_compile import compile_tu

        compile_tu(self, cmd, idx)

    def _record_tu_failure(self, src_file: str, reason: str) -> None:
        with self._state_lock:
            self.failed_tus.append(
                {
                    "file": str(src_file),
                    "reason": reason,
                }
            )

    def _reuse_bitcode_if_current(
        self,
        bc_path: Path,
        src_path: Path,
        fingerprint: str,
        idx: int,
    ) -> bool:
        resolved_bc = bc_path.resolve()
        entry = self._bitcode_entry(resolved_bc)
        if (
            entry.get("fingerprint") != fingerprint
            or not entry.get("dependencies_complete")
            or not self._input_validator.dependencies(entry.get("dependencies"))
            or not self._input_validator.searches(entry.get("search_directories"))
            or (
                entry.get("include_lookups") is not None
                and not include_probes_current(entry.get("include_probes"), entry["include_lookups"])
            )
            or not resolved_bc.exists()
            or entry.get("bitcode_hash") != self._file_hash(resolved_bc)
        ):
            return False
        with self._state_lock:
            self._bc_to_src[resolved_bc] = src_path
            self._bc_compile_index[resolved_bc] = idx
            self._remember_validation_receipt(resolved_bc, entry)
        logger.info("Reusing unchanged bitcode %s", resolved_bc)
        return True

    def _record_bitcode_manifest(
        self, bc_path: Path, src_path: Path, fingerprint: str, **extra: Any
    ) -> None:
        bitcode_hash = self._file_hash(bc_path)
        with self._state_lock:
            previous = self._manifest.get("bitcode", {}).get(str(bc_path), {})
        if previous.get("bitcode_hash") == bitcode_hash:
            symbols = self._bitcode_entry(bc_path).get("symbol_summary")
            if symbols:
                extra["symbol_summary"] = symbols
        with self._state_lock:
            bitcode = self._manifest.setdefault("bitcode", {})
            bitcode[str(bc_path)] = {
                "fingerprint": fingerprint,
                "bitcode_hash": bitcode_hash,
                "source": str(src_path),
                **extra,
            }
            self._remember_validation_receipt(bc_path, extra)
            self._manifest_dirty = True

    def _tu_fingerprint(
        self,
        *,
        src_file: str,
        resolved_src: Path,
        directory: str,
        args: Sequence[str],
    ) -> str:
        payload = {
            "builder_version": self._MANIFEST_VERSION,
            "source": str(resolved_src),
            "source_hash": self._file_hash(resolved_src),
            "directory": str(Path(directory).resolve()),
            "args": list(args),
            "gclang": self.gclang,
            "get_bc": self.get_bc,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    @staticmethod
    def _build_worker_count(command_count: int, cap: Optional[int] = None) -> int:
        if command_count <= 0:
            return 1
        requested = int(os.environ.get("Z_SCOPE_BITCODE_WORKERS", cap or 4))
        return admitted_workers(
            min(requested, cap) if cap is not None else requested,
            command_count,
            max(256, int(os.environ.get("Z_SCOPE_BITCODE_MEMORY_MB", "4096"))),
        )

    def _link_all(
        self,
        bc_files: List[Path],
        group_name: str,
        *,
        previous_selected_bcs: Optional[set[str]] = None,
        symbol_reader: Any = None,
    ) -> Optional[Path]:
        logical_inputs = [Path(path).resolve() for path in bc_files]
        self._group_inputs[group_name] = logical_inputs
        if not logical_inputs:
            self.failed_links.append(group_name)
            return None
        physical_inputs, identical_aliases = self._deduplicate_identical_source_variants(
            logical_inputs
        )
        self._physical_link_inputs[group_name] = physical_inputs
        self._identical_variant_aliases[group_name] = identical_aliases
        if identical_aliases:
            logger.info(
                "SVF group '%s' preserved %d logical BuildContext input(s) while "
                "deduplicating %d byte-identical same-source link input(s)",
                group_name,
                len(logical_inputs),
                len(identical_aliases),
            )
        fingerprint = self._linked_group_fingerprint(logical_inputs)
        merged = self.output_dir / f"merged_{group_name}_{fingerprint[:16]}.bc"
        # Logical inputs retain every command identity for signal attribution.
        # Only the byte-identical physical alias is omitted from llvm-link.
        self._linked_inputs_by_path[str(merged.resolve())] = logical_inputs
        if self._reuse_linked_bitcode_if_current(
            merged, group_name, fingerprint, logical_inputs
        ):
            return merged
        duplicate_symbols = (
            self._duplicate_external_symbols(physical_inputs, symbol_reader)
            if symbol_reader is not None and len(physical_inputs) > 1
            else []
        )
        self._link_duplicate_symbols[group_name] = duplicate_symbols
        if duplicate_symbols:
            self.failed_links.append(group_name)
            logger.error(
                "SVF group '%s' contains %d multiply-defined strong external "
                "symbol(s) without a closed observed link target; refusing a "
                "synthetic cross-target link",
                group_name,
                len(duplicate_symbols),
            )
            for conflict in duplicate_symbols:
                paths = [str(row["source"]) for row in conflict["providers"]]
                logger.error(
                    "Duplicate strong symbol %s in %s. Record the actual targets with "
                    "zscope-link-record or configure exclusive_pools with one path per provider: %s",
                    conflict["symbol"], ", ".join(paths),
                    [{"name": f"provider_{index + 1}", "paths": [path]}
                     for index, path in enumerate(paths)],
                )
            return None
        # Never overwrite the published artifact until the complete link succeeds.
        temporary = merged.with_suffix(".partial.bc")
        temporary.unlink(missing_ok=True)
        metrics = []

        def link(inputs: Sequence[Path], output: Path) -> None:
            process = run_process(
                [self.llvm_link, "-o", str(output)] + [str(p) for p in inputs],
                cwd=self.output_dir,
                env=self._env,
                output_prefix=output.with_suffix(".link"),
                timeout=self.timeout,
                memory_limit_mb=self.compile_memory_mb,
                label="llvm-link:" + group_name,
                cancel=self.cancel,
            )
            metrics.append(process.metrics)
            if process.returncode or not output.is_file():
                raise RuntimeError(
                    process.stderr[-2000:] or "llvm-link did not produce an artifact"
                )

        try:
            # Chunking changes only command transport; preserve input order and
            # never split the analysis group into separate solver invocations.
            argument_bytes = sum(len(str(p).encode()) + 1 for p in physical_inputs)
            if argument_bytes > 100000:
                chunks = []
                for start in range(0, len(physical_inputs), 200):
                    chunk = merged.with_name(merged.stem + f".chunk{start}.bc")
                    chunk.unlink(missing_ok=True)
                    link(physical_inputs[start : start + 200], chunk)
                    chunks.append(chunk)
                link(chunks, temporary)
            else:
                link(physical_inputs, temporary)
            if fingerprint != self._linked_group_fingerprint(logical_inputs):
                raise RuntimeError("link input changed while llvm-link was running")
            temporary.replace(merged)
            self._record_linked_bitcode_manifest(merged, group_name, fingerprint)
            self._manifest["linked"][group_name]["metrics"] = metrics
            self._save_manifest()
            return merged
        except (OSError, RuntimeError) as exc:
            self.failed_links.append(group_name)
            self._manifest.setdefault("link_errors", {})[group_name] = {"metrics": metrics, "stderr": str(exc)[-2000:]}
            logger.error("llvm-link failed for %s: %s", group_name, exc)
            return None

    def _deduplicate_identical_source_variants(
        self, bc_files: Sequence[Path]
    ) -> tuple[List[Path], List[Dict[str, str]]]:
        """Collapse only byte-identical bitcode for the same source at link transport.

        A compile database can contain the same source once per final target.  Passing
        byte-identical variants to one synthetic SVF link produces an impossible ELF
        duplicate definition even though each real target links only one variant.  We
        keep every logical input in ``_group_inputs`` so command attribution remains
        ambiguous/build-scoped, but send one physical copy to llvm-link.  Different
        sources or different bitcode bytes are never collapsed.
        """

        physical: List[Path] = []
        aliases: List[Dict[str, str]] = []
        representative_by_identity: Dict[tuple[str, str], Path] = {}
        for raw_path in bc_files:
            bc_path = Path(raw_path).resolve()
            source = self._bc_to_src.get(bc_path)
            if source is None:
                physical.append(bc_path)
                continue
            identity = (str(Path(source).resolve()), self._file_hash(bc_path))
            representative = representative_by_identity.get(identity)
            if representative is None:
                representative_by_identity[identity] = bc_path
                physical.append(bc_path)
                continue
            aliases.append(
                {
                    "source": identity[0],
                    "representative_bc": str(representative),
                    "alias_bc": str(bc_path),
                    "bitcode_sha256": identity[1],
                }
            )
        return physical, aliases

    def _link_in_chunks(
        self,
        bc_files: List[Path],
        final_output: Path,
        group_name: str,
        link_fingerprint: Optional[str] = None,
    ) -> Optional[Path]:
        return self._link_all(bc_files, group_name)

    @staticmethod
    def _inject_flags(args: List[str]) -> List[str]:
        """注入 bitcode 构建所需的兼容标志，移除优化标志。"""
        filtered = []
        for a in args:
            if a.startswith("-O") and a != "-O0":
                continue
            filtered.append(a)
        injected = [
            "-Wno-implicit-function-declaration",
            "-include",
            "stddef.h",
        ]
        for flag in reversed(injected):
            if flag not in filtered:
                filtered.insert(1, flag)
        if "-g" not in filtered:
            filtered.insert(1, "-g")
        if "-O0" not in filtered:
            filtered.insert(1, "-O0")
        return filtered

    @staticmethod
    def _replace_output(args: List[str], new_output: str) -> List[str]:
        """替换 -o 参数为新输出路径。"""
        result = []
        skip_next = False
        found_o = False
        for i, a in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            if a == "-o" and i + 1 < len(args):
                result.extend(["-o", new_output])
                skip_next = True
                found_o = True
            else:
                result.append(a)
        if not found_o:
            result.extend(["-o", new_output])
        # 确保是编译模式（-c）
        if "-c" not in result:
            result.insert(1, "-c")
        return result

    @staticmethod
    def _split_command(command_str: str) -> List[str]:
        """Split a compile_commands.json command using shell quoting rules."""
        try:
            return shlex.split(command_str)
        except ValueError as e:
            logger.debug(
                "Failed to parse compile command with shlex, falling back to split(): %s", e
            )
            return command_str.split()

    @staticmethod
    def _file_hash(path: Path) -> str:
        digest = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    digest.update(chunk)
        except OSError:
            digest.update(b"__missing__")
        return digest.hexdigest()

    @staticmethod
    def _resolve_source_file(src_file: str, directory: str) -> Path:
        path = Path(src_file)
        if not path.is_absolute():
            path = Path(directory) / path
        return path.resolve()

    @classmethod
    def _skipped_define_name(cls, arg: str) -> Optional[str]:
        if not arg.startswith("-D"):
            return None
        name = arg[2:].split("=", 1)[0]
        return name if name in cls._SKIP_DEFINE_NAMES else None

    @classmethod
    def _skipped_define_value_name(cls, arg: str) -> Optional[str]:
        name = arg.split("=", 1)[0]
        return name if name in cls._SKIP_DEFINE_NAMES else None

    @staticmethod
    def _make_filename_define(name: str, src_file: str) -> str:
        filename = Path(src_file).name or "unknown"
        filename = filename.replace("\\", "\\\\").replace('"', '\\"')
        return f'-D{name}="{filename}"'

    @classmethod
    def _sanitize_args(cls, args: List[str], src_file: str = "") -> List[str]:
        """过滤 compile_commands.json 中无法被 clang 处理的参数。

        处理两类问题：
        1. 将坏的文件名 -D 宏（_SKIP_DEFINE_NAMES 中定义）改写为安全文件名
        2. 含未展开 Make 函数的参数（检测 '$(' 语法）
        """
        cleaned = []
        dropped = []
        rewritten = []
        skip_next = False
        for idx, arg in enumerate(args):
            if skip_next:
                dropped.append(arg)
                skip_next = False
                continue
            # 将未展开 Make 语法的文件名宏替换为当前源文件 basename，避免源码引用宏时报未声明。
            define_name = cls._skipped_define_name(arg)
            if define_name:
                replacement = cls._make_filename_define(define_name, src_file)
                cleaned.append(replacement)
                rewritten.append((arg, replacement))
                dropped.append(arg)
                continue
            split_define_name = (
                cls._skipped_define_value_name(args[idx + 1])
                if arg == "-D" and idx + 1 < len(args)
                else None
            )
            if split_define_name:
                replacement = cls._make_filename_define(split_define_name, src_file)
                cleaned.append(replacement)
                rewritten.append((f"{arg} {args[idx + 1]}", replacement))
                dropped.append(arg)
                skip_next = True
                continue
            # 检测未展开的 Make 函数 $(...) 或 ${...}
            if "$(" in arg or "${" in arg:
                dropped.append(arg)
                continue
            # 跳过 Make 展开残留碎片（不以 - 开头、不是源文件、含 % 或 )" 等特征）
            if (
                not arg.startswith("-")
                and arg != args[0]
                and ("%" in arg or arg.endswith(")\"'") or arg.endswith("))'"))
            ):
                dropped.append(arg)
                continue
            cleaned.append(arg)
        if dropped:
            logger.debug(
                "Sanitized %d broken args for %s: %s",
                len(dropped),
                Path(src_file).name,
                dropped,
            )
        if rewritten:
            logger.debug(
                "Rewrote %d filename define(s) for %s: %s",
                len(rewritten),
                Path(src_file).name,
                rewritten,
            )
        return cleaned
