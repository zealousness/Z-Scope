"""Plan the static scan from the selected target, local resources and measured model health."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import shutil
from typing import Any

from ..config.config import ZScopeConfig
from ..config.project_env import project_id
from ..retrieval.indexing_identity import file_digest, load_commands
from ..retrieval.indexing_runtime import admitted_workers, resource_limits
from ..retrieval.llvm_toolchain import matching_clang


@dataclass(frozen=True)
class EffectiveExecutionSpec:
    backend: str
    clang_frontend: str
    svf_scope: str
    lazy_bitcode: bool
    svf_skipped: bool
    coverage_notes: list[str]
    translation_units: int | None
    resources: dict[str, Any]
    workers: dict[str, int]
    worker_caps: dict[str, int]
    heap_limit_mb: int
    tools: dict[str, bool]
    thresholds: dict[str, int]
    llm_probes: list[dict[str, Any]]
    state: str
    structured_output_profiles: list[str]


class AdaptiveSpecPlanner:
    def __init__(self, *, entry_tus: int | None = None, low_memory_gib: int | None = None):
        self.entry_tus = (
            entry_tus
            if entry_tus is not None
            else int(os.getenv("Z_SCOPE_ADAPTIVE_ENTRY_TUS", "150"))
        )
        self.low_memory_gib = (
            low_memory_gib
            if low_memory_gib is not None
            else int(os.getenv("Z_SCOPE_ADAPTIVE_LOW_MEMORY_GIB", "8"))
        )
        if min(self.entry_tus, self.low_memory_gib) < 1:
            raise ValueError("Adaptive planning thresholds must be positive")

    def plan(self, config: ZScopeConfig) -> EffectiveExecutionSpec:
        idx, project = config.indexing, config.project
        explicit = set(getattr(config.user_config_v3, "explicit_fields", ()))
        resources = resource_limits()
        cpu = resources["cpu_count"]
        available = resources.get("available_memory_bytes")
        budget_mb = (resources.get("task_memory_budget_bytes") or 0) // (1024 * 1024)
        db = project.compile_commands_path
        count = None
        if db and db.is_file():
            try:
                count = len(load_commands(db))
            except (ValueError, OSError):
                pass
        probes = []
        if config.config_path:
            marker = (
                project.project_root
                / ".zscope_jobs"
                / "preflight"
                / project_id(config.config_path)
                / "llm_probe.json"
            )
            try:
                saved = json.loads(marker.read_bytes())
                if saved["config_digest"] == file_digest(config.config_path):
                    probes = saved["probes"]
            except (OSError, ValueError, KeyError):
                pass
        tools = {
            "batch": bool(shutil.which(idx.clang_indexer_path)),
            "llvm_link": bool(shutil.which(idx.llvm_link_path)),
        }
        for name in ("wpa", "saber"):
            tools[name] = bool(
                shutil.which(str(Path(idx.svf_bin_dir) / name) if idx.svf_bin_dir else name)
            )
        backend, scope, frontend = idx.backend, idx.svf_scope, idx.clang_frontend
        notes = []
        if backend == "unified":
            tools["bitcode_compiler"] = bool(
                (shutil.which(idx.gclang_path) and shutil.which(idx.get_bc_path))
                or (tools["llvm_link"] and matching_clang(idx.llvm_link_path))
            )
            reasons = []
            if available is not None and available < self.low_memory_gib * 1024**3:
                reasons.append("low_memory")
            if not all(tools[k] for k in ("llvm_link", "wpa", "saber", "bitcode_compiler")):
                reasons.append("svf_tool_unavailable")
            if reasons and "indexing.backend" not in explicit:
                backend = "clang"
                notes.extend(reasons + ["SVF pointer and Saber findings unavailable"])
            elif reasons:
                notes.extend(reasons + ["explicit unified backend retained"])
        if (
            backend in {"clang", "unified"}
            and tools["batch"]
            and "indexing.clang.frontend" not in explicit
        ):
            frontend = "batch"
        if (
            backend == "unified"
            and count is not None
            and count >= self.entry_tus
            and "indexing.svf.scope" not in explicit
        ):
            scope = "entry"
        lazy = backend == "unified" and scope == "entry"
        if lazy:
            notes.append(
                "SVF uses the selected entry scope; the scope plan records actual coverage"
            )
        heap = idx.svf_heap_limit_mb
        if budget_mb and "indexing.svf.heap_limit_mb" not in explicit:
            heap = min(heap, max(1, budget_mb // min(cpu, 2)))
        reservations = {
            "entry_workers": 256,
            "index_workers": 512,
            "validator_workers": 128,
            "investigator_workers": 128,
            "evidence_completion_workers": 128,
            "wiki_compiler_workers": 128,
            "hierarchical_workers": 128,
            "svf_workers": heap,
        }
        workers, caps = {}, {}
        max_workers = config.user_config_v3.execution.max_workers if config.user_config_v3 else None
        for field, reservation in reservations.items():
            declared = getattr(config.concurrency, field)
            cap = (
                declared if declared and "concurrency." + field in explicit else max_workers or cpu
            )
            caps[field] = cap
            if field == "svf_workers" and backend != "unified":
                workers[field] = 0
                continue
            tasks = (count or cpu) if field in {"index_workers", "svf_workers"} else cpu
            workers[field] = admitted_workers(cap, tasks, reservation, resources)
        llm = config.concurrency.llm_max_inflight
        if "concurrency.llm_max_inflight" not in explicit and not max_workers:
            healthy = sum(1 for p in probes if p.get("reachable"))
            llm = max(llm, min(32, 8 * (healthy or len(config.llm.base_urls))))
        workers["llm_max_inflight"] = llm
        required = ["entry_workers", "index_workers", "validator_workers"]
        if backend == "unified":
            required.append("svf_workers")
        learned_profiles = []
        for name, profile in config.llms.items():
            if f"llms.{name}.supports_structured_output" in explicit:
                continue
            reachable = [
                p
                for p in probes
                if p.get("profile", "default") == name
                and p.get("reachable")
                and p.get("endpoint") in profile.base_urls
                and p.get("model") in profile.models
            ]
            if reachable and all(p.get("supports_structured_output") is True for p in reachable):
                learned_profiles.append(name)
        return EffectiveExecutionSpec(
            backend,
            frontend,
            scope,
            lazy,
            idx.backend == "unified" and backend == "clang",
            notes,
            count,
            resources,
            workers,
            caps,
            heap,
            tools,
            {"entry_tus": self.entry_tus, "low_memory_gib": self.low_memory_gib},
            probes,
            "ready" if all(workers[k] for k in required) else "needs_attention",
            learned_profiles,
        )

    def apply(self, config: ZScopeConfig) -> EffectiveExecutionSpec:
        spec = self.plan(config)
        config.adaptive_spec = asdict(spec)
        if spec.state != "ready":
            raise RuntimeError("Insufficient memory for the selected worker reservations")
        for name in spec.structured_output_profiles:
            config.llms[name].supports_structured_output = True
        config.indexing.backend = spec.backend
        config.indexing.clang_frontend = spec.clang_frontend
        config.indexing.svf_scope = spec.svf_scope
        config.indexing.lazy_bitcode = spec.lazy_bitcode
        config.indexing.svf_heap_limit_mb = spec.heap_limit_mb
        for key, value in spec.workers.items():
            if value:
                setattr(config.concurrency, key, value)
        config.indexing.max_clangd_threads = config.concurrency.index_workers
        return spec
