"""Plan the static scan from the selected target, local resources and measured model health."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import shutil
from typing import Any

from ..config.config import ZScopeConfig, llm_credential_fingerprint
from ..config.project_env import project_id
from ..retrieval.indexing_identity import file_digest, load_commands
from ..retrieval.indexing_runtime import (
    admitted_fast_static_workers, admitted_workers, fast_static_policy, resource_limits,
)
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
            from ..common.layout import preflight_dir

            marker = preflight_dir(project.project_root, config.config_path) / "llm_probe.json"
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
        if "indexing.svf.heap_limit_mb" not in explicit:
            # Derive the auto SVF heap ceiling from the static host/cgroup
            # memory limit (quantized to 1024 MiB) so routine MemAvailable
            # jitter does not mutate SVF cluster_byte_budgets and bust SVF
            # fast-resume / incremental caches across attempts. Only step down
            # when current available task budget cannot admit even 1 worker.
            limit_bytes = resources.get("memory_limit_bytes")
            stable_budget_mb = (
                int(limit_bytes * 0.75) // (1024 * 1024)
                if isinstance(limit_bytes, int) and limit_bytes > 0
                else budget_mb
            )
            if stable_budget_mb:
                per_worker = max(1, stable_budget_mb // min(cpu, 2))
                if per_worker >= 1024:
                    per_worker = (per_worker // 1024) * 1024
                heap = min(heap, per_worker)
            if budget_mb and heap > budget_mb:
                stepped = (budget_mb // 1024) * 1024 if budget_mb >= 1024 else budget_mb
                heap = min(heap, max(1, stepped))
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
        llm = config.concurrency.llm_max_inflight
        if "concurrency.llm_max_inflight" not in explicit and not max_workers:
            from ..config.config import resolve_llm_profile_ref

            active_refs = list(
                dict.fromkeys(
                    ref
                    for ref in (
                        resolve_llm_profile_ref(config, "validation"),
                        resolve_llm_profile_ref(config, "modeling"),
                        resolve_llm_profile_ref(config, "analysis"),
                        resolve_llm_profile_ref(config, "wiki_compiler"),
                        resolve_llm_profile_ref(config, "review_memory"),
                    )
                    if ref and ref in config.llms
                )
            ) or ["default"]
            capacities: list[int] = []
            for ref in active_refs:
                profile = config.llms[ref]
                valid_pairs = (
                    {(spec.base_url, spec.model) for spec in profile.route_specs}
                    if getattr(profile, "route_specs", None)
                    else {(url, model) for url in profile.base_urls for model in profile.models}
                )
                measured = {
                    (p.get("slot"), p.get("endpoint"), p.get("quota_fingerprint"))
                    for p in probes
                    if p.get("profile", "default") == ref
                    and p.get("reachable")
                    and (p.get("endpoint"), p.get("model")) in valid_pairs
                }
                healthy = sum(
                    (slot, url, llm_credential_fingerprint(key)) in measured
                    or (
                        (None, url, None) in measured
                        and sum(other == url for other, _key in profile.endpoint_slots) == 1
                    )
                    for slot, (url, key) in enumerate(profile.endpoint_slots, start=1)
                )
                capacities.append(min(64, 16 * (healthy or len(profile.endpoint_slots))))
            llm = max(capacities) if capacities else llm
        for field, reservation in reservations.items():
            declared = getattr(config.concurrency, field)
            io_worker = field in {"validator_workers", "investigator_workers"}
            default = cpu
            if field == "validator_workers":
                default = min(llm, max_workers) if max_workers else llm
            elif field == "investigator_workers":
                default = max_workers or declared
            cap = (
                declared if declared and "concurrency." + field in explicit
                else default if io_worker else max_workers or default
            )
            caps[field] = cap
            if field == "svf_workers" and backend != "unified":
                workers[field] = 0
                continue
            tasks = cap if io_worker else (count or cpu) if field in {"index_workers", "svf_workers"} else cpu
            workers[field] = admitted_workers(cap, tasks, reservation, resources, cpu_bound=not io_worker)
        thresholds = {"entry_tus": self.entry_tus, "low_memory_gib": self.low_memory_gib}
        if project.language == "c_cpp":
            requested = config.concurrency.fast_static_workers
            policy = fast_static_policy(requested)
            caps["fast_static_workers"] = policy["max_workers"]
            # The plan only knows the compile database size. The runtime knows
            # the actual unlinked subset and rechecks available resources.
            workers["fast_static_workers"] = admitted_fast_static_workers(
                count if count is not None else max(policy["min_builds"], policy["max_workers"]),
                requested, limits=resources,
            )
            thresholds.update({
                "fast_static_" + key: policy[key]
                for key in ("min_builds", "headroom_mb", "reservation_mb")
            })
        workers["llm_max_inflight"] = llm
        required = ["entry_workers", "index_workers", "validator_workers"]
        if backend == "unified":
            required.append("svf_workers")
        learned_profiles = []
        for name, profile in config.llms.items():
            if f"llms.{name}.supports_structured_output" in explicit:
                continue
            valid_pairs = (
                {(spec.base_url, spec.model) for spec in profile.route_specs}
                if getattr(profile, "route_specs", None)
                else {(url, model) for url in profile.base_urls for model in profile.models}
            )
            reachable = [
                p
                for p in probes
                if p.get("profile", "default") == name
                and p.get("reachable")
                and (p.get("endpoint"), p.get("model")) in valid_pairs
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
            thresholds,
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
            llm_cfg = config.llms[name]
            llm_cfg.supports_structured_output = True
            if getattr(llm_cfg, "route_specs", None):
                from dataclasses import replace as _replace_dc

                provider_overrides = {
                    p.base_url: p.supports_structured_output for p in getattr(llm_cfg, "providers", [])
                }
                llm_cfg.route_specs = [
                    (
                        _replace_dc(route, supports_structured_output=True)
                        if provider_overrides.get(route.base_url) is None
                        else route
                    )
                    for route in llm_cfg.route_specs
                ]
        config.indexing.backend = spec.backend
        config.indexing.clang_frontend = spec.clang_frontend
        config.indexing.svf_scope = spec.svf_scope
        config.indexing.lazy_bitcode = spec.lazy_bitcode
        config.indexing.svf_heap_limit_mb = spec.heap_limit_mb
        for key, value in spec.workers.items():
            if value and key != "fast_static_workers":
                setattr(config.concurrency, key, value)
        config.indexing.max_clangd_threads = config.concurrency.index_workers
        return spec
