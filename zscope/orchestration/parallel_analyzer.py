"""
Parallel Analyzer for Z-SCOPE.
Supports concurrent analysis of multiple functions using thread pool.
"""

import concurrent.futures
import gc
import hashlib
import json
from ..common.io_timing import WindowTiming
from ..common.scan_profile import current_profile, timed
import logging
import os
import queue
import re
import threading
import time
import uuid
from collections import OrderedDict, deque
from contextlib import closing, nullcontext
from copy import copy, deepcopy
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)
from dataclasses import dataclass, field, replace
from functools import lru_cache, partial

if TYPE_CHECKING:
    from .instance_semantics_context import InstanceSemanticsContext
    from ..semantics.instance_semantics import InstanceSemanticsSnapshot
    from .jobs.instance_results import (
        InstanceResultPayload,
        RecoveryAccepted,
        RecoveryIdentity,
        RecoveryMiss,
    )

from ..config.config import ZScopeConfig, minimum_optional_positive_seconds, resolve_scan_depth
from ..config.function_entry import FunctionEntry, entry_root_context
from ..config.user_config_store import UserConfigStore
from ..core.candidates.evidence import SemanticOverlayCompiler
from ..core.candidates.decision_facts import DecisionFactGraphCache
from ..core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from ..core.candidates.function_facts import (
    LinkedAccessScopes,
    StatusCalleeFacts,
)
from ..core.candidates.graph import GraphCandidateGenerator
from ..core.candidates.adapters import (
    dedupe_rule_candidates,
    merge_unified_evidence_candidates,
)
from ..core.analysis.analyzer import Analyzer, DEFAULT_SCAN_STEP_IDS
from ..core.validation.runner import ValidationResultCache, ValidationRunner
from ..rules.validation_obligations import builtin_obligation_coverage
from ..framework.llm_client import LLMClient
from ..framework.llm_usage import (
    ensure_scan_token_usage_ledger,
    scan_token_usage_snapshot,
)
from ..semantics.inference import LocalPatternSemanticBuilder
from ..semantics.models import LocalPatternSemantics
from ..semantics.instance_semantics import (
    ORIGIN_SYSTEM_RECEIPT,
    _effect_payload_for_static_worker,
    materialize_effect_semantics,
)
from ..snapshots.store import SnapshotStore
from ..retrieval.build_context import input_validation_pass
from ..retrieval.code_index import CodeIndex
from ..retrieval.indexing_runtime import (
    admitted_fast_static_workers,
    process_rss,
    process_tree_rss,
    resource_limits,
)
from ..retrieval.instance_index import (
    GAP_INSTANCE_NOT_ANALYZED,
    InstanceAnalysisOutcome,
    InstanceAnalysisReport,
    InstanceScope,
    ScopedCodeIndex,
    instance_scope_from_entry_instance,
    wrap_scoped_code_index,
)
from ..orchestration.candidates import CandidateLedger, CandidateRegistrar
from ..orchestration.candidate_envelope import annotate_issue_identity
from ..orchestration.global_modeler import GlobalModeler
from ..orchestration.rollout import (
    rollout_active_discovery_mode,
    rollout_runtime_policy,
)
from ..orchestration.scheduler import ENTRY_ROLE, ScanScheduler
from ..common.issue_identity import (
    canonical_issue_key,
    deduplicate_semantic_issues_programmatic,
    deduplicate_issues,
    flatten_issue_text,
    issue_build_context_id,
    issue_call_path_signature,
    issue_resource_signature,
    issue_rank,
    issue_sink_signature,
    issues_may_share_root_cause,
    merge_duplicate_issue,
    normalize_issue_category,
    normalize_issue_key_part,
    parse_issue_location,
    parse_issue_location_preserving_path_case,
    semantic_category_family,
    semantic_related_cluster_keys,
    semantic_root_cause_key,
)
from ..common.cancellation import (
    CancellationError,
    CancellationToken,
    bind_cancellation_token,
    current_cancellation_token,
)
from ..reporting.views import (
    build_report_views,
    findings_for_view,
    SUPPRESSED_DISPOSITIONS,
    coalesce_review_observations,
    report_view_summary,
)
from ..reporting.schema import apply_report_schema_v2, coalesce_terminal_candidates
from ..reporting.assembler import ReportAssembler
from ..rules.extensions import preflight_rules
from ..rules.catalog import serialize_effective_rules
from ..retrieval.build_context import semantic_build_context_id
from .fast_static_build import (
    _FAST_STATIC_CACHE_DIRECTORY,
    _FAST_STATIC_CACHE_SCHEMA,
    CandidateGroup,
    FastStaticBuildRunner,
    _fast_analysis_unit_id,
    _read_fast_static_cache,
    _write_fast_static_cache,
    build_telemetry,
    fast_static_cache_root,
    maybe_unlinked_factory_view,
    merge_build_telemetry,
    source_is_in_project,
    unlinked_occurrences,
)
from .fast_static_routes import OrderedBuildRoutes, RouteRows
from .validation_store import ValidationKey, ValidationResult, ValidationRun
from .validation_diagnostics import ResumeSummary, checkpoint_hashes, mismatch_reason
from .validation_memory import (
    log_validation_memory,
    maybe_trim_allocator,
    track_validation_objects,
)
from .fast_static_worker import (
    BuildResult,
    BuildTask,
    WorkerInitConfig,
    ordered_build_results,
    scope_from_payload,
)

logger = logging.getLogger(__name__)

_ENTRY_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_ENTRY_CONTROL_RE = re.compile(r"\b(if|for|while|switch|case|goto)\b")
_ENTRY_HEAVY_TEXT_RE = re.compile(
    r"(pthread|thread|callback|worker|recv|send|read|write|open|fopen|mmap|"
    r"malloc|calloc|realloc|free|lock|unlock|shared|global|argv|getenv|protocol|"
    r"message|runtime|dispatch|session)",
    re.IGNORECASE,
)
_ENTRY_EXPOSURE_WEIGHTS = {
    "other_user_input": 420,
    "communication": 380,
    "thread": 360,
    "callback": 360,
    "api": 140,
}

_PROJECT_KNOWLEDGE_UNSET = object()


def _unwrapped_coverage_source(code_index: Any) -> Any:
    """The index a scan-level coverage consumer must read.

    A scoped instance facade pins ``get_build_contexts`` to one instance; its
    ``coverage_index`` accessor exposes the shared base. Anything else is
    returned unchanged.
    """

    resolver = getattr(code_index, "coverage_index", None)
    if callable(resolver):
        base = resolver()
        if base is not None:
            return base
    return code_index


def _llm_client_usage_snapshots(
    clients: Dict[str, LLMClient],
) -> Dict[int, Dict[str, Any]]:
    snapshots: Dict[int, Dict[str, Any]] = {}
    for client in clients.values():
        client_id = id(client)
        if client_id in snapshots:
            continue
        snapshotter = getattr(client, "usage_snapshot", None)
        if callable(snapshotter):
            raw = snapshotter()
            snapshots[client_id] = dict(raw) if isinstance(raw, dict) else {}
    return snapshots


class _ScanLLMClients(dict[str, LLMClient]):
    """Carry the session factory's accounting start through pre-modeling.

    Session may compile Wiki or prepare semantics before constructing Parallel.
    The first analyzer can claim this start once. Reusing the same mapping in
    another analyzer starts from its current counters instead.
    """

    def __init__(self, clients: Dict[str, LLMClient]):
        super().__init__(clients)
        self._initial_usage = _llm_client_usage_snapshots(self)
        self._usage_claimed = False
        self._usage_claim_lock = threading.Lock()

    def claim_initial_usage(self) -> Optional[Dict[int, Dict[str, Any]]]:
        with self._usage_claim_lock:
            if self._usage_claimed:
                return None
            self._usage_claimed = True
            return deepcopy(self._initial_usage)


class _InstanceEntryLookupIndex(ScopedCodeIndex):
    """Translate one verified full entry signature to its native navigation key."""

    def __init__(
        self,
        base: Any,
        scope: InstanceScope,
        entry: FunctionEntry,
        *,
        semantics_context: Optional["InstanceSemanticsContext"] = None,
        batch_guarded: bool = False,
    ):
        from ..snapshots.modeling_input import build_semantic_model_input
        from .instance_semantics_context import InstanceSemanticsContext

        super().__init__(base, scope)
        if semantics_context is not None and not isinstance(
            semantics_context, InstanceSemanticsContext
        ):
            raise ValueError("instance_entry_lookup_context_unverifiable")
        self._lookup_semantics_context = semantics_context
        self._lookup_batch_guarded = bool(batch_guarded)
        self._lookup_signature = ""
        self._lookup_index_name = ""
        self._lookup_function_name = entry.function_name
        self._expected_signature = ""
        self._lookup_definition_line = 0
        self._lookup_source = self._resolved_source(scope.source)
        model = build_semantic_model_input(
            self, entry.function_name, file_path=str(entry.file_path or ""), include_context=False
        )
        signature = FunctionEntry.normalize_signature(model.get("signature"))
        index_name = str(model.get("index_name") or "")
        self._expected_signature = signature
        self._lookup_definition_line = int(model.get("start_line") or 0)
        if (
            not signature
            or signature != FunctionEntry.normalize_signature(entry.signature)
            or not index_name
            or str(model.get("func_name") or "") != entry.function_name
            or not self._lookup_source
            or self._resolved_source(str(model.get("file_path") or "")) != self._lookup_source
            or self._resolved_source(str(entry.file_path or "")) != self._lookup_source
            or not self._native_lookup_identity_current()
        ):
            raise ValueError("instance_entry_lookup_identity_unverifiable")
        self._lookup_signature = signature
        self._lookup_index_name = index_name

    def _native_lookup_identity_current(self) -> bool:
        facts = super().get_function_program_facts(
            self.scope.usr, self.scope.source, build_context_id=self.scope.build_context_id
        )
        identity = facts.get("function_identity")
        if (
            facts.get("complete") is not True
            or not isinstance(identity, dict)
            or identity.get("usr") != self.scope.usr
            or identity.get("build_context_id") != self.scope.build_context_id
        ):
            return False
        bodies = facts.get("functions")
        if not isinstance(bodies, list) or len(bodies) != 1 or not isinstance(bodies[0], dict):
            return False
        body = bodies[0]
        owner = body.get("owner")
        callable_identity = body.get("callable")
        body_location = body.get("location")
        if (
            not isinstance(owner, dict)
            or not isinstance(callable_identity, dict)
            or not isinstance(body_location, dict)
        ):
            return False
        definitions = [
            row
            for row in self._context_rows(("function",), symbol=self._lookup_function_name)
            if row.get("usr") == self.scope.usr and row.get("is_declaration") is False
        ]
        if len(definitions) != 1:
            return False
        definition = definitions[0]
        begin = definition.get("begin")
        end = definition.get("end")
        location = definition.get("location")
        callable_location = callable_identity.get("location")
        if (
            not isinstance(begin, dict)
            or not isinstance(end, dict)
            or not isinstance(location, dict)
            or not isinstance(callable_location, dict)
        ):
            return False
        # The full native declaration, name and byte coordinates bind the
        # navigation signature to this USR even when two bodies share a line.
        if (
            owner.get("usr") != self.scope.usr
            or callable_identity.get("usr") != self.scope.usr
            or owner.get("name") != self._lookup_function_name
            or callable_identity.get("qualified_name") != self._lookup_function_name
            or definition.get("name") != self._lookup_function_name
            or FunctionEntry.normalize_signature(definition.get("signature"))
            != self._expected_signature
            or self._lookup_definition_line <= 0
            or self._native_body_range_problem(self._lookup_definition_line)
            or not int(begin.get("line") or 0) <= int(owner.get("line") or 0) <= int(end.get("line") or 0)
            or self._resolved_source(str(owner.get("file") or "")) != self._lookup_source
        ):
            return False
        offsets: List[int] = []
        for coordinate in (begin, end, location, callable_location, body_location):
            offset = coordinate.get("offset")
            if (
                self._resolved_source(str(coordinate.get("file") or "")) != self._lookup_source
                or not isinstance(offset, int)
                or isinstance(offset, bool)
                or offset < 0
            ):
                return False
            offsets.append(offset)
        begin_offset, end_offset, location_offset, callable_offset, body_offset = offsets
        return (
            begin_offset <= location_offset <= end_offset
            and location_offset == callable_offset == body_offset
        )

    def _metadata_identity_conflicts(self, info: Dict[str, Any]) -> bool:
        identities = [info]
        if "function_identity" in info:
            identity = info["function_identity"]
            if not isinstance(identity, dict):
                return True
            identities.append(identity)
        return any(
            (identity.get("usr") and identity["usr"] != self.scope.usr)
            or (
                identity.get("build_context_id")
                and identity["build_context_id"] != self.scope.build_context_id
            )
            for identity in identities
        )

    def _scoped_function_infos(
        self, func_name: str, file_path: str, *, include_type_context: bool = True
    ) -> List[Dict[str, Any]]:
        translated = bool(self._lookup_signature) and func_name == self._lookup_signature
        query = self._lookup_index_name if translated else func_name
        infos = super()._scoped_function_infos(
            query, file_path, include_type_context=include_type_context
        )
        if any(self._metadata_identity_conflicts(info) for info in infos):
            return []
        if not translated:
            return infos
        if (
            len(infos) != 1
            or FunctionEntry.normalize_signature(infos[0].get("signature"))
            != self._lookup_signature
            or self._resolved_source(str(infos[0].get("file_path") or "")) != self._lookup_source
            or not self._native_lookup_identity_current()
        ):
            return []
        return infos

    def call_model_status(self, name: str, caller: str = "", record: Any = None) -> str:
        """Exclude only an actually called, currently authorized standard root."""
        from ..semantics.instance_semantics import (
                    materialize_effect_semantics,
        )

        context = self._lookup_semantics_context
        if context is None or caller not in {
            self._lookup_function_name,
            self._lookup_index_name,
            self._lookup_signature,
            self.scope.usr,
        }:
            return "source_unavailable"
        snapshot = (
            context.snapshot(self.scope)
            if self._lookup_batch_guarded
            else context.require(self.scope)
        )
        targets = []
        if self._native_lookup_identity_current():
            for row in self._context_rows(("call",)):
                owner, target = row.get("owner"), row.get("target")
                if (
                    isinstance(owner, dict)
                    and isinstance(target, dict)
                    and self._owner_is_entry(owner)
                    and owner.get("name") == self._lookup_function_name
                    and self._target_name(target) == name
                    and str(target.get("usr") or target.get("referenced_usr") or "")
                    and row.get("call_type") != "indirect"
                ):
                    targets.append(target)
        status = "source_unavailable"
        if targets and not self._call_record_conflicts(record, name, targets):
            semantics, overlay = materialize_effect_semantics(snapshot)
            origins = overlay.get("symbol_origins")
            if (
                isinstance(origins, dict)
                and origins.get(name) == ORIGIN_SYSTEM_RECEIPT
                and semantics.contracts.find(name)
            ):
                status = "standard_model"
        if self._lookup_batch_guarded:
            context.snapshot(self.scope)
        else:
            context.require(self.scope)
        return status

    def _call_record_conflicts(self, record: Any, name: str, targets: List[Dict[str, Any]]) -> bool:
        """Caller hints may reject current receipts, never authorize a target."""
        if record is None or (isinstance(record, str) and record == name):
            return False
        if not isinstance(record, dict):
            return True
        target_usrs = {target.get("usr") or target.get("referenced_usr") for target in targets}
        target_files = {
            self._resolved_source(str(location.get("file") or ""))
            for target in targets
            for field in ("declaration", "location")
            for location in [target.get(field)]
            if isinstance(location, dict)
        } - {""}
        for field in ("usr", "callee_usr", "target_usr"):
            if record.get(field) and record[field] not in target_usrs:
                return True
        for field in ("owner_usr", "caller_usr"):
            if record.get(field) and record[field] != self.scope.usr:
                return True
        if (
            record.get("build_context_id")
            and record["build_context_id"] != self.scope.build_context_id
        ):
            return True
        for field in ("source", "caller_file", "file", "file_path"):
            if (
                record.get(field)
                and self._resolved_source(str(record[field])) != self._lookup_source
            ):
                return True
        for field in ("callee_file", "filename"):
            if record.get(field) and self._resolved_source(str(record[field])) not in target_files:
                return True
        for field in ("name", "callee_name", "qualified_name"):
            if record.get(field) and record[field] != name:
                return True
        for field, expected_usrs, expected_files in (
            ("owner", {self.scope.usr}, {self._lookup_source}),
            ("target", target_usrs, target_files),
            (
                "function_identity",
                target_usrs | {self.scope.usr},
                target_files | {self._lookup_source},
            ),
        ):
            if field not in record:
                continue
            identity = record[field]
            if not isinstance(identity, dict):
                return True
            if identity.get("usr") and identity["usr"] not in expected_usrs:
                return True
            expected_names = (
                {self._lookup_function_name}
                if field == "owner"
                else ({name} if field == "target" else {name, self._lookup_function_name})
            )
            for name_field in ("name", "qualified_name"):
                if identity.get(name_field) and identity[name_field] not in expected_names:
                    return True
            if (
                identity.get("build_context_id")
                and identity["build_context_id"] != self.scope.build_context_id
            ):
                return True
            for path_field in ("file", "file_path", "source"):
                if (
                    identity.get(path_field)
                    and self._resolved_source(str(identity[path_field])) not in expected_files
                ):
                    return True
            for coordinate_field in ("declaration", "location"):
                if coordinate_field not in identity:
                    continue
                coordinate = identity[coordinate_field]
                if not isinstance(coordinate, dict):
                    return True
                if (
                    coordinate.get("file")
                    and self._resolved_source(str(coordinate["file"])) not in expected_files
                ):
                    return True
        return False


@dataclass
class ParallelAnalysisResult:
    """Result of parallel analysis across multiple functions."""

    function_name: str
    verdict: str
    entry_identity: str = ""
    entry_file_path: str = ""
    entry_signature: str = ""
    issues: List[Dict[str, Any]] = field(default_factory=list)
    audit_observations: List[Dict[str, Any]] = field(default_factory=list)
    suppressed: List[Dict[str, Any]] = field(default_factory=list)
    candidate_terminal_states: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    duration_seconds: float = 0.0
    entry_budget_seconds: Optional[float] = None
    entry_budget_exceeded: bool = False
    entry_budget_overrun_seconds: float = 0.0
    budget_exhaustion_policy: str = "observe"
    context_tokens: int = 0
    cumulative_prompt_tokens: int = 0
    cumulative_completion_tokens: int = 0
    cumulative_total_tokens: int = 0
    diff_focus: Optional[Dict[str, Any]] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    # Instance scope: only set when the entry was dispatched for one exact
    # ``(BuildContext, native USR)`` instance.
    build_context_id: str = ""
    usr: str = ""
    instance_identity: str = ""
    instance_scope_report: Optional[Dict[str, Any]] = None
    instance_collection: Optional[Dict[str, Any]] = None
    execution_completeness: str = "unknown"
    scan_outcome: str = "unknown"


@dataclass
class InstanceWorkBatch:
    """One scan-scope ledger shared across incrementally analyzed instances.

    Created by :meth:`ParallelAnalyzer.open_instance_batch` and finished by
    :meth:`ParallelAnalyzer.finish_instance_batch`; every work item in between
    analyzes into the same ledger, caches and validation queue.
    """

    analyzer: "ParallelAnalyzer"
    plan: Any
    scoped_entries: List[Tuple[FunctionEntry, Optional[InstanceScope]]] = field(
        default_factory=list
    )
    admission_lock: Any = field(default_factory=threading.RLock, repr=False)
    validation_state: str = "NOT_STARTED"
    results: Dict[str, ParallelAnalysisResult] = field(default_factory=dict)
    settled_instances: Set[str] = field(default_factory=set)
    restored_instances: Set[str] = field(default_factory=set)
    executed_instances: Set[str] = field(default_factory=set)

    @property
    def instances(self) -> List[Any]:
        return list(getattr(self.plan, "instances", []) or [])


def _stale_status_callee_callers(
    linked: Any,
    consumed: Mapping[str, Set[str]],
    failed_builds: Set[str],
    groups: Sequence[Mapping[str, Any]],
) -> set[str]:
    """Recheck consumed receipts, then propagate member failures through dependent callers."""
    callers = {build: ids for build, ids in consumed.items() if ids and build not in failed_builds}
    required = {tid for ids in callers.values() for tid in ids}
    if not required:
        return set()
    members = {group["target_id"]: set(group["members"]) for group in groups}
    stale = set()
    try:
        if not linked.current_many(required):
            stale = {tid for tid in required if not linked.current_many((tid,))}
        # A new executable can select another definition while all previously
        # consumed receipts still validate. Check the inventory once per pass.
        current = linked.refresh_if_receipts_changed()
    except CancellationError:
        raise
    except Exception:
        logger.exception("[fast-static] status callee link revalidation failed")
        return set(callers)
    failed = set(failed_builds)
    if current is not linked:
        if any(row.get("status") != "current" for row in current.diagnostics):
            failed.update(callers)
        else:
            current_ids: dict[str, set[str]] = {}
            for target in current.targets:
                for build in target["members"]:
                    current_ids.setdefault(build, set()).add(target["receipt"]["target_id"])
            failed.update(build for build, ids in callers.items() if ids != current_ids.get(build))
    while True:
        stale.update(tid for tid in required if tid not in members or failed & members[tid])
        revoked = {build for build, ids in consumed.items() if ids & stale} - failed
        if not revoked:
            return failed - failed_builds
        failed.update(revoked)


class ParallelAnalyzer:
    """Analyze multiple entries with shared scheduling and owned resources."""

    _lifecycle_init_lock = threading.Lock()

    def _lifecycle_condition(self) -> threading.Condition:
        # Also initialize safely for lightweight embedded facades.
        with self._lifecycle_init_lock:
            if not hasattr(self, "_lifecycle_cv"):
                self._lifecycle_cv = threading.Condition(threading.RLock())
                self._active_batch_thread: Optional[int] = None
                self._closing = False
                self._close_complete = False
        return self._lifecycle_cv

    def __init__(
        self,
        config: ZScopeConfig,
        code_index: Optional[CodeIndex] = None,
        user_config: Optional[UserConfigStore] = None,
        force_ignore_history: bool = False,
        maintain_mode: bool = False,
        cancellation_token: Optional[CancellationToken] = None,
        project_knowledge_service: Any = _PROJECT_KNOWLEDGE_UNSET,
        owns_project_knowledge_service: bool = False,
        llm_clients: Optional[Dict[str, LLMClient]] = None,
        semantic_result: Any = None,
        reproduction_service: Any = None,
        artifact_reuse_enabled: bool = True,
    ):
        preflight_rules(config)
        self.base_config = config
        self._artifact_reuse_enabled = artifact_reuse_enabled
        self.semantic_result = semantic_result
        from ..core.validation.reproduction_planner import SessionReproductionPlanner

        self.reproduction_service = reproduction_service or SessionReproductionPlanner(config)
        self.max_workers = config.concurrency.entry_workers
        self.force_ignore_history = force_ignore_history
        self.maintain_mode = maintain_mode
        self._owns_llm_clients = llm_clients is None
        self._shared_llm_clients = (
            llm_clients if llm_clients is not None else self._build_shared_llm_clients(config)
        )
        self._llm_usage_baseline = _llm_client_usage_snapshots(self._shared_llm_clients)
        if isinstance(self._shared_llm_clients, _ScanLLMClients):
            session_start = self._shared_llm_clients.claim_initial_usage()
            if session_start is not None:
                # A changed mapping cannot lend its factory start to a new,
                # already-used client added by a caller afterwards.
                self._llm_usage_baseline.update(
                    {
                        client_id: snapshot
                        for client_id, snapshot in session_start.items()
                        if client_id in self._llm_usage_baseline
                    }
                )
        self._llm_usage_batch_started = False
        if project_knowledge_service is _PROJECT_KNOWLEDGE_UNSET:
            self.project_knowledge_service = Analyzer.build_project_knowledge_service(
                config,
                self._shared_llm_clients,
            )
            self._owns_project_knowledge_service = True
        else:
            self.project_knowledge_service = project_knowledge_service
            self._owns_project_knowledge_service = bool(owns_project_knowledge_service)
        self._validation_result_cache = ValidationResultCache(
            max_entries=getattr(config.analysis, "validation_cache_entries", 4096)
        )
        self._decision_fact_cache = DecisionFactGraphCache()
        self._candidate_ledger = CandidateLedger(
            project_id=str(
                getattr(config.project, "project_id", "") or config.project.project_root.name
            ),
            project_root=str(config.project.project_root),
            revision=Analyzer._git_commit_sha(config.project.project_root),
        )
        self._scheduler: Optional[ScanScheduler] = None

        if code_index:
            self.code_index = code_index
        else:
            self.code_index = CodeIndex(
                config.project.project_root,
                config.project.compile_commands_path,
                source_root=config.project.project_root,
                indexing_config=config.indexing,
                include_paths=config.project.include_paths,
                exclude_paths=config.project.exclude_paths,
                svf_parallel_workers=(
                    config.concurrency.svf_workers or config.concurrency.index_workers
                ),
            )
        self.snapshot_store = SnapshotStore.from_config(config)
        db_dir = (
            Path(config.analysis.user_config_db)
            if config.analysis.user_config_db
            else Path(config.analysis.snapshot_dir)
        )
        self.user_config = user_config or UserConfigStore(db_dir)
        self._interrupted = False
        self._deadline_exceeded = False
        self._parent_cancellation_token = cancellation_token
        self._cancellation_token = CancellationToken(parent=cancellation_token)
        self._shared_local_pattern_semantics: Optional[LocalPatternSemantics] = None
        self._shared_semantic_overlay: Optional[Dict[str, Any]] = None
        self._shared_semantics_lock = threading.Lock()
        # Candidate IR writes use the shared CodeIndex KnowledgeDB.  Serialize
        # the multi-statement write + commit transaction across entry workers.
        self._candidate_ir_persistence_lock = threading.Lock()
        self._last_materialized_entries: List[FunctionEntry] = []
        self._last_batch_wall_seconds = 0.0
        # Instance-scoped batches keep the exact schedule so the post-discovery
        # validation queue can reopen the same precise scope instead of the
        # unwrapped base index.
        self._batch_instance_scoped = False
        self._instance_scopes_by_build: Dict[str, List[InstanceScope]] = {}
        self._instance_semantics_context: Optional["InstanceSemanticsContext"] = None
        self._validation_semantics_snapshots: Dict[str, "InstanceSemanticsSnapshot"] = {}
        self._validation_semantics_receipts: Dict[str, bytes] = {}
        self._validation_semantics_fact_receipts: Dict[str, bytes] = {}
        self._validation_authority_context: Optional["InstanceSemanticsContext"] = None
        self._validation_authority: Optional[Dict[str, Any]] = None
        self._validation_contracts_by_build: "OrderedDict[str, List[Dict[str, Any]]]" = OrderedDict()
        self._validation_scratch_lock = threading.RLock()
        # Only successful admission registers historical work. Keep the exact
        # result object so a later execution at the same key cannot inherit it.
        # This is process-local accounting, never an authority from metadata.
        self._restored_result_costs: Dict[str, Tuple[ParallelAnalysisResult, Dict[str, Any]]] = {}
        self._last_scan_budget_metadata: Dict[str, Any] = {}
        self._last_global_model_stats: Optional[Dict[str, Any]] = None
        self._global_modeling_succeeded = False
        self._global_validation_state: Dict[str, Any] = {}
        self.validation_run: ValidationRun | None = None
        self._global_validation_duration_seconds = 0.0
        self._project_fact_pass_state: Dict[str, Any] = {}
        self._hierarchical_static_inputs: Optional[Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]] = None
        self._hierarchical_supplements: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._hierarchical_discovery_result: Dict[str, Any] = {}
        self._hierarchical_discovery_done = False
        self._fast_static_scan_state: Dict[str, Any] = {
            "schema": "zscope.fast-static-scan.v1",
            "enabled": False,
            "status": "not_run",
        }
        self._active_discovery_state: Dict[str, Any] = {
            "enabled": False,
            "profile": resolve_scan_depth(config),
            "status": "not_run",
        }
        self._semantic_dedup_llm_cache: Dict[str, Dict[str, Any]] = {}
        self.deferred_entry_candidates: List[Dict[str, Any]] = []
        self._last_combined_report: Optional[Dict[str, Any]] = None
        self._last_markdown_results: Dict[str, ParallelAnalysisResult] = {}
        self.run_id = uuid.uuid4().hex

    @staticmethod
    def _normalize_md_text(value: Any) -> str:
        if value is None:
            return ""
        text = str(value)
        return text.replace("\\n", "\n")

    def analyze_function_entries(
        self,
        entries: List[FunctionEntry],
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> Dict[str, ParallelAnalysisResult]:
        condition = self._lifecycle_condition()
        with condition:
            if getattr(self, "_closed", False):
                raise RuntimeError("ParallelAnalyzer is closed")
            if self._active_batch_thread is not None:
                raise RuntimeError("ParallelAnalyzer already has an active batch")
            self._active_batch_thread = threading.get_ident()
        try:
            return self._analyze_function_entries(entries, progress_callback)
        finally:
            with condition:
                self._active_batch_thread = None
                condition.notify_all()
                close_requested = getattr(self, "_closed", False)
            if close_requested:
                self.close()

    @timed("entry_instance_orchestration_s")
    def analyze_entry_instances(
        self,
        plan: Any,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> InstanceAnalysisReport:
        """Analyze every scheduled compile instance with scoped program facts.

        This is the coordinator-callable execution entry point: each scheduled
        ``EntryInstance`` becomes one real ``Analyzer`` run whose program-facts
        queries are pinned to that instance's exact ``(build_context_id, USR)``.
        The shared candidate ledger, validation result cache, decision-fact
        cache and scan-level validation queue are reused, so candidates keep
        their build identity through dedup and terminal projection.
        """

        instances = list(getattr(plan, "instances", []) or [])
        plan_gaps = [
            gap.to_payload() if hasattr(gap, "to_payload") else dict(gap)
            for gap in (getattr(plan, "gaps", []) or [])
        ]
        plan_status = str(getattr(plan, "status", "") or "")
        if self.base_config.project.language == "java":
            return InstanceAnalysisReport(
                status="not_applicable",
                planned_instances=len(instances),
                plan_gaps=plan_gaps,
                reasons=["java_scan_has_no_compilation_instances"],
            )
        if not instances:
            return InstanceAnalysisReport(
                status="unavailable" if plan_status != "planned" else "empty",
                planned_instances=0,
                plan_gaps=plan_gaps,
                reasons=(
                    ["no_scheduled_instances"]
                    if plan_status == "planned"
                    else [f"entry_instance_plan_{plan_status or 'unavailable'}"]
                ),
            )

        scoped_entries: List[Tuple[FunctionEntry, Optional[InstanceScope]]] = []
        for instance in instances:
            scope = instance_scope_from_entry_instance(instance)
            scoped_entries.append((self._instance_entry(instance), scope))

        # Public-entry lifetime: share the exact occupancy/close/interrupt
        # contract of ``analyze_function_entries`` so a concurrent ``close()``
        # defers owned-resource cleanup until instance analysis has drained.
        condition = self._lifecycle_condition()
        with condition:
            if getattr(self, "_closed", False):
                raise RuntimeError("ParallelAnalyzer is closed")
            if self._active_batch_thread is not None:
                raise RuntimeError("ParallelAnalyzer already has an active batch")
            self._active_batch_thread = threading.get_ident()
        try:
            self.freeze_instance_semantics(plan)
            scoped_entries = self._current_instance_entries(plan)
            self._instance_entry_owners = self._current_instance_owner_aliases(
                InstanceWorkBatch(self, plan=plan, scoped_entries=scoped_entries)
            )
            results = self._analyze_function_entries(
                [entry for entry, _scope in scoped_entries],
                progress_callback,
                scoped_entries=scoped_entries,
            )
            self._last_instance_results = results
            snapshot = self._candidate_ledger.lifecycle_snapshot()
            outcomes: List[InstanceAnalysisOutcome] = []
            instances_by_id = {item.identity: item for item in instances}
            for entry, entry_scope in scoped_entries:
                if entry_scope is None:  # every scheduled instance has an exact scope
                    continue
                outcomes.append(
                    self._instance_outcome(
                        instances_by_id[entry_scope.identity], entry, entry_scope, results, snapshot
                    )
                )
            return InstanceAnalysisReport(
                status="analyzed",
                outcomes=outcomes,
                planned_instances=len(instances),
                plan_gaps=plan_gaps + getattr(self, "_entry_hydration_gaps", []),
            )
        finally:
            with condition:
                self._active_batch_thread = None
                condition.notify_all()
                close_requested = getattr(self, "_closed", False)
            if close_requested:
                self.close()

    def last_instance_results(self) -> Dict[str, ParallelAnalysisResult]:
        """Raw results from the last ``analyze_entry_instances`` call.

        Report generation still consumes the per-entry ``results`` mapping, so
        instance dispatch keeps both the raw results and the instance coverage
        report available to the caller.
        """

        return dict(getattr(self, "_last_instance_results", {}))

    @property
    def cancellation_token(self) -> CancellationToken:
        """The scan token every entry and validation run observes."""

        return self._cancellation_token

    # -- continuous instance batch (job-driven incremental analysis) ---------

    def freeze_instance_semantics(self, plan: Any) -> "InstanceSemanticsContext":
        """Freeze the actual workbook and each exact scope before plan identity."""
        from .instance_semantics_context import freeze_instance_context

        if self._uses_scoped_fast_static_pass():
            settle = getattr(self.code_index, "settle_native_facts", None)
            if callable(settle):
                settled = settle()
                logger.info("[fast-static] native fact barrier: %s", settled)
        scopes = [
            instance_scope_from_entry_instance(instance)
            for instance in list(getattr(plan, "instances", ()) or ())
        ]
        if self._uses_scoped_fast_static_pass():
            scopes = self._extend_fast_project_semantic_scopes(scopes)
        condition = self._lifecycle_condition()
        with condition:
            if getattr(self, "_closed", False):
                raise RuntimeError("ParallelAnalyzer is closed")
            if self._active_batch_thread not in (None, threading.get_ident()):
                raise RuntimeError("ParallelAnalyzer already has an active batch")
            existing = self._instance_semantics_context
            if existing is not None:
                if existing.scopes != {scope.identity: scope for scope in scopes}:
                    raise ValueError("instance_semantics_plan_changed_after_freeze")
                return existing
            semantics_path = getattr(self.base_config.project, "semantics_file", None)
            if semantics_path is None:
                raise ValueError("project_semantics_file_missing")
            context = freeze_instance_context(
                config=self.base_config,
                code_index=self.code_index,
                semantics_path=Path(semantics_path),
                scopes=scopes,
            )
            self._instance_semantics_context = context
            return context

    def _extend_fast_project_semantic_scopes(
        self, scopes: Sequence[InstanceScope]
    ) -> List[InstanceScope]:
        """Add one exact native scope for every indexed C/C++ build context.

        Entry planning names only contexts that contain an entry.  Fast static
        discovery is project-wide, so contexts without an entry still need a
        current semantics receipt and an analysis representative.  Candidate
        functions are registered as lightweight scopes by the project pass and
        receive an exact snapshot only if they reach Validator; freezing every
        project function here duplicates a BuildContext-sized payload thousands
        of times.  A context without a complete project-function owner remains
        an explicit planning gap; it is never filled by a navigation/name guess.
        """

        result = list(scopes)
        represented = {scope.build_context_id for scope in result if scope.build_context_id}
        gaps: List[Dict[str, Any]] = []
        context_ids: Set[str] = set(represented)
        contexts_getter = getattr(self.code_index, "get_build_contexts", None)
        facts_getter = getattr(self.code_index, "get_compilation_facts", None)
        try:
            contexts = list(contexts_getter() or []) if callable(contexts_getter) else []
        except Exception as exc:
            contexts = []
            gaps.append(
                {
                    "reason": "build_context_inventory_unavailable",
                    "detail": f"{type(exc).__name__}: {exc}",
                }
            )
        indexed_unrepresented: List[Tuple[str, Dict[str, Any]]] = []
        for context in contexts:
            if not isinstance(context, dict):
                continue
            build_id = str(context.get("build_context_id") or "")
            if not build_id:
                gaps.append({"reason": "build_context_identity_missing"})
                continue
            context_ids.add(build_id)
            if build_id in represented:
                continue
            if str(context.get("status") or "") != "indexed" or not bool(
                context.get("dependencies_complete")
            ):
                gaps.append(
                    {
                        "build_context_id": build_id,
                        "reason": "build_context_not_currently_indexed",
                    }
                )
                continue
            indexed_unrepresented.append((build_id, context))

        # Fast bulk SQLite path: fetch minimal file_path candidates per missing
        # build instead of decompressing every program_function blob in the DB.
        bulk_owners: Dict[str, Tuple[str, str, int, str]] | None = None
        if indexed_unrepresented:
            from ..retrieval.knowledge_db import KnowledgeDB

            backend = getattr(self.code_index, "_backend", None)
            clang_backend = getattr(backend, "_clang", None) or backend
            native_db = getattr(clang_backend, "db", None) or getattr(clang_backend, "_db", None)
            if isinstance(native_db, KnowledgeDB):
                try:
                    missing_map = {bid: ctx for bid, ctx in indexed_unrepresented}
                    conn = native_db._conn
                    rows_by_build: Dict[str, List[Tuple[str, str, Any]]] = {
                        bid: [] for bid in missing_map
                    }
                    missing_ids = sorted(missing_map)
                    for offset in range(0, len(missing_ids), 400):
                        chunk = missing_ids[offset : offset + 400]
                        ph = ",".join("?" for _ in chunk)
                        sql = (
                            "SELECT f.context_id, f.file_path, f.owner_usr, f.blob_id, f.data, "
                            "b.encoding, b.raw_bytes, b.payload "
                            "FROM compilation_facts f LEFT JOIN fact_blobs b ON b.blob_id=f.blob_id "
                            f"WHERE f.context_id IN ({ph}) AND f.kind='program_function'"
                        )
                        for db_row in conn.execute(sql, chunk):
                            cid = str(db_row["context_id"] or "")
                            rows_by_build[cid].append(
                                (
                                    str(db_row["file_path"] or ""),
                                    str(db_row["owner_usr"] or ""),
                                    db_row,
                                )
                            )
                    bulk_owners = {}
                    blob_owner_cache: Dict[str, Tuple[str, str, int, str] | None] = {}
                    for build_id, context in indexed_unrepresented:
                        candidates = rows_by_build.get(build_id, [])
                        # Group by file_path in ascending order and decode only the
                        # smallest file_path bucket that yields an in-project owner.
                        candidates.sort(key=lambda item: (item[0], item[1]))
                        owners_found: List[Tuple[str, str, int, str]] = []
                        selected_file: str | None = None
                        for fp, _usr_hint, db_row in candidates:
                            if selected_file is not None and fp and fp != selected_file:
                                break
                            blob_id = str(db_row["blob_id"] or "")
                            if blob_id and blob_id in blob_owner_cache:
                                parsed_owner = blob_owner_cache[blob_id]
                            else:
                                hydrated = native_db.hydrate_fact_row(db_row)
                                owner = hydrated.get("owner") if isinstance(hydrated, dict) else None
                                owner = owner if isinstance(owner, dict) else {}
                                callable_row = (
                                    hydrated.get("callable") if isinstance(hydrated, dict) else None
                                )
                                callable_row = callable_row if isinstance(callable_row, dict) else {}
                                c_usr = str(callable_row.get("usr") or "")
                                usr = c_usr or str(owner.get("usr") or "")
                                name = (
                                    str(
                                        callable_row.get("qualified_name")
                                        or callable_row.get("name")
                                        or owner.get("name")
                                        or ""
                                    )
                                    if c_usr
                                    else str(owner.get("name") or "")
                                )
                                source = str(owner.get("file") or context.get("source") or "")
                                try:
                                    line = int(owner.get("line") or 0)
                                except (TypeError, ValueError):
                                    line = 0
                                parsed_owner = (
                                    (source, usr, line, name)
                                    if (usr and name and source and line > 0 and self._source_is_in_project(source))
                                    else None
                                )
                                if blob_id and owner.get("file"):
                                    blob_owner_cache[blob_id] = parsed_owner
                            if parsed_owner is not None:
                                owners_found.append(parsed_owner)
                                if selected_file is None and fp:
                                    selected_file = fp
                        if owners_found:
                            bulk_owners[build_id] = sorted(set(owners_found))[0]
                except Exception:
                    bulk_owners = None

        for build_id, context in indexed_unrepresented:
            if bulk_owners is not None:
                picked = bulk_owners.get(build_id)
                if picked is None:
                    gaps.append(
                        {
                            "build_context_id": build_id,
                            "reason": "project_function_receipt_missing",
                        }
                    )
                    continue
                source, usr, _line, name = picked
                result.append(
                    InstanceScope(
                        build_context_id=build_id,
                        usr=usr,
                        identity=f"{build_id}:{usr}",
                        source=source,
                        function_names=(name,),
                        selected_by="fast_static_project_context",
                    )
                )
                represented.add(build_id)
                continue
            try:
                rows = (
                    list(facts_getter(build_id, kinds=("program_function",)) or [])
                    if callable(facts_getter)
                    else []
                )
            except Exception as exc:
                gaps.append(
                    {
                        "build_context_id": build_id,
                        "reason": "function_inventory_unavailable",
                        "detail": f"{type(exc).__name__}: {exc}",
                    }
                )
                continue
            owners: List[Tuple[str, str, int, str]] = []
            for row in rows:
                owner = row.get("owner") if isinstance(row, dict) else None
                owner = owner if isinstance(owner, dict) else {}
                callable_row = row.get("callable") if isinstance(row, dict) else None
                callable_row = callable_row if isinstance(callable_row, dict) else {}
                c_usr = str(callable_row.get("usr") or "")
                usr = c_usr or str(owner.get("usr") or "")
                name = (
                    str(
                        callable_row.get("qualified_name")
                        or callable_row.get("name")
                        or owner.get("name")
                        or ""
                    )
                    if c_usr
                    else str(owner.get("name") or "")
                )
                source = str(owner.get("file") or context.get("source") or "")
                try:
                    line = int(owner.get("line") or 0)
                except (TypeError, ValueError):
                    line = 0
                if usr and name and source and line > 0 and self._source_is_in_project(source):
                    owners.append((source, usr, line, name))
            if not owners:
                gaps.append(
                    {
                        "build_context_id": build_id,
                        "reason": "project_function_receipt_missing",
                    }
                )
                continue
            source, usr, _line, name = sorted(set(owners))[0]
            result.append(
                InstanceScope(
                    build_context_id=build_id,
                    usr=usr,
                    identity=f"{build_id}:{usr}",
                    source=source,
                    function_names=(name,),
                    selected_by="fast_static_project_context",
                )
            )
            represented.add(build_id)
        self._fast_project_scope_gaps = gaps
        self._fast_project_build_context_ids = sorted(context_ids)
        return result

    def _instance_semantic_snapshot(self, scope: InstanceScope) -> "InstanceSemanticsSnapshot":
        from .instance_semantics_context import InstanceSemanticsContext

        context = getattr(self, "_instance_semantics_context", None)
        if not isinstance(context, InstanceSemanticsContext):
            raise ValueError("instance_semantics_batch_not_frozen")
        return context.require(scope)

    def _frozen_instance_semantic_snapshot(
        self, scope: InstanceScope
    ) -> "InstanceSemanticsSnapshot":
        """Identity-only lookup inside an enclosing ``require_all`` boundary."""

        from .instance_semantics_context import InstanceSemanticsContext

        context = getattr(self, "_instance_semantics_context", None)
        if not isinstance(context, InstanceSemanticsContext):
            raise ValueError("instance_semantics_batch_not_frozen")
        failed = getattr(self, "_unavailable_instance_builds", {})
        if scope.build_context_id in failed:
            raise ValueError(failed[scope.build_context_id])
        return context.snapshot(scope)

    _VALIDATION_CONTRACTS_MAX_BUILDS = 64
    _STREAMING_COMMIT_EVERY_SCOPES = 32
    _STREAMING_COMMIT_INTERVAL_SECONDS = 30.0
    _PRESSURE_FULL_GC_INTERVAL_SECONDS = 300.0

    def _scratch_lock(self) -> threading.RLock:
        lock = getattr(self, "_validation_scratch_lock", None)
        if lock is None:
            lock = threading.RLock()
            self._validation_scratch_lock = lock
        return lock

    def _validation_semantic_snapshot(self, scope: InstanceScope) -> "InstanceSemanticsSnapshot":
        self._prepare_validation_semantic_window([scope])
        context = self._instance_semantics_context
        assert context is not None
        if scope.identity in context.snapshots:
            return context.snapshot(scope)
        with self._scratch_lock():
            return self._validation_semantics_snapshots[scope.identity]

    def _prepare_validation_semantic_window(self, scopes: Sequence[InstanceScope]) -> None:
        """Freeze new exact candidate scopes from this batch's existing build authority."""
        from .instance_semantics_context import _batch_input_admissions
        from ..config.project_semantics import (
            compiled_project_contracts,
            enrich_derived_interface_pairs,
            runtime_semantics,
            validate_project_semantics,
        )
        from ..semantics.instance_semantics import SemanticsUnavailable, build_instance_semantics

        context = self._instance_semantics_context
        if context is None:
            raise ValueError("instance_semantics_batch_not_frozen")
        missing: list[InstanceScope] = []
        with self._scratch_lock():
            for scope in scopes:
                if scope.identity in context.snapshots or scope.identity in context.unavailable:
                    context.snapshot(scope)
                    continue
                cached = self._validation_semantics_snapshots.get(scope.identity)
                if cached is None:
                    missing.append(scope)
                elif cached.scope != scope:
                    raise ValueError("validation_semantics_scope_changed")
            if not missing:
                return
            if self._validation_authority_context is not context:
                document = json.loads(bytes(context.effective_project_document))
                prepared = validate_project_semantics(runtime_semantics(document))
                prepared["interfaces"] = enrich_derived_interface_pairs(prepared["interfaces"])
                self._validation_authority = prepared
                self._validation_contracts_by_build.clear()
                self._validation_authority_context = context
            authority = self._validation_authority

        with input_validation_pass():
            admissions, failures = _batch_input_admissions(self.code_index, missing)
        built = {}
        for scope in missing:
            self._cancellation_token.raise_if_cancelled()
            admission = admissions.get(scope.identity)
            if admission is None:
                raise ValueError(
                    failures.get(scope.identity, "validation_semantics_exact_input_unavailable")
                )
            build = scope.build_context_id
            templates = context.snapshots_by_build.get(build)
            if not templates:
                raise ValueError("validation_semantics_build_template_missing")
            with self._scratch_lock():
                contracts = self._validation_contracts_by_build.get(build)
                if contracts is not None and isinstance(self._validation_contracts_by_build, OrderedDict):
                    self._validation_contracts_by_build.move_to_end(build)
            if contracts is None:
                assert authority is not None
                contracts = compiled_project_contracts(
                    authority,
                    build_context_id=build,
                    _prepared_document=authority,
                )
                with self._scratch_lock():
                    self._validation_contracts_by_build[build] = contracts
                    if isinstance(self._validation_contracts_by_build, OrderedDict):
                        self._validation_contracts_by_build.move_to_end(build)
                    while len(self._validation_contracts_by_build) > self._VALIDATION_CONTRACTS_MAX_BUILDS:
                        if isinstance(self._validation_contracts_by_build, OrderedDict):
                            self._validation_contracts_by_build.popitem(last=False)
                        else:
                            self._validation_contracts_by_build.pop(
                                next(iter(self._validation_contracts_by_build)), None
                            )
            value = build_instance_semantics(
                scope=scope,
                scoped_index=wrap_scoped_code_index(self.code_index, scope),
                workbook=context.workbook,
                dependencies=context.dependencies,
                project_contracts_override=contracts,
                _input_admission=admission,
                _build_template=templates[0],
            )
            if isinstance(value, SemanticsUnavailable):
                raise ValueError(value.reason)
            built[scope.identity] = value

        with input_validation_pass():
            post_admissions, post_failures = _batch_input_admissions(self.code_index, missing)
        for identity, admission in admissions.items():
            post = post_admissions.get(identity)
            if post is None:
                raise ValueError(
                    post_failures.get(identity, "validation_semantics_exact_input_changed")
                )
            if (
                bytes(post.context_receipt) != bytes(admission.context_receipt)
                or bytes(post.program_facts) != bytes(admission.program_facts)
            ):
                raise ValueError("validation_semantics_exact_input_changed")
        with self._scratch_lock():
            for identity, value in built.items():
                admission = admissions[identity]
                self._validation_semantics_snapshots[identity] = value
                self._validation_semantics_receipts[identity] = bytes(admission.context_receipt)
                self._validation_semantics_fact_receipts[identity] = bytes(admission.program_facts)

    def release_validation_scratch(self) -> None:
        with self._scratch_lock():
            self._validation_semantics_snapshots.clear()
            self._validation_semantics_receipts.clear()
            self._validation_semantics_fact_receipts.clear()
            self._validation_authority_context = None
            self._validation_authority = None
            self._validation_contracts_by_build.clear()

    def _validation_snapshot_is_frozen(self, snapshot: "InstanceSemanticsSnapshot") -> bool:
        context = self._instance_semantics_context
        if context is not None and context.is_frozen(snapshot):
            return True
        with self._scratch_lock():
            return self._validation_semantics_snapshots.get(snapshot.scope.identity) is snapshot

    def _require_validation_snapshot_current(
        self, scope: InstanceScope, snapshot: "InstanceSemanticsSnapshot"
    ) -> None:
        self._require_validation_window_current([(scope, snapshot)])

    def _require_validation_window_current(
        self, scopes: Sequence[tuple[InstanceScope, "InstanceSemanticsSnapshot"]]
    ) -> None:
        """Re-read exact derived facts together at each scheduling or verdict boundary."""
        from .instance_semantics_context import _batch_input_admissions
        from ..semantics.instance_semantics import authorized_standard_headers_current

        context = self._instance_semantics_context
        derived: list[tuple[InstanceScope, "InstanceSemanticsSnapshot"]] = []
        expected_receipts: dict[str, tuple[Optional[bytes], Optional[bytes]]] = {}
        with self._scratch_lock():
            for scope, snapshot in scopes:
                if snapshot.scope != scope:
                    raise ValueError("validation_semantics_scope_changed")
                if context is not None and context.is_frozen(snapshot):
                    continue
                if self._validation_semantics_snapshots.get(scope.identity) is not snapshot:
                    raise ValueError("validation_semantics_snapshot_not_frozen")
                derived.append((scope, snapshot))
                expected_receipts[scope.identity] = (
                    self._validation_semantics_receipts.get(scope.identity),
                    self._validation_semantics_fact_receipts.get(scope.identity),
                )
        if not derived:
            return

        with input_validation_pass():
            admissions, failures = _batch_input_admissions(
                self.code_index, [scope for scope, _ in derived]
            )
            for scope, snapshot in derived:
                current = admissions.get(scope.identity)
                if current is None:
                    raise ValueError(
                        failures.get(scope.identity, "validation_semantics_exact_input_not_current")
                    )
                expected_ctx, expected_facts = expected_receipts[scope.identity]
                if (
                    bytes(current.context_receipt) != expected_ctx
                    or bytes(current.program_facts) != expected_facts
                ):
                    raise ValueError("validation_semantics_exact_input_not_current")
                if not authorized_standard_headers_current(snapshot):
                    raise ValueError("validation_semantics_standard_headers_not_current")

    def require_current_instance_scope(self, scope: InstanceScope) -> None:
        context = self._instance_semantics_context
        if context is None:
            raise ValueError("instance_semantics_batch_not_frozen")
        context.snapshot(scope)
        context.require_all({scope.build_context_id})

    @timed("instance_input_checks_s")
    def require_current_instance_inputs(self) -> None:
        context = getattr(self, "_instance_semantics_context", None)
        if context is None:
            if getattr(self, "_batch_instance_scoped", False):
                raise ValueError("instance_semantics_batch_not_frozen")
            return
        gaps = getattr(self, "_fast_project_scope_gaps", [])
        self._fast_project_scope_gaps = gaps
        if context.unavailable:
            for identity, reason in context.unavailable.items():
                gap = {"identity": identity, "reason": str(reason)}
                if gap not in gaps:
                    gaps.append(gap)
        try:
            context.require_all()
        except ValueError as exc:
            cause = exc.__cause__
            cause_text = str(cause or exc)
            logger.warning(
                "[instance-inputs] require_all failed (%s); cause=%r",
                exc,
                cause,
            )
            if cause_text in {
                "instance_semantics_dependencies_changed",
                "instance_semantics_project_file_changed",
                "job_runtime_output_foreign_or_replaced_scope",
                "job_runtime_output_binding_not_captured",
            } or type(cause).__name__ == "JobError":
                raise
            builds = {scope.build_context_id for scope in context.scopes.values()}
            failed = {}
            from ..retrieval.build_context import input_validation_pass

            with input_validation_pass():
                for build in builds:
                    try:
                        context.require_all({build})
                    except ValueError as build_exc:
                        failed[build] = str(build_exc.__cause__ or build_exc)
            if not builds or set(failed) == builds:
                raise
            self._unavailable_instance_builds = failed
            for build, reason in failed.items():
                gap = {"build_context_id": build, "reason": reason}
                if gap not in self._fast_project_scope_gaps:
                    self._fast_project_scope_gaps.append(gap)
        else:
            self._unavailable_instance_builds = {}

    def open_instance_batch(self, plan: Any) -> "InstanceWorkBatch":
        """Acquire the lifetime once and release it on every setup failure."""
        condition = self._lifecycle_condition()
        with condition:
            if getattr(self, "_closed", False):
                raise RuntimeError("ParallelAnalyzer is closed")
            if self._active_batch_thread is not None:
                raise RuntimeError("ParallelAnalyzer already has an active batch")
            self._active_batch_thread = threading.get_ident()
        try:
            return self._initialize_instance_batch(plan)
        except BaseException:
            self._release_batch_lifetime()
            raise

    def _initialize_instance_batch(self, plan: Any) -> "InstanceWorkBatch":
        """Open one scan-scope ledger for incremental per-instance analysis.

        The candidate ledger, decision-fact cache, validation result cache and
        scan-level scheduler are created once here and reused by every later
        :meth:`run_instance_batch` call, so a job work item never rebuilds the
        batch (which would reset the ledger and lose cross-instance dedup).
        """

        self._begin_llm_usage_batch()
        instances = list(getattr(plan, "instances", []) or [])
        scoped_entries: List[Tuple[FunctionEntry, Optional[InstanceScope]]] = [
            (self._instance_entry(instance), instance_scope_from_entry_instance(instance))
            for instance in instances
        ]
        self.freeze_instance_semantics(plan)
        scoped_entries = self._current_instance_entries(plan)

        self._last_materialized_entries = [entry for entry, _scope in scoped_entries]
        self._restored_result_costs = {}
        self._interrupted = False
        self._deadline_exceeded = False
        self._cancellation_token = CancellationToken(
            parent=self._parent_cancellation_token,
            timeout_seconds=None,
        )
        self._candidate_ledger = CandidateLedger(
            project_id=str(
                getattr(self.base_config.project, "project_id", "")
                or self.base_config.project.project_root.name
            ),
            project_root=str(self.base_config.project.project_root),
            revision=Analyzer._git_commit_sha(self.base_config.project.project_root),
        )
        self._decision_fact_cache = DecisionFactGraphCache()
        self._validation_result_cache = ValidationResultCache(
            max_entries=getattr(self.base_config.analysis, "validation_cache_entries", 4096)
        )
        self._global_validation_state = {}
        self._global_validation_duration_seconds = 0.0
        self._hierarchical_discovery_done = False
        self._hierarchical_static_inputs = None
        self._hierarchical_supplements = {}
        self._hierarchical_discovery_result = {}
        self._fast_static_scan_state = {
            "schema": "zscope.fast-static-scan.v1",
            "enabled": False,
            "status": "not_run",
        }
        self._project_fact_pass_state = {
            "enabled": False,
            "status": "skipped",
            "reason": "instance_scope_isolated",
        }
        self._shared_local_pattern_semantics = None
        self._shared_semantic_overlay = None
        self._active_discovery_state = {
            "enabled": False,
            "profile": resolve_scan_depth(self.base_config),
            "status": "skipped",
            "reason": "instance_scope_isolated",
        }
        self._batch_instance_scoped = True
        self._instance_scopes_by_build = {}
        self.release_validation_scratch()
        for _entry, scope in scoped_entries:
            if scope is None:
                continue
            self._instance_scopes_by_build.setdefault(scope.build_context_id, []).append(scope)
        self._scheduler = ScanScheduler(
            entry_workers=self.max_workers,
            validator_workers=self.base_config.concurrency.validator_workers,
            investigator_workers=self.base_config.concurrency.investigator_workers,
        )
        batch = InstanceWorkBatch(self, plan=plan, scoped_entries=scoped_entries)
        self._instance_entry_owners = self._current_instance_owner_aliases(batch)
        if self._uses_scoped_fast_static_pass():
            self._run_scoped_fast_static_pass(scoped_entries)
            log_validation_memory(self, "fast_static_end")
        return batch

    def export_prevalidation_plan(
        self,
        batch: "InstanceWorkBatch",
        *,
        recovery: Any,
        producer_run_id: str,
        detach_records: bool = True,
    ) -> Any:
        """Export the complete neutral pre-validation batch state for cross-attempt recovery.

        Must be called after every planned instance has settled and BEFORE
        ``validate_instance_batch`` freezes the ledger or runs any Validator.
        """
        from dataclasses import asdict, fields as dataclass_fields
        from .jobs.prevalidation_plan import (
            PreValidationPlanMiss,
            PreValidationPlanPayload,
            SUPPORTED_PREVALIDATION_DEPTHS,
        )

        depth = resolve_scan_depth(self.base_config)
        if depth not in SUPPORTED_PREVALIDATION_DEPTHS:
            return PreValidationPlanMiss(reason=f"unsupported_scan_depth:{depth}")
        try:
            with batch.admission_lock, self._candidate_ledger._lock:
                if batch.analyzer is not self or batch.validation_state != "NOT_STARTED":
                    raise ValueError("prevalidation_plan_batch_not_open")
                context = self._instance_semantics_context
                if context is None or recovery.semantics_digest != context.manifest_digest():
                    raise ValueError("prevalidation_plan_semantics_mismatch")
                wanted = {item.identity for item in batch.instances}
                if not wanted or batch.settled_instances != wanted:
                    raise ValueError("prevalidation_plan_instances_incomplete")
                self.require_current_instance_inputs()
                records = self._candidate_ledger.export_all_pending_records(detach=detach_records)
                entry_results: Dict[str, Dict[str, Any]] = {}
                result_field_names = tuple(f.name for f in dataclass_fields(ParallelAnalysisResult))
                for key, res in sorted(batch.results.items()):
                    if res.error or res.verdict == "error":
                        raise ValueError("prevalidation_plan_entry_result_error")
                    if res.issues or res.audit_observations or res.suppressed or res.candidate_terminal_states:
                        raise ValueError("prevalidation_plan_entry_result_not_neutral")
                    if detach_records:
                        entry_results[key] = asdict(res)
                    else:
                        entry_results[key] = {
                            name: getattr(res, name) for name in result_field_names
                        }
                scopes_by_build: Dict[str, List[Dict[str, Any]]] = {
                    str(bid): [scope.to_payload() for scope in scope_list]
                    for bid, scope_list in sorted(self._instance_scopes_by_build.items())
                }
                ledger_meta = {
                    "project_id": str(self._candidate_ledger.project_id or ""),
                    "project_root": str(self._candidate_ledger.project_root or ""),
                    "revision": str(self._candidate_ledger.revision or ""),
                }
                return PreValidationPlanPayload(
                    producer_run_id=str(producer_run_id),
                    identity=recovery,
                    scan_depth=depth,
                    planned_identities=tuple(sorted(wanted)),
                    ledger_meta=ledger_meta,
                    records=records,
                    entry_results=entry_results,
                    instance_scopes_by_build=scopes_by_build,
                    fast_static_scan_state=dict(self._fast_static_scan_state),
                    fast_project_scope_gaps=list(getattr(self, "_fast_project_scope_gaps", [])),
                    entry_hydration_gaps=list(getattr(self, "_entry_hydration_gaps", [])),
                )
        except Exception as exc:
            return PreValidationPlanMiss(reason=str(exc))

    def open_restored_prevalidation_batch(
        self,
        plan: Any,
        admitted: Any,
    ) -> "InstanceWorkBatch":
        """Open a scan-scope batch directly from a verified neutral pre-validation plan.

        Skips ``[fast-static]`` and per-entry analysis while preserving exact
        ledger records, scope routing, entry results, and fail-closed currency
        verification before and after restoration.
        """
        from dataclasses import fields as dataclass_fields
        from .jobs.prevalidation_plan import PreValidationPlanAccepted

        if not isinstance(admitted, PreValidationPlanAccepted):
            raise ValueError("prevalidation_plan_accepted_required")
        condition = self._lifecycle_condition()
        with condition:
            if getattr(self, "_closed", False):
                raise RuntimeError("ParallelAnalyzer is closed")
            if self._active_batch_thread is not None:
                raise RuntimeError("ParallelAnalyzer already has an active batch")
            self._active_batch_thread = threading.get_ident()
        try:
            self._begin_llm_usage_batch()
            self.freeze_instance_semantics(plan)
            scoped_entries = self._current_instance_entries(plan)
            planned_ids = {
                scope.identity for _entry, scope in scoped_entries if scope is not None
            }
            if sorted(planned_ids) != list(admitted.payload.planned_identities):
                raise ValueError("prevalidation_plan_restored_identities_mismatch")

            self._last_materialized_entries = [entry for entry, _scope in scoped_entries]
            self._restored_result_costs = {}
            self._interrupted = False
            self._deadline_exceeded = False
            self._cancellation_token = CancellationToken(
                parent=self._parent_cancellation_token,
                timeout_seconds=None,
            )
            self._candidate_ledger = CandidateLedger(
                project_id=str(
                    admitted.payload.ledger_meta.get("project_id")
                    or getattr(self.base_config.project, "project_id", "")
                    or self.base_config.project.project_root.name
                ),
                project_root=str(self.base_config.project.project_root),
                revision=str(
                    admitted.payload.ledger_meta.get("revision")
                    or Analyzer._git_commit_sha(self.base_config.project.project_root)
                ),
            )
            restored_count = self._candidate_ledger.restore_all_pending_records(
                admitted.payload.records
            )
            self._decision_fact_cache = DecisionFactGraphCache()
            self._validation_result_cache = ValidationResultCache(
                max_entries=getattr(self.base_config.analysis, "validation_cache_entries", 4096)
            )
            self._global_validation_state = {}
            self._global_validation_duration_seconds = 0.0
            self._hierarchical_discovery_done = False
            self._hierarchical_static_inputs = None
            self._hierarchical_supplements = {}
            self._hierarchical_discovery_result = {}
            self._fast_static_scan_state = dict(admitted.payload.fast_static_scan_state)
            self._fast_project_scope_gaps = list(admitted.payload.fast_project_scope_gaps)
            self._entry_hydration_gaps = list(admitted.payload.entry_hydration_gaps)
            self._project_fact_pass_state = {
                "enabled": False,
                "status": "skipped",
                "reason": "instance_scope_isolated",
            }
            self._shared_local_pattern_semantics = None
            self._shared_semantic_overlay = None
            self._active_discovery_state = {
                "enabled": False,
                "profile": resolve_scan_depth(self.base_config),
                "status": "skipped",
                "reason": "instance_scope_isolated",
            }
            self._batch_instance_scoped = True
            self.release_validation_scratch()
            restored_scopes_by_build: Dict[str, List[InstanceScope]] = {}
            for bid, raw_scopes in admitted.payload.instance_scopes_by_build.items():
                restored_scopes_by_build[str(bid)] = [
                    scope_from_payload(sc) for sc in raw_scopes
                ]
            for _entry, scope in scoped_entries:
                if scope is None:
                    continue
                bucket = restored_scopes_by_build.setdefault(scope.build_context_id, [])
                if all(existing.identity != scope.identity for existing in bucket):
                    bucket.append(scope)
            self._instance_scopes_by_build = restored_scopes_by_build

            expected_result_fields = {item.name for item in dataclass_fields(ParallelAnalysisResult)}
            restored_results: Dict[str, ParallelAnalysisResult] = {}
            entry_by_identity = {
                scope.identity: (entry, scope)
                for entry, scope in scoped_entries
                if scope is not None
            }
            for result_key, raw_row in admitted.payload.entry_results.items():
                if set(raw_row.keys()) != expected_result_fields:
                    raise ValueError("prevalidation_plan_result_fields_mismatch")
                res = ParallelAnalysisResult(**deepcopy(raw_row))
                if res.error or res.verdict == "error" or res.issues:
                    raise ValueError("prevalidation_plan_restored_result_invalid")
                restored_results[result_key] = res
                pair = entry_by_identity.get(res.instance_identity)
                if pair is not None:
                    entry_obj, scope_obj = pair
                    alias = entry_obj.identity_key(self.base_config.project.project_root)
                    self._restored_result_costs[result_key] = (
                        res,
                        {
                            "accounting_scope": "historical_producer_work",
                            "entry_key": result_key,
                            "entry_identity": alias,
                            "instance_identity": scope_obj.identity,
                            "build_context_id": scope_obj.build_context_id,
                            "usr": scope_obj.usr,
                            "source": scope_obj.source,
                            "producer_job_id": admitted.receipt.job_id,
                            "producer_run_id": admitted.receipt.producer_run_id,
                            "producer_attempt_no": 0,
                            "event_seq": admitted.receipt.seq,
                            "artifact_path": str(admitted.receipt.artifact_path),
                            "content_sha256": admitted.receipt.content_sha256,
                            "metrics": self._result_cost_metrics(res),
                            "entry_budget": {
                                "seconds": res.entry_budget_seconds,
                                "exceeded": res.entry_budget_exceeded,
                                "overrun_seconds": res.entry_budget_overrun_seconds,
                                "exhaustion_policy": res.budget_exhaustion_policy,
                            },
                            "validation_performance": deepcopy(
                                res.metadata.get("validation_performance", {})
                            ),
                        },
                    )
            expected_keys = {
                self._scoped_result_key(entry, scope) for entry, scope in scoped_entries
            }
            if set(restored_results.keys()) != expected_keys:
                raise ValueError("prevalidation_plan_result_keys_mismatch")

            self._scheduler = ScanScheduler(
                entry_workers=self.max_workers,
                validator_workers=self.base_config.concurrency.validator_workers,
                investigator_workers=self.base_config.concurrency.investigator_workers,
            )
            batch = InstanceWorkBatch(self, plan=plan, scoped_entries=scoped_entries)
            batch.results.update(restored_results)
            batch.settled_instances.update(planned_ids)
            batch.restored_instances.update(planned_ids)
            self._instance_entry_owners = self._current_instance_owner_aliases(batch)
            self._last_instance_results = dict(batch.results)
            self.require_current_instance_inputs()
            logger.info(
                "[prevalidation-plan] fast-restored instances=%d records=%d scopes=%d from run=%s",
                len(planned_ids),
                restored_count,
                sum(len(v) for v in self._instance_scopes_by_build.values()),
                admitted.receipt.producer_run_id,
            )
            return batch
        except BaseException:
            active_scheduler = getattr(self, "_scheduler", None)
            if active_scheduler is not None:
                try:
                    active_scheduler.shutdown(wait=False, cancel_futures=True)
                except Exception:
                    pass
                self._scheduler = None
            self._release_batch_lifetime()
            raise

    def _current_instance_entries(
        self, plan: Any
    ) -> List[Tuple[FunctionEntry, Optional[InstanceScope]]]:
        """Hydrate entries from the exact native owner already admitted.

        Instance planning and the frozen semantics manifest both establish an
        exact ``(BuildContext, USR)`` identity.  Re-resolving that identity via
        the navigation/name index made a verified native instance fail merely
        because clangd omitted a projection (notably some ``extern "C"``
        definitions).  The owner, callable signature and source below all come
        from the same current program-facts receipt; name lookup is never used
        as a second authority boundary.
        """

        entries: List[Tuple[FunctionEntry, Optional[InstanceScope]]] = []
        self._entry_hydration_gaps = []
        self.require_current_instance_inputs()
        for instance in list(getattr(plan, "instances", []) or []):
            scope = instance_scope_from_entry_instance(instance)
            try:
                hydrated = self._hydrate_current_instance_entry(instance, scope)
            except (ValueError, OSError) as exc:
                self._entry_hydration_gaps.append(
                    {
                        "identity": scope.identity,
                        "build_context_id": scope.build_context_id,
                        "reason": str(exc),
                    }
                )
                if not entries and len(self._entry_hydration_gaps) == len(plan.instances):
                    raise
                continue
            entries.append((hydrated, scope))
        self.require_current_instance_inputs()
        return entries

    def _hydrate_current_instance_entry(self, instance: Any, scope: InstanceScope) -> FunctionEntry:
        entry = self._instance_entry(instance)
        self._frozen_instance_semantic_snapshot(scope)
        scoped = wrap_scoped_code_index(self.code_index, scope)
        facts = scoped.get_function_program_facts(
            scope.usr,
            scope.source,
            build_context_id=scope.build_context_id,
        )
        identity = facts.get("function_identity") if isinstance(facts, dict) else None
        if not (
            isinstance(facts, dict)
            and facts.get("complete") is True
            and isinstance(identity, dict)
            and str(identity.get("build_context_id") or "") == scope.build_context_id
            and str(identity.get("usr") or "") == scope.usr
        ):
            raise ValueError("instance_current_entry_identity_unverifiable")
        owners: List[Dict[str, str]] = []
        for body in facts.get("functions", []) or []:
            if not isinstance(body, dict):
                continue
            owner = body.get("owner")
            callable_row = body.get("callable")
            owner = owner if isinstance(owner, dict) else {}
            callable_row = callable_row if isinstance(callable_row, dict) else {}
            if str(owner.get("usr") or "") != scope.usr:
                continue
            record = {
                "function_name": str(owner.get("name") or ""),
                "file_path": str(owner.get("file") or scope.source or ""),
                "signature": str(
                    callable_row.get("canonical_signature") or callable_row.get("signature") or ""
                ),
            }
            if all(record.values()) and record not in owners:
                owners.append(record)
        if len(owners) != 1:
            raise ValueError("instance_current_entry_owner_unverifiable")
        model = owners[0]
        # A canonical callable type omits the function name. Use the exact
        # native definition's display signature for navigation when available.
        signatures = {
            str(row["signature"])
            for row in scoped._context_rows(("function",), symbol=model["function_name"])
            if row.get("usr") == scope.usr and row.get("is_declaration") is False
            and row.get("signature")
        }
        if len(signatures) == 1:
            model["signature"] = signatures.pop()
        hydrated = self._entry_from_identity_record(
            entry,
            {
                "function_name": model["function_name"],
                "file_path": model["file_path"],
                "signature": model["signature"],
            },
            self.base_config.project.project_root,
        )
        absolute_file = scoped._resolved_source(str(model["file_path"]))
        if not absolute_file or not Path(absolute_file).is_absolute():
            raise ValueError("instance_current_entry_source_unverifiable")
        hydrated = replace(hydrated, file_path=absolute_file)
        return hydrated

    def _current_instance_owner_aliases(
        self, batch: "InstanceWorkBatch"
    ) -> Dict[Tuple[str, str], Any]:
        """No persisted USR, basename or sink may guess an entry's owner."""
        from .jobs.instance_results import InstanceKey

        aliases: Dict[Tuple[str, str], Any] = {}
        for entry, scope in batch.scoped_entries:
            if scope is None:
                raise ValueError("instance_owner_scope_missing")
            key = InstanceKey(scope.identity, scope.build_context_id, scope.usr, scope.source)
            alias = (
                entry.identity_key(self.base_config.project.project_root),
                scope.build_context_id,
            )
            if alias in aliases and aliases[alias] != key:
                raise ValueError("instance_owner_alias_ambiguous")
            aliases[alias] = key
        return aliases

    def run_instance_batch(
        self,
        batch: "InstanceWorkBatch",
        identities: Sequence[str],
    ) -> Dict[str, ParallelAnalysisResult]:
        """Analyze exactly the claimed instances into the open batch ledger.

        A real window/cancel that reaches the analyzer ends the batch with a
        ``CancellationError`` instead of recording a verdict for an instance
        that was never analyzed: the caller keeps that work item unresolved.
        """

        wanted = {str(value) for value in identities if str(value)}
        selected = [
            (entry, scope)
            for entry, scope in batch.scoped_entries
            if scope is not None and scope.identity in wanted
        ]
        scheduler = self._scheduler
        if scheduler is None:
            raise RuntimeError("no open instance batch scheduler")
        futures = {
            scheduler.submit(
                ENTRY_ROLE,
                self._analyze_single_entry,
                entry,
                instance_scope=scope,
                skip_candidate_discovery=bool(self._fast_static_scan_state.get("activated", False)),
                priority=self._entry_scheduling_score(entry),
            ): (entry, scope)
            for entry, scope in selected
        }
        cancelled = False
        try:
            for future in concurrent.futures.as_completed(
                futures, timeout=self._cancellation_token.remaining_seconds()
            ):
                entry, scope = futures[future]
                key = self._scoped_result_key(entry, scope)
                try:
                    result = future.result()
                except concurrent.futures.CancelledError:
                    logger.warning("instance analysis cancelled: %s", scope.identity)
                    cancelled = True
                    continue
                except Exception as exc:  # one instance failure stays local
                    if self._cancellation_token.is_cancelled():
                        # The token stopped this instance; it is not a verdict.
                        cancelled = True
                        continue
                    logger.error("instance analysis error for %s: %s", scope.identity, exc)
                    result = ParallelAnalysisResult(
                        function_name=entry.function_name,
                        verdict="error",
                        error=str(exc),
                        diff_focus=entry.diff_focus,
                    )
                # A concurrent recovery swaps both dictionaries under this
                # lock. Never keep a reference across the wait for a worker.
                with batch.admission_lock:
                    batch.results[key] = result
                    self._restored_result_costs.pop(key, None)
        except concurrent.futures.TimeoutError:
            cancelled = True
        with batch.admission_lock:
            results = dict(batch.results)
            self._last_instance_results = results
        if cancelled or self._cancellation_token.is_cancelled():
            raise CancellationError(self._cancellation_token.reason or "cancelled")
        return dict(results)

    def validate_instance_batch(self, batch: "InstanceWorkBatch") -> None:
        """Run the scan-level validation queue once over the frozen ledger."""
        with batch.admission_lock:
            self.require_current_instance_inputs()
            if batch.validation_state == "DONE":
                return
            if batch.validation_state != "NOT_STARTED":
                raise ValueError("instance_validation_generation_not_restartable")
            batch.validation_state = "RUNNING"
            try:
                self._run_scan_validation_queue()
                self.require_current_instance_inputs()
                if self._global_validation_state.get("validation_queue_drained") is not True:
                    raise ValueError("instance_validation_queue_not_drained")
                validation_run = getattr(self, "validation_run", None)
                if validation_run is not None:
                    self._cancellation_token.raise_if_cancelled()
                    work_token = current_cancellation_token()
                    if work_token is not None:
                        work_token.raise_if_cancelled()
                    validation_run.finish(drained=True)
            except BaseException:
                batch.validation_state = "ABORTED"
                validation_run = getattr(self, "validation_run", None)
                if validation_run is not None:
                    try:
                        validation_run.finish(drained=False)
                    except Exception:
                        logger.exception("Could not mark this validation attempt interrupted")
                raise
            batch.validation_state = "DONE"

    def export_instance_result(
        self,
        batch: "InstanceWorkBatch",
        *,
        identity: str,
        recovery: "RecoveryIdentity",
        producer_run_id: str,
    ) -> "InstanceResultPayload | RecoveryMiss":
        """Freeze complete neutral collection data; this never mints a receipt."""
        from dataclasses import asdict
        from .candidates import PENDING_WIRE_ADAPTER_VERSION
        from .jobs.instance_results import (
            AnalysisCompletion,
            FrozenJSON,
            InstanceKey,
            InstanceResultPayload,
            RecoveryMiss,
        )
        from .instance_semantics_context import canonical_bytes

        instance = next((item for item in batch.instances if item.identity == identity), None)
        if instance is None:
            raise ValueError("instance_export_not_in_current_plan")
        key = InstanceKey(
            instance.identity, instance.build_context_id, instance.usr, instance.source
        )
        try:
            with batch.admission_lock, self._candidate_ledger._lock:
                if batch.analyzer is not self or batch.validation_state != "NOT_STARTED":
                    raise ValueError("instance_export_generation_not_open")
                context = self._instance_semantics_context
                if context is None or recovery.semantics_digest != context.manifest_digest():
                    raise ValueError("instance_export_semantics_manifest_mismatch")
                entry, scope = next(
                    (entry, scope)
                    for entry, scope in batch.scoped_entries
                    if scope is not None and scope.identity == identity
                )
                assert scope is not None
                self.require_current_instance_scope(scope)
                snapshot = context.snapshot(scope)
                result = batch.results.get(self._scoped_result_key(entry, scope))
                if result is None or result.error or result.verdict == "error":
                    raise ValueError("instance_collection_result_missing_or_error")
                collection = result.instance_collection
                if (
                    not isinstance(collection, dict)
                    or collection.get("schema") != "zscope.instance-collection-closure.v1"
                    or collection.get("supported") is not True
                    or collection.get("collection_closed") is not True
                    or collection.get("input_current") is not True
                    or collection.get("active_stage_errors") != []
                    or collection.get("semantics_digest") != snapshot.digest
                    or collection.get("entry_identity")
                    != entry.identity_key(self.base_config.project.project_root)
                    or collection.get("scope") != scope.to_payload()
                    or result.instance_identity != identity
                    or result.build_context_id != scope.build_context_id
                    or result.usr != scope.usr
                ):
                    raise ValueError("instance_actual_collection_not_closed")
                pending = self._candidate_ledger.pending_instance_snapshot(
                    instance=key, entry_instances=self._instance_entry_owners
                )
                manifest = json.loads(pending.manifest_json)
                # The codec's manifest counts distinct obligation UIDs across
                # records; the locked full manifest separately retains role,
                # build/cluster membership and every occurrence path row.
                completion = AnalysisCompletion(
                    schema="zscope.instance-analysis-completion.v1",
                    state="complete",
                    collection_closed=True,
                    input_current=True,
                    expected_record_count=manifest["record_count"],
                    expected_obligation_count=len(
                        {record.obligation_uid for record in pending.records}
                    ),
                    expected_occurrence_count=manifest["occurrence_count"],
                    active_stage_errors=(),
                )
                gaps = deepcopy((result.instance_scope_report or {}).get("identity_gaps") or [])
                if not isinstance(gaps, list) or any(
                    not isinstance(gap, dict) or not str(gap.get("reason") or "") for gap in gaps
                ):
                    raise ValueError("instance_export_invalid_scope_diagnostics")
                if any(gap.get("severity") == "identity" for gap in gaps):
                    raise ValueError("instance_export_identity_gap_not_reusable")
                gap_strings = [canonical_bytes(gap).decode("utf-8") for gap in gaps]
                gap_strings.extend(
                    canonical_bytes(
                        {"channel": name, "reason": reason, "disposition": "excluded"}
                    ).decode("utf-8")
                    for name, reason in sorted(collection.get("excluded_subchannels", {}).items())
                )
                outcome = {
                    "schema": "zscope.instance-neutral-outcome.v1",
                    "wire_adapter": PENDING_WIRE_ADAPTER_VERSION,
                    "entry_identity": collection["entry_identity"],
                    "result": asdict(result),
                    "manifest": manifest,
                    "record_diagnostics": json.loads(pending.diagnostics_json),
                    "diagnostic_gaps": gap_strings,
                }
                raw = FrozenJSON(canonical_bytes(outcome))
                self.require_current_instance_scope(scope)
                return InstanceResultPayload(
                    schema="zscope.instance-result.v1",
                    producer_run_id=producer_run_id,
                    identity=recovery,
                    instance=key,
                    instance_semantics_digest=snapshot.digest,
                    completion=completion,
                    outcome_json=raw,
                    records=pending.records,
                )
        except (ValueError, TypeError, KeyError, StopIteration) as exc:
            return RecoveryMiss(instance=key, reason=str(exc) or type(exc).__name__)

    def require_instance_collection_closed(
        self, batch: "InstanceWorkBatch", *, identity: str
    ) -> None:
        """An executed verdict alone cannot settle an analysis work item."""
        with batch.admission_lock:
            if batch.analyzer is not self or batch.validation_state != "NOT_STARTED":
                raise ValueError("instance_collection_generation_not_open")
            entry, scope = next(
                (entry, scope)
                for entry, scope in batch.scoped_entries
                if scope is not None and scope.identity == identity
            )
            assert scope is not None
            self.require_current_instance_scope(scope)
            snapshot = self._frozen_instance_semantic_snapshot(scope)
            result = batch.results.get(self._scoped_result_key(entry, scope))
            tracker = result.instance_collection if result is not None else None
            if (
                result is None
                or result.error
                or result.verdict == "error"
                or result.instance_identity != scope.identity
                or result.usr != scope.usr
                or result.build_context_id != scope.build_context_id
                or not isinstance(tracker, dict)
                or tracker.get("supported") is not True
                or tracker.get("collection_closed") is not True
                or tracker.get("input_current") is not True
                or tracker.get("active_stage_errors") != []
                or tracker.get("semantics_digest") != snapshot.digest
                or tracker.get("scope") != scope.to_payload()
                or tracker.get("entry_identity")
                != entry.identity_key(self.base_config.project.project_root)
            ):
                raise ValueError("instance_actual_collection_not_closed")

    def restore_instance_result(
        self, batch: "InstanceWorkBatch", *, admitted: "RecoveryAccepted"
    ) -> None:
        """Stage the complete ledger/result projection and commit once under locks."""
        from dataclasses import asdict, fields
        from .candidates import (
            PENDING_MANIFEST_SCHEMA,
            PENDING_WIRE_ADAPTER_VERSION,
            _pending_bytes,
            _pending_merge_key,
        )
        from .jobs.instance_results import (
            ExpectedInstance,
            InstanceKey,
            RecoveryAccepted,
            verify_instance_result,
        )

        with batch.admission_lock, self._candidate_ledger._lock:
            if batch.analyzer is not self or batch.validation_state != "NOT_STARTED":
                raise ValueError("instance_restore_generation_not_open")
            context = self._instance_semantics_context
            if context is None:
                raise ValueError("instance_restore_semantics_missing")
            allowed = {
                item.identity: InstanceKey(
                    item.identity, item.build_context_id, item.usr, item.source
                )
                for item in batch.instances
            }
            payload = admitted.payload
            if allowed.get(payload.instance.identity) != payload.instance:
                raise ValueError("instance_restore_not_in_current_plan")
            scope = context.scopes[payload.instance.identity]
            self.require_current_instance_scope(scope)
            snapshot = context.snapshot(scope)
            if payload.identity.semantics_digest != context.manifest_digest():
                raise ValueError("instance_restore_semantics_manifest_mismatch")
            verified = verify_instance_result(
                admitted.receipt,
                expected=payload.identity,
                instance=ExpectedInstance(payload.instance, snapshot.digest),
            )
            if not isinstance(verified, RecoveryAccepted) or verified.payload != payload:
                raise ValueError("instance_restore_bytes_no_longer_match")
            outcome = json.loads(payload.outcome_json)
            if not isinstance(outcome, dict) or set(outcome) != {
                "schema",
                "wire_adapter",
                "entry_identity",
                "result",
                "manifest",
                "record_diagnostics",
                "diagnostic_gaps",
            }:
                raise ValueError("instance_restore_outcome_schema_mismatch")
            if (
                outcome["schema"] != "zscope.instance-neutral-outcome.v1"
                or outcome["wire_adapter"] != PENDING_WIRE_ADAPTER_VERSION
            ):
                raise ValueError("instance_restore_outcome_version_mismatch")
            entry, _ = next(
                (entry, own_scope)
                for entry, own_scope in batch.scoped_entries
                if own_scope is not None and own_scope.identity == scope.identity
            )
            alias = entry.identity_key(self.base_config.project.project_root)
            if outcome["entry_identity"] != alias:
                raise ValueError("instance_restore_current_entry_identity_mismatch")
            rows = outcome["record_diagnostics"]
            if not isinstance(rows, list):
                raise ValueError("instance_restore_diagnostics_missing")
            diagnostics: Dict[tuple[str, ...], int] = {}
            for row in rows:
                if not isinstance(row, dict) or set(row) != {"record_key", "duplicate_count"}:
                    raise ValueError("instance_restore_diagnostics_invalid")
                coordinates = row["record_key"]
                count = row["duplicate_count"]
                if (
                    not isinstance(coordinates, list)
                    or len(coordinates) != 6
                    or any(type(value) is not str for value in coordinates)
                    or type(count) is not int
                    or count < 0
                ):
                    raise ValueError("instance_restore_diagnostics_invalid")
                merged = tuple(coordinates)
                if merged in diagnostics:
                    raise ValueError("instance_restore_diagnostics_duplicate")
                diagnostics[merged] = count
            # Recreate the full logical records using only versioned derived
            # aliases and neutral constants; no old decisions are restored.
            projections: List[Dict[str, Any]] = []
            members: List[Dict[str, Any]] = []
            for pending in payload.records:
                wire = json.loads(pending.record_json)
                record_key = _pending_merge_key(wire)
                if record_key not in diagnostics:
                    raise ValueError("instance_restore_diagnostics_missing_member")
                record = self._candidate_ledger._pending_record_from_projection(
                    pending, duplicate_count=diagnostics[record_key]
                )
                projection = record.to_dict(include_context=True)
                projection["terminal_issue"] = {}
                projections.append(projection)
                members.append(
                    {
                        name: projection[name]
                        for name in (
                            "build_context_id",
                            "candidate_uid",
                            "obligation_uid",
                            "validation_cluster_uid",
                            "evidence_hash",
                            "context_signature",
                            "record_role",
                            "occurrence_uids",
                            "occurrences",
                            "duplicate_count",
                        )
                    }
                    | {"owner_instances": [asdict(owner) for owner in pending.owner_instances]}
                )
            manifest = {
                "schema": PENDING_MANIFEST_SCHEMA,
                "wire_adapter": PENDING_WIRE_ADAPTER_VERSION,
                "instance": asdict(payload.instance),
                "record_count": len(payload.records),
                "obligation_count": sum(
                    record.record_role == "validation_obligation" for record in payload.records
                ),
                "occurrence_count": sum(len(row["occurrence_uids"]) for row in projections),
                "occurrence_row_count": sum(len(row["occurrences"]) for row in projections),
                "members": members,
                "membership_sha256": hashlib.sha256(_pending_bytes(members)).hexdigest(),
                "records_sha256": hashlib.sha256(_pending_bytes(projections)).hexdigest(),
                "diagnostics_sha256": hashlib.sha256(_pending_bytes(rows)).hexdigest(),
            }
            if _pending_bytes(outcome["manifest"]) != _pending_bytes(manifest):
                raise ValueError("instance_restore_full_manifest_mismatch")
            raw_result = outcome["result"]
            if not isinstance(raw_result, dict) or set(raw_result) != {
                item.name for item in fields(ParallelAnalysisResult)
            }:
                raise ValueError("instance_restore_result_projection_incomplete")
            restored = ParallelAnalysisResult(**deepcopy(raw_result))
            if (
                restored.instance_identity != scope.identity
                or restored.build_context_id != scope.build_context_id
                or restored.usr != scope.usr
                or restored.entry_identity != alias
                or restored.error
                or restored.verdict == "error"
            ):
                raise ValueError("instance_restore_result_identity_mismatch")
            result_key = self._scoped_result_key(entry, scope)
            if result_key in batch.results and batch.results[result_key] != restored:
                raise ValueError("instance_restore_result_conflict")
            staged = self._candidate_ledger._stage_pending_instance_records(
                records=payload.records,
                allowed_instances=allowed,
                diagnostics=diagnostics,
                entry_instances=self._instance_entry_owners,
            )
            staged_results = dict(batch.results)
            staged_results[result_key] = restored
            staged_costs = dict(self._restored_result_costs)
            staged_costs[result_key] = (
                restored,
                {
                    "accounting_scope": "historical_producer_work",
                    "entry_key": result_key,
                    "entry_identity": alias,
                    "instance_identity": scope.identity,
                    "build_context_id": scope.build_context_id,
                    "usr": scope.usr,
                    "source": payload.instance.source,
                    "producer_job_id": admitted.receipt.identity.job_id,
                    "producer_run_id": admitted.receipt.producer_run_id,
                    "producer_attempt_no": admitted.receipt.producer_attempt_no,
                    "event_seq": admitted.receipt.event_seq,
                    "artifact_path": str(admitted.receipt.artifact_path),
                    "content_sha256": admitted.receipt.content_sha256,
                    "metrics": self._result_cost_metrics(restored),
                    "entry_budget": {
                        "seconds": restored.entry_budget_seconds,
                        "exceeded": restored.entry_budget_exceeded,
                        "overrun_seconds": restored.entry_budget_overrun_seconds,
                        "exhaustion_policy": restored.budget_exhaustion_policy,
                    },
                    "validation_performance": deepcopy(
                        restored.metadata.get("validation_performance", {})
                    ),
                },
            )
            self.require_current_instance_scope(scope)
            # Commit ledger, results and accounting without fallible work in between.
            self._candidate_ledger._records = staged
            batch.results = staged_results
            self._restored_result_costs = staged_costs

    def finish_instance_batch(self, batch: "InstanceWorkBatch") -> InstanceAnalysisReport:
        """Project outcomes and release the batch lifetime."""

        try:
            snapshot = self._candidate_ledger.lifecycle_snapshot()
            plan_gaps = [
                gap.to_payload() if hasattr(gap, "to_payload") else dict(gap)
                for gap in (getattr(batch.plan, "gaps", []) or [])
            ]
            outcomes: List[InstanceAnalysisOutcome] = []
            instances_by_id = {item.identity: item for item in batch.instances}
            ordered_results: dict[str, ParallelAnalysisResult] = {}
            for entry, scope in batch.scoped_entries:
                if scope is None:
                    continue
                key = self._scoped_result_key(entry, scope)
                if key in batch.results:
                    ordered_results[key] = batch.results[key]
                outcomes.append(
                    self._instance_outcome(
                        instances_by_id[scope.identity], entry, scope, batch.results, snapshot
                    )
                )
            # Worker completion order must not change report iteration order.
            ordered_results.update(batch.results)
            self._last_instance_results = ordered_results
            return InstanceAnalysisReport(
                status="analyzed",
                outcomes=outcomes,
                planned_instances=len(batch.instances),
                plan_gaps=plan_gaps + getattr(self, "_entry_hydration_gaps", []),
            )
        finally:
            self._release_batch_lifetime()

    def abandon_instance_batch(self, batch: "InstanceWorkBatch") -> None:
        """Release an open batch that stopped before its checkpoint.

        A window/cancel never projects a completion, but the batch still owns
        the scan scheduler and the analyzer's active-batch lifetime; releasing
        it here is what lets ``close()`` actually tear the run down.  Safe to
        call after :meth:`finish_instance_batch` (idempotent).
        """

        del batch
        self._release_batch_lifetime()

    def _release_batch_lifetime(self) -> None:
        condition = self._lifecycle_condition()
        scheduler = self._scheduler
        if scheduler is None and getattr(self, "_active_batch_thread", None) is None:
            return
        self._scheduler = None
        if scheduler is not None:
            try:
                scheduler.shutdown(wait=True, cancel_futures=True)
            except Exception:
                pass
        with condition:
            self._active_batch_thread = None
            condition.notify_all()
            close_requested = getattr(self, "_closed", False)
        if close_requested:
            self.close()

    @staticmethod
    def _symbol_leaf(usr: str) -> str:
        text = str(usr or "")
        if "@" in text:
            text = text.rsplit("@", 1)[-1]
        text = text.split("#", 1)[0]
        return text or str(usr or "")

    def _instance_entry(self, instance: Any) -> FunctionEntry:
        names = [
            str(name)
            for name in (getattr(instance, "function_names", ()) or ())
            if str(name).strip()
        ]
        name = names[0] if names else self._symbol_leaf(str(getattr(instance, "usr", "") or ""))
        source = str(
            getattr(instance, "source", "") or getattr(instance, "definition_file", "") or ""
        )
        planned = getattr(instance, "planned_entry", None)
        if isinstance(planned, FunctionEntry):
            return replace(planned, function_name=name, file_path=source or planned.file_path)
        return FunctionEntry(name, file_path=source or None)

    def _instance_outcome(
        self,
        instance: Any,
        entry: FunctionEntry,
        scope: InstanceScope,
        results: Dict[str, ParallelAnalysisResult],
        snapshot: Dict[str, Any],
    ) -> InstanceAnalysisOutcome:
        result = results.get(self._scoped_result_key(entry, scope))
        scope_gaps: List[Dict[str, Any]] = []
        blocked: List[str] = []
        semantics = ""
        fact_queries = 0
        context_status = ""
        status = "analyzed"
        verdict = ""
        error = ""
        duration = 0.0
        if result is None:
            status = "gap"
            error = GAP_INSTANCE_NOT_ANALYZED
            scope_gaps.append(
                {
                    "reason": GAP_INSTANCE_NOT_ANALYZED,
                    "detail": "no analysis result returned for the scheduled instance",
                    "build_context_id": scope.build_context_id,
                    "severity": "identity",
                }
            )
        else:
            verdict = str(result.verdict or "")
            error = str(result.error or "")
            duration = float(result.duration_seconds or 0.0)
            if verdict == "error" and error:
                status = "error"
            report = result.instance_scope_report or {}
            scope_gaps = [dict(item) for item in (report.get("identity_gaps") or [])]
            blocked = sorted(str(name) for name in (report.get("blocked_consumers") or []))
            context_status = str(report.get("context_status") or "")
            fact_queries = len(report.get("fact_queries") or [])
            semantics = str(result.metadata.get("instance_semantics") or "")
        candidates = self._candidates_for_instance(snapshot, entry, scope)
        return InstanceAnalysisOutcome(
            identity=scope.identity,
            build_context_id=scope.build_context_id,
            usr=scope.usr,
            source=str(getattr(instance, "source", "") or ""),
            function_name=entry.function_name,
            status=status,
            verdict=verdict,
            entry_identity=entry.identity_key(self.base_config.project.project_root),
            issues=candidates,
            candidate_build_context_ids=sorted(
                {str(item.get("build_context_id") or "") for item in candidates}
            ),
            scope_gaps=scope_gaps,
            blocked_consumers=blocked,
            context_status=context_status,
            semantics=semantics,
            fact_queries=fact_queries,
            duration_seconds=duration,
            error=error,
        )

    def _candidates_for_instance(
        self,
        snapshot: Dict[str, Any],
        entry: FunctionEntry,
        scope: InstanceScope,
    ) -> List[Dict[str, Any]]:
        entry_identity = entry.identity_key(self.base_config.project.project_root)
        candidates: List[Dict[str, Any]] = []
        for outcome in snapshot.get("outcomes") or []:
            if not isinstance(outcome, dict):
                continue
            issue = outcome.get("issue") or {}
            if str(issue.get("build_context_id") or "") != scope.build_context_id:
                continue
            entries = {str(value) for value in (outcome.get("entries") or []) if str(value)}
            if entry_identity and entries and entry_identity not in entries:
                continue
            candidates.append(
                {
                    "candidate_uid": str(issue.get("candidate_uid") or ""),
                    "validation_cluster_uid": str(issue.get("validation_cluster_uid") or ""),
                    "rule_id": str(issue.get("rule_id") or issue.get("rule") or ""),
                    "defect_class": str(issue.get("defect_class") or ""),
                    "build_context_id": str(issue.get("build_context_id") or ""),
                    "location": str(issue.get("location") or ""),
                    "candidate_disposition": str(issue.get("candidate_disposition") or ""),
                }
            )
        candidates.sort(key=lambda item: (item["validation_cluster_uid"], item["candidate_uid"]))
        return candidates

    @staticmethod
    def _instance_scope_metadata(
        instance_scope: Optional[InstanceScope],
        scoped_index: Any,
    ) -> Dict[str, Any]:
        if instance_scope is None:
            return {}
        metadata: Dict[str, Any] = {
            "build_context_id": instance_scope.build_context_id,
            "usr": instance_scope.usr,
            "instance_identity": instance_scope.identity,
            # Declared: instance analysis runs with the generator's standard
            # roots only; the project-wide model is not instance authorization.
            "instance_semantics": "defaults_only",
        }
        getter = getattr(scoped_index, "scope_report", None)
        if callable(getter):
            value = getter()
            if isinstance(value, dict):
                metadata["instance_scope_report"] = value
        return metadata

    def _analyze_function_entries(
        self,
        entries: List[FunctionEntry],
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
        scoped_entries: Optional[List[Tuple[FunctionEntry, Optional[InstanceScope]]]] = None,
    ) -> Dict[str, ParallelAnalysisResult]:
        """
        Analyze multiple function entries with custom prompts.

        Args:
            entries: List of FunctionEntry objects with function names and custom prompts
            progress_callback: Optional callback(completed, total, func_name) for progress
            scoped_entries: Optional exact ``(entry, instance_scope)`` pairs.  When
                provided, entries are never re-materialized from the navigation
                projection and each entry is analyzed with its own build context.

        Returns:
            Dict mapping function key to analysis result
        """
        self._begin_llm_usage_batch()
        if scoped_entries is None:
            entries = self._materialize_entry_identities(entries)
            scoped_entries = [(entry, None) for entry in entries]
        else:
            entries = [entry for entry, _scope in scoped_entries]
        self._last_materialized_entries = list(entries)
        self._restored_result_costs = {}
        results = {}
        total = len(scoped_entries)
        completed = 0
        batch_started = time.monotonic()
        scan_budget_seconds = getattr(
            self.base_config.analysis,
            "scan_deadline_seconds",
            None,
        )
        budget_exhaustion_policy = "observe"
        self._interrupted = False
        self._deadline_exceeded = False
        self._cancellation_token = CancellationToken(
            parent=self._parent_cancellation_token,
            timeout_seconds=None,
        )
        self._candidate_ledger = CandidateLedger(
            project_id=str(
                getattr(self.base_config.project, "project_id", "")
                or self.base_config.project.project_root.name
            ),
            project_root=str(self.base_config.project.project_root),
            revision=Analyzer._git_commit_sha(self.base_config.project.project_root),
        )
        self._decision_fact_cache = DecisionFactGraphCache()
        self._global_validation_state = {}
        self._global_validation_duration_seconds = 0.0
        self._project_fact_pass_state = {}
        self._hierarchical_discovery_done = False
        self._hierarchical_static_inputs = None
        self._hierarchical_supplements = {}
        self._hierarchical_discovery_result = {}
        self._fast_static_scan_state = {
            "schema": "zscope.fast-static-scan.v1",
            "enabled": False,
            "status": "not_run",
        }
        self._active_discovery_state = {
            "enabled": False,
            "profile": resolve_scan_depth(self.base_config),
            "status": "not_run",
        }
        self._cancellation_token.raise_if_cancelled()
        scheduler = ScanScheduler(
            entry_workers=self.max_workers,
            validator_workers=self.base_config.concurrency.validator_workers,
            investigator_workers=self.base_config.concurrency.investigator_workers,
        )
        self._scheduler = scheduler

        logger.info(
            f"Starting parallel analysis of {total} function entries with {self.max_workers} workers"
        )
        instance_scoped = any(scope is not None for _entry, scope in scoped_entries)
        self._batch_instance_scoped = instance_scoped
        self._instance_scopes_by_build = {}
        self.release_validation_scratch()
        for _entry, scope in scoped_entries:
            if scope is None:
                continue
            self._instance_scopes_by_build.setdefault(scope.build_context_id, []).append(scope)
        try:
            if total:
                if instance_scoped:
                    # Instance-scoped execution never runs the project-wide
                    # semantic model, deterministic fact pass or active
                    # discovery over the unwrapped index.  Those are stopped
                    # here and stay declared gaps; only the scoped entry
                    # analysis and the shared validation chain run.
                    self._shared_local_pattern_semantics = None
                    self._shared_semantic_overlay = None
                    self._last_global_model_stats = None
                    self._global_modeling_succeeded = False
                    self._project_fact_pass_state = {
                        "enabled": False,
                        "status": "skipped",
                        "reason": "instance_scope_isolated",
                    }
                    self._active_discovery_state = {
                        "enabled": False,
                        "profile": resolve_scan_depth(self.base_config),
                        "status": "skipped",
                        "reason": "instance_scope_isolated",
                    }
                    if self._uses_scoped_fast_static_pass():
                        self._run_scoped_fast_static_pass(scoped_entries)
                        log_validation_memory(self, "fast_static_end")
                elif self.base_config.project.language != "java":
                    if self.semantic_result is None:
                        self._global_modeling_succeeded = self._run_global_modeling(entries)
                    if self.semantic_result is not None:
                        self._shared_local_pattern_semantics = self.semantic_result.local_semantics
                        self._shared_semantic_overlay = self.semantic_result.overlay
                        self._last_global_model_stats = self.semantic_result.stats.to_dict()
                if not instance_scoped:
                    semantics_started = time.time()
                    logger.info("[entry-worker] shared-semantics start entries=%d", total)
                    self._prepare_shared_semantics()
                    logger.info(
                        "[entry-worker] shared-semantics end entries=%d duration=%.2fs",
                        total,
                        time.time() - semantics_started,
                    )
                    self._run_project_deterministic_fact_pass(entries)
        except Exception:
            scheduler.shutdown(wait=True, cancel_futures=True)
            self._scheduler = None
            raise

        scheduled_entries = self._prioritize_scoped_entries(scoped_entries)
        try:
            # Submit all analysis tasks
            future_to_entry = {
                scheduler.submit(
                    ENTRY_ROLE,
                    self._analyze_single_entry,
                    entry,
                    instance_scope=scope,
                    skip_candidate_discovery=bool(
                        self._fast_static_scan_state.get("activated", False)
                    ),
                    priority=self._entry_scheduling_score(entry),
                ): (entry, scope)
                for entry, scope in scheduled_entries
            }

            # Collect results as they complete
            try:
                for future in concurrent.futures.as_completed(
                    future_to_entry,
                    timeout=self._cancellation_token.remaining_seconds(),
                ):
                    entry, scope = future_to_entry[future]
                    completed += 1

                    try:
                        result = future.result()
                        results[self._scoped_result_key(entry, scope)] = result
                        logger.info(
                            f"[{completed}/{total}] {entry.function_name}: {result.verdict} ({len(result.issues)} issues, ctx ≈ {result.context_tokens:,} tokens)"
                        )
                    except concurrent.futures.CancelledError:
                        logger.warning(
                            f"[{completed}/{total}] {entry.function_name}: Cancelled due to interrupt"
                        )
                    except Exception as e:
                        logger.error(f"[{completed}/{total}] {entry.function_name}: ERROR - {e}")
                        results[self._scoped_result_key(entry, scope)] = ParallelAnalysisResult(
                            function_name=entry.function_name,
                            verdict="error",
                            error=str(e),
                            diff_focus=entry.diff_focus,
                        )

                    if progress_callback:
                        progress_callback(completed, total, entry.function_name)

            except KeyboardInterrupt:
                self._interrupted = True
                self._cancellation_token.cancel("scan_interrupted")
                logger.warning(
                    "\n[!] Scan interrupted by user (Ctrl+C). Cancelling queued work "
                    "and returning completed results. Running Python worker threads "
                    "cannot be force-killed safely."
                )

                # cancel_futures only affects queued work; already-running threads may
                # continue until the CLI takes the interrupted fast-exit path.
                scheduler.shutdown(wait=False, cancel_futures=True)

                logger.info(f"Returning {len(results)} completed results out of {total} total.")
                return results
            except concurrent.futures.TimeoutError:
                self._deadline_exceeded = True
                self._cancellation_token.cancel("scan_deadline_exceeded")
                logger.error(
                    "Scan deadline exceeded after %.2fs; cancelling queued entry work.",
                    time.monotonic() - batch_started,
                )
                for future, (entry, scope) in future_to_entry.items():
                    entry_key = self._scoped_result_key(entry, scope)
                    if entry_key in results or future.done():
                        continue
                    future.cancel()
                    results[entry_key] = ParallelAnalysisResult(
                        function_name=entry.function_name,
                        verdict="error",
                        error="scan_deadline_exceeded",
                        diff_focus=entry.diff_focus,
                        metadata={"cancellation_reason": "scan_deadline_exceeded"},
                    )
                scheduler.shutdown(wait=False, cancel_futures=True)
                return results

            depth = resolve_scan_depth(self.base_config)
            discovery_mode = rollout_active_discovery_mode(self.base_config)
            if instance_scoped:
                self._active_discovery_state = {
                    "enabled": False,
                    "profile": depth,
                    "status": "skipped",
                    "reason": "instance_scope_isolated",
                    "llm_semantic_model_calls": 0,
                    "llm_discovery_call_count": 0,
                }
            elif depth == "fast" or discovery_mode == "disabled":
                self._active_discovery_state = {
                    "enabled": False,
                    "profile": depth,
                    "status": "disabled_by_profile" if depth == "fast" else "disabled_by_rollout",
                    "visibility_mode": discovery_mode,
                    "rollout": rollout_runtime_policy(self.base_config),
                    "llm_semantic_model_calls": 0,
                    "llm_discovery_call_count": 0,
                }
            else:
                self._active_discovery_state = {
                    "enabled": False,
                    "profile": depth,
                    "status": "unavailable",
                    "reason": "hierarchical_discovery_requires_exact_static_inventory",
                }

            if not instance_scoped:
                self._register_snapshot_shadow_candidates()
            if self._uses_scan_validation_queue():
                self._run_scan_validation_queue()

        finally:
            self._last_batch_wall_seconds = time.monotonic() - batch_started
            self._last_scan_budget_metadata = self._scan_budget_metadata(
                duration_seconds=self._last_batch_wall_seconds,
                budget_seconds=scan_budget_seconds,
                policy=budget_exhaustion_policy,
            )
            if self._last_scan_budget_metadata["scan_budget_exceeded"]:
                logger.warning(
                    "Scan budget exceeded: budget=%.2fs overrun=%.2fs " "policy=%s outcome=%s",
                    float(str(scan_budget_seconds)),
                    self._last_scan_budget_metadata["scan_budget_overrun_seconds"],
                    budget_exhaustion_policy,
                    ("completed"),
                )
            # Under normal successful execution, properly wait and clean up resources
            if scheduler and not (
                getattr(self, "_interrupted", False) or getattr(self, "_deadline_exceeded", False)
            ):
                try:
                    scheduler.shutdown(wait=True)
                except Exception:
                    pass

        return results

    def _register_snapshot_shadow_candidates(self) -> None:
        """Keep modeling observations outside candidate-blind discovery inputs."""
        mode = getattr(self.base_config.analysis, "semantic_snapshot_candidate_mode", "off")
        if mode != "shadow":
            return
        result = getattr(self, "semantic_result", None)
        if result is None:
            return
        self._cancellation_token.raise_if_cancelled()
        from .snapshot_candidates import register_conditional_snapshot_candidates

        registrar = CandidateRegistrar(
            self._candidate_ledger,
            project_id=str(getattr(self.base_config.project, "project_id", "") or ""),
            project_root=str(self.base_config.project.project_root),
            revision=str(self._candidate_ledger.revision or ""),
            run_id=self.run_id,
            decision_fact_cache=getattr(self, "_decision_fact_cache", None),
        )
        register_conditional_snapshot_candidates(
            result, registrar, mode=mode, project_root=self.base_config.project.project_root
        )

    def _uses_scan_validation_queue(self) -> bool:
        # A few embedding and compatibility callers construct this facade with
        # ``object.__new__`` to exercise report projection only.  Those paths
        # have no configuration or batch lifecycle, so retain the pre-v3
        # per-entry behavior instead of assuming scan-level validation.
        return True

    @staticmethod
    def _fast_validation_rank_key(issue: Mapping[str, Any]) -> Tuple[Any, ...]:
        """Deterministic evidence-only ordering for fast Validator admission.

        This is a scheduling policy, never a finding verdict.  It only uses
        facts already present in the candidate envelope and therefore cannot
        see benchmark truth.  Exact sinks and structural graph findings lead;
        broad audit observations trail.  Confidence merely breaks ties inside
        those evidence classes.
        """

        pack = issue.get("evidence_pack")
        evidence = pack if isinstance(pack, Mapping) else {}
        priority_group = str(
            issue.get("candidate_priority_group") or evidence.get("candidate_priority_group") or ""
        )
        group_order = {
            "exact_sink": 0,
            "graph_structural": 1,
            "semantic_suspicious_point": 2,
            "generic_audit": 4,
        }.get(priority_group, 3)
        source = str(issue.get("candidate_source") or evidence.get("candidate_source") or "")
        source_order = {
            "clang_native_fact": 0,
            "svf_value_flow": 0,
            "saber_bug": 0,
            "clang_ast_cfg": 1,
            "clang_ast_matcher": 1,
            "graph": 2,
            "cpp_graph": 2,
            "regex": 3,
        }.get(source, 4)
        path = evidence.get("path")
        path_complete = bool(isinstance(path, Mapping) and path.get("complete_in_function") is True)
        validation_class = str(
            issue.get("validation_budget_class") or evidence.get("validation_budget_class") or ""
        )
        budget_penalty = 1 if validation_class in {"generic", "generic_soft_overrun"} else 0
        impact = str(issue.get("impact_level") or "").lower()
        impact_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(impact, 2)
        try:
            confidence = float(
                issue.get("rule_confidence")
                or evidence.get("rule_confidence")
                or issue.get("confidence")
                or 0.0
            )
        except (TypeError, ValueError):
            confidence = 0.0
        return (
            group_order,
            budget_penalty,
            source_order,
            0 if path_complete else 1,
            impact_order,
            -confidence,
            str(issue.get("candidate_uid") or issue.get("candidate_id") or issue.get("id") or ""),
        )

    def _partition_fast_validation_queue(
        self,
        pending: Sequence[Dict[str, Any]],
        *,
        max_groups: Optional[int] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
        """Admit every canonical decision-ready obligation exactly once.

        ``max_groups`` remains a source-compatible argument for third-party
        callers during this schema revision, but is intentionally ignored.
        A code-size or category budget must never become a validation coverage
        boundary in fast.
        """

        ordered = sorted(list(pending), key=self._fast_validation_rank_key)
        del max_groups
        admitted = ordered
        deferred: List[Dict[str, Any]] = []

        for rank, issue in enumerate(admitted, start=1):
            issue["fast_validation_admitted"] = True
            issue["fast_validation_rank"] = rank
            pack = issue.get("evidence_pack")
            if isinstance(pack, dict):
                pack["fast_validation_admitted"] = True
                pack["fast_validation_rank"] = rank

        admitted_classes: Dict[str, int] = {}
        deferred_classes: Dict[str, int] = {}
        for bucket, target in ((admitted, admitted_classes), (deferred, deferred_classes)):
            for issue in bucket:
                key = str(issue.get("defect_class") or issue.get("category") or "unknown")
                target[key] = target.get(key, 0) + 1
        telemetry = {
            "policy": "zscope.fast-validator-decision-ready.v2",
            "eligible": len(ordered),
            "max_groups": None,
            "admitted": len(admitted),
            "decision_ready": len(admitted),
            "deferred_to_needs_review": len(deferred),
            "admitted_by_defect_class": admitted_classes,
            "deferred_by_defect_class": deferred_classes,
        }
        return admitted, deferred, telemetry

    def _run_scan_validation_queue(self) -> None:
        """Validate each frozen v3 obligation once after all entries discover it.

        Entry workers can discover the same local sink through many wrappers.
        The shared ledger has already merged those occurrences by
        ``validation_cluster_uid``.  Validating inside each entry therefore
        spends LLM calls before that merge can have any effect.  This method
        restores the intended lifecycle: discovery -> ledger -> one global
        validation queue -> final report projection.
        """

        instance_scoped = bool(getattr(self, "_batch_instance_scoped", False))
        validation_run = getattr(self, "validation_run", None)
        if instance_scoped:
            log_validation_memory(self, "analyzing_instances_end")
            self.require_current_instance_inputs()
            self._run_hierarchical_discovery()
        # Discovery and optional snapshot observations are complete. Seal the ledger before
        # taking the validation snapshot so no late producer can create an
        # obligation after queue construction has begun.
        self._candidate_ledger.freeze()

        entry_by_identity = {
            entry.identity_key(self.base_config.project.project_root): entry
            for entry in getattr(self, "_last_materialized_entries", [])
        }
        pending: List[Dict[str, Any]] = []
        for record in self._candidate_ledger.records():
            if record.record_role != "validation_obligation" or record.disposition:
                continue
            evidence = deepcopy(
                record.ticket.evidence if isinstance(record.ticket.evidence, dict) else {}
            )
            # ``evidence`` was just deep-copied above; avoid a second full
            # deepcopy of ``candidate_payload``.
            raw_payload = evidence.pop("candidate_payload", None)
            issue = raw_payload if isinstance(raw_payload, dict) else {}
            if not issue:
                # Candidate payloads are persisted with every v3 obligation.
                # Retain a minimally reportable diagnostic rather than
                # silently dropping a malformed legacy producer.
                issue = {
                    "id": record.ticket.id,
                    "category": record.defect_class,
                    "defect_class": record.defect_class,
                    "description": record.ticket.task,
                    "source": record.ticket.origin,
                    "sink": record.ticket.sink,
                }
            issue["evidence_pack"] = evidence
            supplements = getattr(self, "_hierarchical_supplements", {})
            sink = issue.get("sink")
            sink = sink if isinstance(sink, dict) else {}
            build = str(issue.get("build_context_id") or evidence.get("build_context_id") or "")
            usr = str(issue.get("function_usr") or sink.get("usr") or "")
            if not usr:
                exact_scope = str(issue.get("validation_scope_identity") or "")
                for scope in getattr(self, "_instance_scopes_by_build", {}).get(build, []):
                    if scope.identity == exact_scope:
                        usr = scope.usr
                        break
            supplement = supplements.get((build, usr))
            if supplement:
                evidence["hierarchical_supplement"] = deepcopy(supplement)
            issue.setdefault("code_snippet", record.ticket.context_slice)
            canonical_occurrence_uids = sorted(
                {str(uid) for uid in record.occurrence_uids if str(uid)}
            )
            issue.update(
                {
                    "candidate_schema_version": record.schema_version,
                    "candidate_uid": record.candidate_uid,
                    "history_key": record.history_key,
                    "obligation_uid": record.obligation_uid,
                    "decision_context_version": record.decision_context_version,
                    "evidence_hash": record.evidence_hash,
                    "decision_evidence_hash": record.decision_evidence_hash,
                    "validation_cluster_uid": record.validation_cluster_uid,
                    "context_signature": record.context_signature,
                    "occurrence_uid": (
                        canonical_occurrence_uids[0] if canonical_occurrence_uids else ""
                    ),
                    "occurrence_uids": canonical_occurrence_uids,
                    "call_paths": [list(path) for path in record.call_paths],
                    "entry_paths": [list(path) for path in record.call_paths],
                    "entry_identity": (
                        record.occurrences[0].entry_identity
                        if record.occurrences
                        else str(issue.get("entry_identity") or "")
                    ),
                }
            )
            evidence.update(
                {
                    "candidate_uid": record.candidate_uid,
                    "evidence_hash": record.evidence_hash,
                    "decision_evidence_hash": record.decision_evidence_hash,
                    "validation_cluster_uid": record.validation_cluster_uid,
                    "context_signature": record.context_signature,
                }
            )
            entry = entry_by_identity.get(issue["entry_identity"])
            if entry is not None:
                focus = entry.diff_focus or {}
                provenance = entry_root_context(
                    entry.exposure or "", focus, entry.custom_prompt or ""
                )
                provenance["entry_function"] = entry.function_name
                if focus:
                    provenance["diff_focus"] = {
                        "mode": focus.get("mode"),
                        "context_callers": (focus.get("context_callers") or [])[:12],
                        "changed_functions": focus.get("changed_functions") or [],
                    }
                issue.update(provenance)
                evidence.update(provenance)
            pending.append(issue)

        if not pending:
            if validation_run is not None:
                validation_run.start(0, [])
            self._global_validation_state = {
                "pending_new_issues": [],
                "issues": [],
                "observations": [],
                "notes": ["Scan-level validation queue had no open obligations."],
                "validation_queue_drained": True,
                "budget_exhaustion_policy": str(
                    getattr(self.base_config.analysis, "budget_exhaustion_policy", "observe")
                    or "observe"
                ),
            }
            return

        semantic_aliases: List[Dict[str, Any]] = []
        if instance_scoped and len(pending) > 1:
            pending, semantic_aliases = self._coalesce_semantic_equivalent_obligations(pending)
        all_pending = list(pending)
        pending, fast_deferred, fast_admission = self._partition_fast_validation_queue(pending)
        for issue in fast_deferred:
            issue["validation_status"] = "needs_review"
            issue["validation_attempted"] = False
            issue["needs_review_sub_state"] = "fast_precision_budget_deferred"
            issue["fast_validation_admitted"] = False
            issue["fast_validation_policy"] = fast_admission["policy"]
            issue["fast_validation_max_groups"] = fast_admission["max_groups"]
            pack = issue.get("evidence_pack")
            if isinstance(pack, dict):
                pack["fast_validation_admitted"] = False
                pack["fast_validation_policy"] = fast_admission["policy"]
                pack["needs_review_sub_state"] = "fast_precision_budget_deferred"
            self._candidate_ledger.mark_issue_terminal(
                issue, disposition="needs_review", status="needs_review"
            )

        if not pending:
            if validation_run is not None:
                validation_run.start(len(all_pending), [])
                self._commit_unscoped_validation(validation_run, fast_deferred)
            empty_state: Dict[str, Any] = {
                "pending_new_issues": [],
                "issues": [],
                "observations": list(fast_deferred),
                "notes": ["Fast Validator admission deferred every obligation to needs_review."],
                "validation_queue_drained": True,
                "fast_validation_admission": fast_admission,
                "validator_session_count": 0,
                "validator_api_call_count": 0,
            }
            empty_state.update(self._validator_v3_outcome_summary(all_pending))
            self._global_validation_duration_seconds = 0.0
            self._global_validation_state = empty_state
            return

        groups: List[Tuple[InstanceScope, List[Dict[str, Any]]]] = []
        ungrouped: List[Dict[str, Any]] = []
        if instance_scoped:
            groups, ungrouped = self._instance_validation_groups(pending)

        ledger_records = list(self._candidate_ledger.records())
        raw_occurrence_count = sum(len(record.occurrence_uids) for record in ledger_records)
        eligible_records = [
            record
            for record in ledger_records
            if str(record.decision_context_version or "").endswith(("v3.1", "v3.2", "v3.3"))
            and record.record_role == "validation_obligation"
        ]
        eligible_occurrence_count = sum(len(record.occurrence_uids) for record in eligible_records)
        eligible_duplicate_request_count = sum(
            max(0, len(record.occurrence_uids) - 1) for record in eligible_records
        )
        state: Dict[str, Any] = {
            "entry_func": "__batch__",
            "entry_identity": "__batch__",
            "entry_index_name": "",
            "agent_context": {"func_name": "__batch__", "code": ""},
            "pending_new_issues": (groups[0][1] if groups else pending),
            "issues": [],
            "observations": list(fast_deferred),
            "notes": [],
            "candidate_ledger": self._candidate_ledger,
            "scan_level_raw_occurrence_count": raw_occurrence_count,
            "eligible_alias_occurrence_count": eligible_occurrence_count,
            "eligible_validation_group_count": len(eligible_records),
            # Only already-proven structural aliases participate in this
            # denominator.  The ledger creates one record for a shared future,
            # so every alias here avoided a second Validator invocation.
            "eligible_duplicate_request_count": eligible_duplicate_request_count,
            "coalesced_duplicate_request_count": eligible_duplicate_request_count,
            "cluster_fragmentation_by_reason": {},
            "budget_exhaustion_policy": str(
                getattr(self.base_config.analysis, "budget_exhaustion_policy", "observe")
                or "observe"
            ),
            "validation_queue_drained": False,
            "validator_session_count": 0,
            "validator_api_call_count": 0,
            "validator_turn_distribution": {},
            "validator_prompt_tokens_by_stage": {},
            "evidence_slice_token_count": 0,
            "multi_turn_outlier_count": 0,
            "snapshot_model_call_count": 0,
            "fact_query_cache_hit_count": 0,
            "fast_validation_admission": fast_admission,
            "semantic_equivalence_dedup": {
                "coalesced_aliases": len(semantic_aliases),
                "unique_obligations": len(all_pending),
            },
        }
        started = time.monotonic()
        validator_workers = (
            self._scheduler.limits.validator_workers
            if self._scheduler is not None
            else self.base_config.concurrency.validator_workers
        )
        logger.info(
            "[validation-queue] start unique_groups=%d raw_occurrences=%d "
            "validator_workers=%d llm_max_inflight=%d",
            len(pending),
            raw_occurrence_count,
            validator_workers,
            self.base_config.concurrency.llm_max_inflight,
        )
        if instance_scoped:
            log_validation_memory(
                self, "validation_queue_start", state={"pending": all_pending, "groups": groups}
            )
            self._run_instance_validation_windows(
                state, groups, validator_workers=validator_workers, started=started,
                total_obligations=len(all_pending),
            )
            for issue in ungrouped:
                issue["validation_status"] = "needs_review"
                issue["validation_attempted"] = False
                issue["needs_review_sub_state"] = "exact_validation_scope_unavailable"
                self._candidate_ledger.mark_issue_terminal(
                    issue, disposition="needs_review", status="needs_review"
                )
                state["observations"].append(issue)
            if ungrouped:
                state["notes"].append(
                    "instance validation gap: "
                    f"{len(ungrouped)} obligation(s) had no exact scheduled scope"
                )
            if validation_run is not None:
                self._commit_unscoped_validation(validation_run, fast_deferred + ungrouped)
            state["pending_new_issues"] = []
        else:
            self._base_validation_helper().validation_runner.run(state)
        if instance_scoped:
            self.require_current_instance_inputs()
        if not instance_scoped and self.semantic_result is not None:
            from .snapshot_candidates import update_snapshot_outcomes

            update_snapshot_outcomes(self.semantic_result, self._candidate_ledger)
        state.update(self._validator_v3_outcome_summary(all_pending))
        self._global_validation_duration_seconds = max(0.0, time.monotonic() - started)
        self._global_validation_state = state
        discovery_result = getattr(self, "_hierarchical_discovery_result", {})
        from .hierarchical_discovery import mode_outcomes

        state["mode_outcomes"] = mode_outcomes(all_pending, discovery_result)
        if discovery_result:
            from .hierarchical_discovery import rule_proposals, save_rule_proposals

            proposals = rule_proposals(discovery_result.get("candidates", []), all_pending)
            proposal_path = Path(self.base_config.analysis.snapshot_dir) / "rule_proposals.json"
            proposals = save_rule_proposals(proposal_path, proposals)
            self._active_discovery_state["rule_proposals"] = proposals
            self._active_discovery_state["rule_proposals_path"] = str(proposal_path)
        logger.info(
            "[validation-queue] end unique_groups=%d confirmed=%d review=%d duration=%.2fs",
            len(all_pending),
            len(state["issues"]),
            len(state["observations"]),
            self._global_validation_duration_seconds,
        )

    @timed("hierarchical_discovery_s")
    def _run_hierarchical_discovery(self) -> None:
        """Deep's only default discovery path, before sealing the shared ledger."""
        if resolve_scan_depth(self.base_config) != "deep":
            return
        if getattr(self, "_hierarchical_discovery_done", False):
            return
        from ..core.candidates.decision_facts import normalize_subject
        from ..rules.validation_obligations import binding_for_issue, profile_for_defect_class
        from .hierarchical_discovery import (
            HierarchicalDiscovery,
            build_hierarchy,
            compact_hierarchical_supplement,
            filter_active_discovery_candidates,
            make_function,
            write_json,
        )

        inputs = getattr(self, "_hierarchical_static_inputs", None)
        if not inputs or not self._fast_static_scan_state.get("activated"):
            self._active_discovery_state = {
                "enabled": True,
                "status": "unavailable",
                "reason": "current_static_inventory_unavailable",
                "profile": "deep",
            }
            return
        runtime, links = inputs
        functions, owners = [], {}
        func_name_to_usr: Dict[Tuple[str, str], str] = {}
        for build, data in runtime.items():
            for scope, impl, _context, _unit_id, facts in data["function_work"]:
                row = make_function(scope, impl, facts)
                functions.append(row)
                owners[(build, scope.usr)] = (scope, data)
                func_name_to_usr.setdefault((build, str(row.get("function") or "")), scope.usr)
        context = self._instance_semantics_context
        document = json.loads(bytes(context.effective_project_document)) if context else {}
        lifecycle = document.get("lifecycle", {"boundaries": [], "lifetimes": []})
        hierarchy = build_hierarchy(
            functions,
            links,
            lifecycle,
            max_members=self.base_config.analysis.max_premodel_callees,
        )
        for gap_key in ("planning_gaps", "failures"):
            hierarchy["gaps"].extend(deepcopy(self._fast_static_scan_state.get(gap_key, [])))
        client = self._scan_role_llm_client("analysis")
        if client is None:
            self._active_discovery_state = {
                "enabled": True,
                "status": "unavailable",
                "reason": "analysis_client_unavailable",
                "profile": "deep",
            }
            return

        # Build static candidate coverage index (Python-side scheduling & post-discovery dedup only;
        # never placed into any LLM prompt or summary cache key).
        static_counts_by_func: Dict[Tuple[str, str], int] = {}
        static_anchors: List[Dict[str, Any]] = []
        static_clusters: set[str] = set()
        for record in self._candidate_ledger.records():
            static_clusters.add(record.validation_cluster_uid)
            if record.record_role != "validation_obligation":
                continue
            evidence = record.ticket.evidence if isinstance(record.ticket.evidence, dict) else {}
            payload = evidence.get("candidate_payload")
            payload = payload if isinstance(payload, dict) else {}
            build = str(payload.get("build_context_id") or evidence.get("build_context_id") or "")
            raw_sink = payload.get("sink")
            sink: Dict[str, Any] = raw_sink if isinstance(raw_sink, dict) else {}
            raw_source = payload.get("source")
            source: Dict[str, Any] = raw_source if isinstance(raw_source, dict) else {}
            func_name = str(payload.get("function") or sink.get("function") or "")
            func_usr = str(payload.get("function_usr") or sink.get("usr") or "")
            if not func_usr:
                exact_scope = str(payload.get("validation_scope_identity") or "")
                for scope in getattr(self, "_instance_scopes_by_build", {}).get(build, []):
                    if scope.identity == exact_scope:
                        func_usr = scope.usr
                        break
            if not func_usr and build and func_name:
                func_usr = func_name_to_usr.get((build, func_name), "")
            if build and func_usr:
                static_counts_by_func[(build, func_usr)] = (
                    static_counts_by_func.get((build, func_usr), 0) + 1
                )
            binding = binding_for_issue(payload)
            if binding is not None:
                mech = binding.profile.mechanism_family
            else:
                prof = profile_for_defect_class(
                    str(payload.get("defect_class") or payload.get("category") or record.defect_class or "")
                )
                mech = prof.mechanism_family if prof is not None else ""
            raw_subject = (
                payload.get("resource_signature")
                or payload.get("resource_identity")
                or payload.get("resource")
                or evidence.get("resource")
                or ""
            )
            static_anchors.append(
                {
                    "build_context_id": build,
                    "function_usr": func_usr,
                    "function": func_name,
                    "line": int(payload.get("line") or sink.get("line") or record.ticket.line or 0),
                    "source_line": int(source.get("line") or payload.get("source_line") or 0),
                    "mechanism_family": mech,
                    "subject": normalize_subject(raw_subject),
                    "candidate_uid": record.candidate_uid,
                    "validation_cluster_uid": record.validation_cluster_uid,
                }
            )

        def current() -> None:
            self._cancellation_token.raise_if_cancelled()
            self.require_current_instance_inputs()

        modeling_client = self._scan_role_llm_client("modeling") or client
        analysis_cfg = self.base_config.analysis
        planned_features = sum(1 for u in hierarchy["units"] if u["level"] == "feature")
        planned_modules = sum(1 for u in hierarchy["units"] if u["level"] == "module")
        logger.info(
            "[active-discovery] start functions=%d features=%d modules=%d max_units=%d "
            "(fn=%d feat=%d mod=%d) iters=(leaf=%d comp=%d) soft_token_budget=%d "
            "max_candidates=%d workers=%d",
            len(functions),
            planned_features,
            planned_modules,
            analysis_cfg.active_discovery_max_units,
            analysis_cfg.active_discovery_max_function_units,
            analysis_cfg.active_discovery_max_feature_units,
            analysis_cfg.active_discovery_max_module_units,
            analysis_cfg.active_discovery_leaf_max_iterations,
            analysis_cfg.active_discovery_max_iterations,
            analysis_cfg.active_discovery_soft_token_budget,
            analysis_cfg.active_discovery_max_candidates,
            self.base_config.concurrency.effective_hierarchical_workers,
        )
        discovery = HierarchicalDiscovery(
            client=client,
            project_knowledge_service=getattr(self, "project_knowledge_service", None),
            cache_dir=Path(analysis_cfg.snapshot_dir) / "hierarchical_contracts",
            require_current=current,
            hierarchical_workers=self.base_config.concurrency.effective_hierarchical_workers,
            max_iterations=analysis_cfg.active_discovery_max_iterations,
            leaf_max_iterations=analysis_cfg.active_discovery_leaf_max_iterations,
            timeout=analysis_cfg.active_investigation_timeout_seconds,
            model_identity={
                "analysis": self._summary_model_identity(client),
                "modeling": self._summary_model_identity(modeling_client),
            },
            enable_cross_build_reuse=getattr(self, "_artifact_reuse_enabled", True),
            cancellation_token=self._cancellation_token,
            modeling_client=modeling_client,
            max_units=analysis_cfg.active_discovery_max_units,
            max_function_units=analysis_cfg.active_discovery_max_function_units,
            max_feature_units=analysis_cfg.active_discovery_max_feature_units,
            max_module_units=analysis_cfg.active_discovery_max_module_units,
            soft_token_budget=analysis_cfg.active_discovery_soft_token_budget,
            max_candidates=analysis_cfg.active_discovery_max_candidates,
            max_candidates_per_unit=analysis_cfg.active_discovery_max_candidates_per_unit,
            trivial_function_max_lines=analysis_cfg.trivial_function_max_lines,
            static_candidate_counts=static_counts_by_func,
        )
        result = discovery.run(hierarchy, lifecycle)
        current()
        # Preserve supplements as compact unverified context so Validator never
        # truncates function source to fit auxiliary summaries.
        self._hierarchical_supplements = {}
        for row in functions:
            summary = result["summaries"].get(row["id"])
            if summary:
                compositions = [
                    {"unit": unit, "summary": result["summaries"].get(unit["id"])}
                    for unit in hierarchy["units"]
                    if row["id"] in unit["members"] and unit["id"] in result["summaries"]
                ]
                self._hierarchical_supplements[(row["build_context_id"], row["usr"])] = (
                    compact_hierarchical_supplement(
                        summary,
                        compositions,
                        input_digest=result["input_digest"],
                        reference_bindings=result["reference_bindings"],
                    )
                )

        filtered = filter_active_discovery_candidates(
            list(result["candidates"]),
            static_anchors=static_anchors,
            max_candidates=analysis_cfg.active_discovery_max_candidates,
        )
        admitted_candidates: List[Dict[str, Any]] = []
        for candidate in filtered["submitted"]:
            owner_key = (candidate["build_context_id"], candidate["function_usr"])
            if owner_key not in owners:
                continue
            scope, data = owners[owner_key]
            for forbidden in ("confirmed", "is_confirmed", "status", "verdict", "terminal_disposition"):
                candidate.pop(forbidden, None)
            candidate["candidate_disposition"] = "needs_review"
            candidate["validation_status"] = "unvalidated"
            candidate["discovery_status"] = "hypothesis"
            candidate["validation_scope_identity"] = scope.identity
            helper = self._instance_validation_helper(scope)
            try:
                helper._register_candidate_issues(
                    {
                        "candidate_ledger": self._candidate_ledger,
                        "entry_identity": data["representative_identity"],
                        "run_id": self.run_id,
                    },
                    [candidate],
                    source="hierarchical_discovery",
                )
            finally:
                helper.validation_runner.close()
                close_helper = getattr(helper, "close", None)
                if callable(close_helper):
                    close_helper()
            candidate["deep_contribution"] = (
                "existing_candidate_evidence"
                if candidate.get("validation_cluster_uid") in static_clusters
                else "additional_candidate"
            )
            admitted_candidates.append(candidate)

        result["raw_candidate_count"] = filtered["raw_count"]
        result["suppressed_duplicate_discovery"] = filtered["suppressed_duplicate_discovery"]
        result["suppressed_duplicate_static"] = filtered["suppressed_duplicate_static"]
        result["suppressed_budget_cap"] = filtered["suppressed_budget_cap"]
        result["suppressed_static_records"] = filtered["suppressed_static_records"]
        result["candidates"] = admitted_candidates
        if isinstance(result.get("budget"), dict):
            result["budget"].update(
                {
                    "raw_candidates_emitted": filtered["raw_count"],
                    "suppressed_duplicate_discovery": filtered["suppressed_duplicate_discovery"],
                    "suppressed_duplicate_static": filtered["suppressed_duplicate_static"],
                    "global_candidates_capped": filtered["suppressed_budget_cap"],
                    "submitted_candidates": len(admitted_candidates),
                }
            )
        self._hierarchical_discovery_result = result

        contract_path = Path(analysis_cfg.snapshot_dir) / "hierarchical_contracts.json"
        write_json(
            contract_path,
            {
                "schema_version": result["schema_version"],
                "input_digest": result["input_digest"],
                "units": hierarchy["units"],
                "functions": [
                    {k: f[k] for k in ("id", "usr", "build_context_id", "function", "file")}
                    for f in functions
                ],
                "edges": hierarchy["edges"],
                "summaries": result["summaries"],
                "gaps": result["gaps"],
                "budget": result.get("budget", {}),
                "reference_bindings": result["reference_bindings"],
                "authority": "unverified_context",
            },
        )
        self._hierarchical_discovery_done = True
        self._hierarchical_static_inputs = None
        self._active_discovery_state = {
            k: v
            for k, v in result.items()
            if k not in {"summaries", "candidates", "reference_bindings"}
        }
        self._active_discovery_state.update(
            {
                "enabled": True,
                "profile": "deep",
                "path": "hierarchical_contracts",
                "raw_candidate_count": filtered["raw_count"],
                "candidate_count": len(admitted_candidates),
                "summary_count": len(result["summaries"]),
                "duration_seconds": result["elapsed_seconds"],
            }
        )
        self._active_discovery_state["contracts_path"] = str(contract_path)
        budget_info = result.get("budget") or {}
        logger.info(
            "[active-discovery] end status=%s selected=%d executed=%d model_calls=%d "
            "cache_hits=%d tokens=%d raw_candidates=%d submitted=%d dup_static=%d "
            "dup_discovery=%d capped=%d budget_reached=%s duration=%.2fs",
            result["status"],
            int((budget_info.get("selected_units") or {}).get("total", 0)),
            int((budget_info.get("executed_units") or {}).get("total", 0)),
            int(result.get("model_calls", 0)),
            int(result.get("cache_hits", 0)),
            int(result.get("ledger_total_tokens") or result.get("tokens") or 0),
            filtered["raw_count"],
            len(admitted_candidates),
            filtered["suppressed_duplicate_static"],
            filtered["suppressed_duplicate_discovery"],
            filtered["suppressed_budget_cap"],
            bool(budget_info.get("soft_token_budget_reached", False)),
            float(result.get("elapsed_seconds", 0.0)),
        )

    @staticmethod
    def _summary_model_identity(client: Any) -> Dict[str, Any]:
        routes = list(getattr(client, "base_urls", []) or [])
        if not routes and getattr(client, "base_url", None):
            routes = [client.base_url]
        return {
            "models": list(getattr(client, "models", []) or []),
            "routing": hashlib.sha256(json.dumps(routes).encode()).hexdigest(),
            "max_tokens": getattr(client, "max_tokens", None),
            "supports_structured_output": getattr(client, "supports_structured_output", False),
            "context_window": getattr(client, "context_window", None),
            "model_context_windows": getattr(client, "model_context_windows", {}),
        }

    def _base_validation_helper(self) -> Analyzer:
        """The scan-level validation helper for an unscoped batch."""

        return Analyzer(
            self.base_config,
            semantic_result=self.semantic_result,
            artifact_reuse_enabled=getattr(self, "_artifact_reuse_enabled", True),
            reproduction_service=getattr(self, "reproduction_service", None),
            code_index=self.code_index,
            snapshot_store=self.snapshot_store,
            user_config=self.user_config,
            force_ignore_history=self.force_ignore_history,
            maintain_mode=self.maintain_mode,
            candidate_ledger=self._candidate_ledger,
            # The queue only validates frozen candidate evidence.  It must not
            # trigger a second semantic-discovery build after all entry
            # workers have already completed one.
            shared_local_pattern_semantics=self._shared_local_pattern_semantics,
            shared_semantic_overlay=self._shared_semantic_overlay,
            llm_clients=self._shared_llm_clients,
            validation_result_cache=self._validation_result_cache,
            cancellation_token=self._cancellation_token,
            scheduler=self._scheduler,
            candidate_ir_persistence_lock=self._candidate_ir_persistence_lock,
            decision_fact_cache=self._decision_fact_cache,
            write_root_reports=False,
            defer_validation_to_scan=False,
            project_knowledge_service=self.project_knowledge_service,
        )

    def _streaming_admission_limits(self, validator_workers: int) -> tuple[int, int, bool]:
        """Return ``(max_active_scopes, max_active_obligations, under_memory_pressure)``.

        Dual-capped by effective LLM endpoint capacity and live Linux/cgroup
        memory availability from ``indexing_runtime.resource_limits()``.
        """
        workers = max(1, int(validator_workers or 1))
        endpoint_cap: Optional[int] = None
        clients = getattr(self, "_shared_llm_clients", None)
        val_client = (
            (clients.get("validation") or clients.get("default"))
            if isinstance(clients, Mapping)
            else None
        )
        if val_client is not None and hasattr(val_client, "endpoint_capacity_snapshot"):
            try:
                snap = val_client.endpoint_capacity_snapshot()
                if isinstance(snap, Mapping) and snap:
                    total_cap = sum(
                        int(info.get("max_concurrent_requests", 0) or 0)
                        for info in snap.values()
                        if isinstance(info, Mapping)
                    )
                    if total_cap > 0:
                        endpoint_cap = total_cap
            except Exception:
                endpoint_cap = None
        effective_workers = (
            min(workers, max(4, endpoint_cap)) if endpoint_cap is not None else workers
        )
        if workers <= 1:
            scope_cap = 1
            obligation_cap = 4
        elif workers <= 4:
            scope_cap = max(4, min(16, effective_workers * 4))
            obligation_cap = max(effective_workers * 3, 16)
        else:
            scope_cap = max(8, min(64, effective_workers * 2))
            obligation_cap = max(effective_workers * 3, 16)

        # Host/cgroup headroom already accounts for our heap. An absolute
        # RSS threshold is only useful when neither source is available.
        avail = resource_limits().get("available_memory_bytes")
        if isinstance(avail, int):
            severe_pressure = avail < 2560 * 1024**2
            moderate_pressure = avail < 5 * 1024**3
        else:
            rss = process_rss(os.getpid())
            severe_pressure = isinstance(rss, int) and rss >= 18 * 1024**3
            moderate_pressure = isinstance(rss, int) and rss >= 15 * 1024**3
        if severe_pressure:
            scope_cap = min(scope_cap, 4)
            obligation_cap = min(obligation_cap, max(8, effective_workers))
        elif moderate_pressure:
            scope_cap = min(scope_cap, max(8, scope_cap // 2))
            obligation_cap = min(obligation_cap, max(16, effective_workers * 2))
        return scope_cap, obligation_cap, bool(severe_pressure or moderate_pressure)

    def _run_instance_validation_windows(
        self,
        state: Dict[str, Any],
        groups: List[Tuple[InstanceScope, List[Dict[str, Any]]]],
        *,
        validator_workers: int,
        started: float,
        total_obligations: int | None = None,
    ) -> None:
        groups.sort(
            key=lambda group: max(
                ValidationRunner._issue_queue_score(issue, self.base_config)
                for issue in group[1]
            ),
            reverse=True,
        )
        validation_run = getattr(self, "validation_run", None)
        restored: set[str] = set()
        profile = getattr(getattr(self.base_config, "scan_token_usage_ledger", None), "profile", None)
        commit_every_scopes = max(1, int(getattr(self, "_STREAMING_COMMIT_EVERY_SCOPES", 32)))
        commit_interval_s = max(
            1.0, float(getattr(self, "_STREAMING_COMMIT_INTERVAL_SECONDS", 30.0))
        )
        last_full_gc_at: float | None = None

        def _full_gc_due(pressure: bool) -> bool:
            return pressure and (
                last_full_gc_at is None
                or time.monotonic() - last_full_gc_at >= self._PRESSURE_FULL_GC_INTERVAL_SECONDS
            )

        def _collect_window(full: bool) -> None:
            nonlocal last_full_gc_at
            # A progress log is not a reason to traverse the long-lived
            # project heap. Leave automatic generational GC enabled throughout.
            if full:
                gc.collect()
                maybe_trim_allocator(force=True)
                last_full_gc_at = time.monotonic()
            else:
                gc.collect(0)

        def _sample_limits() -> tuple[int, int, bool]:
            scopes, obligations, pressure = self._streaming_admission_limits(validator_workers)
            limits = {
                "commit_every_scopes": commit_every_scopes,
                "commit_interval_seconds": commit_interval_s,
                "max_active_scopes": scopes,
                "max_active_obligations": obligations,
                "under_memory_pressure": pressure,
            }
            state["streaming_limits"] = limits
            if validation_run is not None:
                validation_run.streaming_limits = limits
            return scopes, obligations, pressure

        def _slot_summary() -> str:
            clients = getattr(self, "_shared_llm_clients", None)
            val_client = (
                (clients.get("validation") or clients.get("default"))
                if isinstance(clients, Mapping)
                else None
            )
            if val_client is not None and hasattr(val_client, "endpoint_capacity_snapshot"):
                snap = val_client.endpoint_capacity_snapshot()
                slot_parts = [
                    f"s{idx}={info.get('total_requests', 0)}/lim{info.get('max_concurrent_requests', 0)}/ov{info.get('overload_events', 0)}"
                    for idx, info in enumerate(snap.values(), start=1)
                ]
                if slot_parts:
                    return " slots=" + ",".join(slot_parts)
            return ""

        try:
            resumed: list[ValidationResult] = []
            if validation_run is not None:
                restored, resumed = self._restore_validation_windows(state, groups, validation_run)

            outstanding = [
                (scope, issues) for scope, issues in groups if scope.identity not in restored
            ]
            resumed_scope_count = len(groups) - len(outstanding)
            initial_scope_cap = 0
            if outstanding and self._scheduler is not None:
                initial_scope_cap, _, _ = _sample_limits()
                logger.info(
                    "[validation-queue] streaming_limits %s", json.dumps(state["streaming_limits"])
                )
            if validation_run is not None:
                assert total_obligations is not None
                validation_run.start(total_obligations, resumed)
                del resumed
            if not outstanding:
                _collect_window(self._streaming_admission_limits(validator_workers)[2])
                state["pending_new_issues"] = []
                state["validation_queue_drained"] = True
                log_validation_memory(
                    self,
                    "window_end",
                    after_gc=True,
                    state={
                        "window": 1,
                        "issues": state["issues"],
                        "observations": state["observations"],
                        "suppressed": state.get("suppressed", []),
                    },
                )
                return

            if self._scheduler is None:
                # Non-scheduler fallback: sequential per-scope execution with immediate release.
                all_drained = True
                stats: dict[int, dict[str, Any]] = {}
                if validation_run is not None:
                    state["_validation_checkpoint_stats"] = stats
                committed_scopes = resumed_scope_count
                for idx, (scope, issues) in enumerate(outstanding, start=1):
                    self._cancellation_token.raise_if_cancelled()
                    starts = {
                        bucket: len(state.get(bucket, []))
                        for bucket in ("issues", "observations", "suppressed")
                    }
                    if validation_run is not None:
                        state["_validation_checkpoint_bucket_starts"] = starts
                    self._prepare_validation_semantic_window([scope])
                    analyzer = self._instance_validation_helper(scope)
                    snapshot = analyzer._instance_semantics_snapshot
                    assert snapshot is not None
                    scoped_keys: dict[int, ValidationKey] = {}
                    scoped_hashes: dict[str, str] = {}
                    if validation_run is not None:
                        scoped_keys, scoped_hashes = self._validation_keys(
                            validation_run, analyzer, snapshot, issues
                        )
                    runner = analyzer.validation_runner
                    try:
                        self._require_validation_snapshot_current(scope, snapshot)
                        analyzer._require_instance_semantics_current()
                        state["pending_new_issues"] = list(issues)
                        state["validation_queue_drained"] = False
                        runner.run(state)
                        self._require_validation_snapshot_current(scope, snapshot)
                        analyzer._require_instance_semantics_current()
                        all_drained = all_drained and state.get("validation_queue_drained") is True
                    finally:
                        runner.close()
                        close_helper = getattr(analyzer, "close", None)
                        if callable(close_helper):
                            close_helper()
                    if validation_run is not None and all_drained:
                        self._require_validation_window_current([(scope, snapshot)])
                        self._cancellation_token.raise_if_cancelled()
                        buckets = {
                            id(issue): bucket
                            for bucket, start in starts.items()
                            for issue in state.get(bucket, [])[start:]
                        }
                        results = [
                            ValidationResult(
                                scoped_keys[id(issue)],
                                issue,
                                stats.pop(id(issue), {}),
                                buckets.get(id(issue), ""),
                                scoped_hashes,
                            )
                            for issue in issues
                        ]
                        if any(
                            not r.disposition or r.disposition == "interrupted" for r in results
                        ):
                            raise ValueError("validation_window_contains_unsettled_obligation")
                        validation_run.commit(results)
                    with self._scratch_lock():
                        self._validation_semantics_snapshots.pop(scope.identity, None)
                        self._validation_semantics_receipts.pop(scope.identity, None)
                        self._validation_semantics_fact_receipts.pop(scope.identity, None)
                    committed_scopes += 1
                    if idx % 32 == 0 or idx == len(outstanding):
                        _, _, pressure = self._streaming_admission_limits(validator_workers)
                        _collect_window(_full_gc_due(pressure))
                state["validation_queue_drained"] = all_drained
                return

            # Bounded streaming scheduler path with low-watermark background pre-warming
            # and single-writer micro-batch WAL commits.
            prewarm_batch_size = min(16, max(4, initial_scope_cap))
            prewarm_queue: "queue.Queue[tuple[str, Any]]" = queue.Queue(maxsize=2)
            prewarm_stop = threading.Event()
            prewarm_token = current_cancellation_token() or self._cancellation_token

            def _prewarm_worker() -> None:
                try:
                    with bind_cancellation_token(prewarm_token):
                        cursor = 0
                        total_out = len(outstanding)
                        while cursor < total_out and not prewarm_stop.is_set():
                            if prewarm_token.is_cancelled():
                                return
                            batch = outstanding[cursor : cursor + prewarm_batch_size]
                            cursor += len(batch)
                            self._prepare_validation_semantic_window(
                                [scope for scope, _issues in batch]
                            )
                            while not prewarm_stop.is_set():
                                if prewarm_token.is_cancelled():
                                    return
                                try:
                                    prewarm_queue.put(("batch", batch), timeout=0.05)
                                    break
                                except queue.Full:
                                    continue
                        while not prewarm_stop.is_set():
                            try:
                                prewarm_queue.put(("done", None), timeout=0.05)
                                break
                            except queue.Full:
                                continue
                except CancellationError:
                    return
                except BaseException as exc:
                    while not prewarm_stop.is_set():
                        try:
                            prewarm_queue.put(("error", exc), timeout=0.05)
                            break
                        except queue.Full:
                            continue

            prewarm_thread = threading.Thread(
                target=_prewarm_worker,
                name="zscope-validation-prewarm",
                daemon=True,
            )
            prewarm_thread.start()

            stats_map: dict[int, dict[str, Any]] = {}
            if validation_run is not None:
                state["_validation_checkpoint_stats"] = stats_map

            # Track active helpers separately from settled-but-uncommitted metadata so
            # heavy Analyzer/ScopedCodeIndex objects are released immediately on close.
            active_helpers: Dict[int, Any] = {}
            scope_meta: Dict[
                int,
                tuple[
                    InstanceScope,
                    "InstanceSemanticsSnapshot",
                    dict[int, ValidationKey],
                    dict[str, str],
                ],
            ] = {}
            pending_commit: List[
                tuple[InstanceScope, "InstanceSemanticsSnapshot", List[ValidationResult]]
            ] = []
            last_commit_at = time.monotonic()
            flush_count = 0
            committed_scopes = resumed_scope_count
            interval_timing = WindowTiming(profile, validator_workers)
            interval_scopes = 0
            interval_items = 0
            interval_prep_s = 0.0
            report_window_no = resumed_scope_count // commit_every_scopes if resumed_scope_count else 0

            def _next_prewarmed_scopes() -> (
                Iterable[tuple[ValidationRunner, List[Dict[str, Any]], Callable[[], None]] | None]
            ):
                nonlocal interval_prep_s
                scope_idx = 0
                while True:
                    wait_started = time.monotonic()
                    prewarm_token.raise_if_cancelled()
                    try:
                        kind, payload = prewarm_queue.get(timeout=0.05)
                    except queue.Empty:
                        # Return control for timed commits and already submitted work.
                        interval_prep_s += time.monotonic() - wait_started
                        yield None
                        continue
                    interval_prep_s += time.monotonic() - wait_started
                    if kind == "done":
                        break
                    if kind == "error":
                        raise payload
                    for scope, issues in payload:
                        prewarm_token.raise_if_cancelled()
                        analyzer = self._instance_validation_helper(scope)
                        snapshot = analyzer._instance_semantics_snapshot
                        assert snapshot is not None
                        scoped_keys: dict[int, ValidationKey] = {}
                        scoped_hashes: dict[str, str] = {}
                        if validation_run is not None:
                            scoped_keys, scoped_hashes = self._validation_keys(
                                validation_run, analyzer, snapshot, issues
                            )
                        active_helpers[scope_idx] = analyzer
                        scope_meta[scope_idx] = (scope, snapshot, scoped_keys, scoped_hashes)
                        runner = analyzer.validation_runner
                        check_fn = analyzer._require_instance_semantics_current
                        del analyzer, snapshot
                        yield (runner, issues, check_fn)
                        del runner, check_fn
                        scope_idx += 1

            def _require_admitted_current(indices: List[int]) -> None:
                pairs = [
                    (scope_meta[idx][0], scope_meta[idx][1])
                    for idx in indices
                    if idx in scope_meta
                ]
                if pairs:
                    self._require_validation_window_current(pairs)

            def _on_scope_closed(scope_idx: int) -> None:
                helper = active_helpers.pop(scope_idx, None)
                if helper is not None:
                    close_helper = getattr(helper, "close", None)
                    if callable(close_helper):
                        close_helper()

            def _on_scope_settled(
                scope_idx: int,
                issues: List[Dict[str, Any]],
                scope_state: Dict[str, Any],
            ) -> None:
                nonlocal interval_scopes, interval_items
                meta = scope_meta.pop(scope_idx, None)
                if meta is None:
                    return
                scope, snapshot, scoped_keys, scoped_hashes = meta
                scope_results: List[ValidationResult] = []
                if validation_run is not None:
                    buckets = {
                        id(issue): bucket
                        for bucket in ("issues", "observations", "suppressed")
                        for issue in scope_state.get(bucket, [])
                    }
                    scope_results = [
                        ValidationResult(
                            scoped_keys[id(issue)],
                            issue,
                            stats_map.pop(id(issue), {}),
                            buckets.get(id(issue), ""),
                            scoped_hashes,
                        )
                        for issue in issues
                    ]
                    if any(
                        not r.disposition or r.disposition == "interrupted" for r in scope_results
                    ):
                        raise ValueError("validation_window_contains_unsettled_obligation")
                pending_commit.append((scope, snapshot, scope_results))
                interval_scopes += 1
                interval_items += len(issues)

            def _should_flush_commit() -> bool:
                if not pending_commit:
                    return False
                if len(pending_commit) >= commit_every_scopes:
                    return True
                return (time.monotonic() - last_commit_at) >= commit_interval_s

            def _on_wave_elapsed(phase_name: str, seconds: float) -> None:
                if phase_name in interval_timing.phases:
                    interval_timing.phases[phase_name] += max(0.0, seconds)

            def _on_flush_commit(is_final: bool) -> None:
                nonlocal last_commit_at, flush_count, committed_scopes
                nonlocal interval_timing, interval_scopes, interval_items, interval_prep_s, report_window_no
                cur_scope_cap, cur_obl_cap, pressure = _sample_limits()
                if pending_commit:
                    commit_pairs = [(sc, sn) for sc, sn, _ in pending_commit]
                    commit_results = [res for _, _, rs in pending_commit for res in rs]
                    self._require_validation_window_current(commit_pairs)
                    if validation_run is not None:
                        if any(
                            not r.disposition or r.disposition == "interrupted"
                            for r in commit_results
                        ):
                            raise ValueError("validation_window_contains_unsettled_obligation")
                        with interval_timing.phase("commit_s"):
                            validation_run.commit(commit_results)
                    # Only release per-scope semantic receipts after durable WAL commit succeeds.
                    with self._scratch_lock():
                        for sc, _sn in commit_pairs:
                            self._validation_semantics_snapshots.pop(sc.identity, None)
                            self._validation_semantics_receipts.pop(sc.identity, None)
                            self._validation_semantics_fact_receipts.pop(sc.identity, None)
                    pending_commit.clear()
                    committed_scopes += len(commit_pairs)
                    flush_count += 1
                    last_commit_at = time.monotonic()

                pressure_gc_due = interval_scopes > 0 and _full_gc_due(pressure)
                should_report = (
                    (is_final and interval_scopes > 0)
                    or pressure_gc_due
                    or interval_scopes >= max(64, commit_every_scopes * 2)
                )
                if should_report:
                    report_window_no += 1
                    interval_timing.phases["prep_s"] = interval_prep_s
                    with interval_timing.phase("gc_s"):
                        _collect_window(pressure_gc_due)
                    rss = process_rss(os.getpid())
                    logger.info(
                        "[validation-queue] window_timing %s",
                        json.dumps(
                            {
                                "window": report_window_no,
                                "mode": "streaming",
                                "gc_generation": 2 if pressure_gc_due else 0,
                                "microbatch_flushes": flush_count,
                                "scopes": interval_scopes,
                                "outstanding_scopes": interval_scopes,
                                "items": interval_items,
                                **interval_timing.payload(),
                            },
                            sort_keys=True,
                        ),
                    )
                    log_validation_memory(
                        self,
                        "window_end",
                        after_gc=True,
                        state={
                            "window": report_window_no,
                            "issues": state["issues"],
                            "observations": state["observations"],
                            "suppressed": state.get("suppressed", []),
                        },
                    )
                    logger.info(
                        "[validation-queue] progress completed_groups=%d/%d confirmed=%d "
                        "review=%d elapsed=%.2fs rss_mb=%s%s",
                        committed_scopes,
                        len(groups),
                        len(state["issues"]),
                        len(state["observations"]),
                        time.monotonic() - started,
                        f"{rss / (1024 * 1024):.1f}" if rss is not None else "unknown",
                        _slot_summary(),
                    )
                    interval_timing = WindowTiming(profile, validator_workers)
                    interval_scopes = 0
                    interval_items = 0
                    interval_prep_s = 0.0
                elif not is_final and flush_count > 0:
                    rss = process_rss(os.getpid())
                    logger.info(
                        "[validation-queue] microbatch_commit flushes=%d completed_groups=%d/%d "
                        "interval_scopes=%d interval_items=%d scope_cap=%d obl_cap=%d pressure=%s "
                        "elapsed=%.2fs rss_mb=%s%s",
                        flush_count,
                        committed_scopes,
                        len(groups),
                        interval_scopes,
                        interval_items,
                        cur_scope_cap,
                        cur_obl_cap,
                        pressure,
                        time.monotonic() - started,
                        f"{rss / (1024 * 1024):.1f}" if rss is not None else "unknown",
                        _slot_summary(),
                    )

            def _dynamic_scope_cap() -> int:
                cap, _obl, _pressure = self._streaming_admission_limits(validator_workers)
                return cap

            def _dynamic_obligation_cap() -> int:
                _cap, obl, _pressure = self._streaming_admission_limits(validator_workers)
                return obl

            try:
                with bind_cancellation_token(prewarm_token):
                    ValidationRunner.run_scheduled_scopes(
                        state,
                        _next_prewarmed_scopes(),
                        self._scheduler,
                        streaming=True,
                        max_active_scopes=_dynamic_scope_cap,
                        max_active_obligations=_dynamic_obligation_cap,
                        require_admitted_current=_require_admitted_current,
                        on_scope_settled=_on_scope_settled,
                        should_flush_commit=_should_flush_commit,
                        on_flush_commit=_on_flush_commit,
                        on_scope_closed=_on_scope_closed,
                        on_wave_elapsed=_on_wave_elapsed,
                    )
            finally:
                prewarm_stop.set()
                while not prewarm_queue.empty():
                    try:
                        prewarm_queue.get_nowait()
                    except queue.Empty:
                        break
                prewarm_thread.join(timeout=5.0)
                for helper in list(active_helpers.values()):
                    close_helper = getattr(helper, "close", None)
                    if callable(close_helper):
                        close_helper()
                active_helpers.clear()
        finally:
            state.pop("_validation_checkpoint_stats", None)
            state.pop("_validation_checkpoint_bucket_starts", None)
            self.release_validation_scratch()

    @staticmethod
    def _validation_group_issue_sort_key(
        issue: dict[str, Any],
    ) -> tuple[str, str, str, str, tuple[str, ...]]:
        return (
            str(issue.get("obligation_uid") or ""),
            str(issue.get("evidence_hash") or ""),
            str(issue.get("decision_evidence_hash") or ""),
            str(issue.get("context_signature") or ""),
            tuple(sorted({str(uid) for uid in (issue.get("occurrence_uids") or ()) if str(uid)})),
        )

    @staticmethod
    def _validation_keys(
        run: ValidationRun, analyzer: Analyzer, snapshot: "InstanceSemanticsSnapshot",
        issues: list[dict[str, Any]],
    ) -> tuple[dict[int, ValidationKey], dict[str, str]]:
        # Group planning can share mirror evidence and investigation budgets.
        # Bind all members so changing one cannot leave an obsolete alias, while
        # canonicalizing arrival-order-dependent occurrence and member ordering.
        members = [
            (
                str(issue["obligation_uid"]),
                issue.get("evidence_hash"),
                issue.get("decision_evidence_hash"),
                issue.get("context_signature"),
                sorted({str(uid) for uid in (issue.get("occurrence_uids") or ()) if str(uid)}),
                (issue.get("evidence_pack") or {}).get("hierarchical_supplement"),
            )
            for issue in issues
        ]
        members.sort(
            key=lambda item: (
                item[0],
                str(item[1] or ""),
                str(item[2] or ""),
                str(item[3] or ""),
                tuple(item[4]),
                ValidationRunner._stable_hash(item[5]),
            )
        )
        validator = analyzer.validation_runner.checkpoint_model_identity()
        identity = ValidationRunner._stable_hash({"validator": validator, "members": members})
        keys = {
            id(issue): ValidationKey(
                str(issue["obligation_uid"]), issue_build_context_id(issue),
                str(issue.get("evidence_hash") or ""), str(issue.get("decision_evidence_hash") or ""),
                str(issue.get("context_signature") or ""), snapshot.digest, run.input_revision, identity,
            )
            for issue in issues
        }
        hashes = checkpoint_hashes(snapshot, validator, ValidationRunner._stable_hash(members))
        build_id = getattr(getattr(snapshot, "scope", None), "build_context_id", "")
        if build_id:
            try:
                from ..retrieval.portable_identity import portable_build_context_id

                getter = getattr(getattr(analyzer, "code_index", None), "get_build_context", None)
                ctx = getter(build_id) if callable(getter) else None
                root = getattr(getattr(analyzer, "config", None), "project", None)
                proj_root = getattr(root, "project_root", None)
                if isinstance(ctx, dict) and proj_root:
                    pid = portable_build_context_id(ctx, Path(proj_root))
                    if pid:
                        hashes["portable_build_context_sha256"] = pid
            except Exception:
                pass
        return keys, hashes

    def _restore_validation_windows(
        self, state: dict[str, Any], groups: list[tuple[InstanceScope, list[dict[str, Any]]]],
        run: ValidationRun,
    ) -> tuple[set[str], list[ValidationResult]]:
        planned_uids = {
            str(issue["obligation_uid"])
            for _scope, issues in groups
            for issue in issues
            if issue.get("obligation_uid")
        }
        portable_by_build: dict[str, str] = {}
        try:
            from ..retrieval.portable_identity import portable_build_context_id

            code_index = state.get("code_index")
            proj_root = getattr(getattr(self.base_config, "project", None), "project_root", None)
            getter = getattr(code_index, "get_build_context", None)
            if callable(getter) and proj_root:
                for scope, _issues in groups:
                    b_id = getattr(scope, "build_context_id", "")
                    if b_id and b_id not in portable_by_build:
                        ctx = getter(b_id)
                        if isinstance(ctx, dict):
                            pid = portable_build_context_id(ctx, Path(proj_root))
                            if pid:
                                portable_by_build[b_id] = pid
        except Exception:
            portable_by_build = {}
        previous = (
            run.previous_results(
                obligation_uids=planned_uids,
                portable_build_context_ids=portable_by_build.values() if portable_by_build else None,
            )
            if isinstance(run, ValidationRun)
            else run.previous_results()
        )
        restored: set[str] = set()
        resumed: list[ValidationResult] = []
        summary = ResumeSummary(previous)
        for scope, issues in groups:
            missing = sum(issue["obligation_uid"] not in previous for issue in issues)
            if missing:
                summary.reasons["missing_members"] += missing
                if missing < len(issues):
                    summary.reasons["incomplete_scope"] += len(issues) - missing
                continue
            self._cancellation_token.raise_if_cancelled()
            analyzer = self._instance_validation_helper(scope)
            try:
                snapshot = analyzer._instance_semantics_snapshot
                assert snapshot is not None
                keys, hashes = self._validation_keys(run, analyzer, snapshot, issues)
                def _matches_result(result: ValidationResult, wanted: ValidationKey) -> bool:
                    if result.key.content_key() == wanted.content_key():
                        return True
                    want_portable = hashes.get("portable_build_context_sha256", "")
                    got_portable = result.diagnostics.get("portable_build_context_sha256", "")
                    return bool(
                        want_portable
                        and got_portable == want_portable
                        and result.key.portable_content_key(got_portable)
                        == wanted.portable_content_key(want_portable)
                    )

                matches = [
                    next(
                        (
                            result
                            for result in previous[issue["obligation_uid"]]
                            if _matches_result(result, keys[id(issue)])
                        ),
                        None,
                    )
                    for issue in issues
                ]
                # Keep the original short-circuit order. A sibling skipped because its
                # group failed has not itself been proven to have stale feedback.
                failed = next((
                    index for index, result in enumerate(matches)
                    if result is None or not analyzer.validation_runner.checkpoint_feedback_current(result.issue)
                ), None)
                if failed is None:
                    self._require_validation_snapshot_current(scope, snapshot)
                    analyzer._require_instance_semantics_current()
                    for issue, result in zip(issues, matches):
                        assert result is not None
                        current_key = keys[id(issue)]
                        if result.key != current_key:
                            summary.cross_revision_matched += 1
                            result = ValidationResult(
                                current_key,
                                result.issue,
                                result.stats,
                                result.bucket,
                                dict(result.diagnostics),
                            )
                        issue.clear()
                        issue.update(result.issue)
                        if result.bucket:
                            state.setdefault(result.bucket, []).append(issue)
                        self._candidate_ledger.mark_issue_terminal(
                            issue, disposition=result.disposition, status=result.status,
                        )
                        analyzer.validation_runner.restore_checkpoint_stats(state, result.stats)
                        resumed.append(result)
                    restored.add(scope.identity)
                    state["validation_group_count"] = state.get("validation_group_count", 0) + len(issues)
                else:
                    for index, (issue, match) in enumerate(zip(issues, matches)):
                        if match is None:
                            reason = mismatch_reason(
                                keys[id(issue)], hashes, previous[issue["obligation_uid"]]
                            )
                        else:
                            reason = "changed_feedback" if index == failed else "scope_member_mismatch"
                        summary.reasons[reason] += 1
            finally:
                close_runner = getattr(analyzer.validation_runner, "close", None)
                if callable(close_runner):
                    close_runner()
                close_helper = getattr(analyzer, "close", None)
                if callable(close_helper):
                    close_helper()
                self._validation_semantics_snapshots.pop(scope.identity, None)
                self._validation_semantics_receipts.pop(scope.identity, None)
                self._validation_semantics_fact_receipts.pop(scope.identity, None)
        logger.info(
            "[validation-queue] resume_summary %s",
            json.dumps(summary.payload(len(resumed)), sort_keys=True),
        )
        return restored, resumed

    def _coalesce_semantic_equivalent_obligations(
        self, pending: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Coalesce obligations across provably semantically equivalent builds or header TUs.

        Never collapses unknown/empty ``build_context_id`` values, never merges
        distinct macro variants (such as ``-DFIPS_MODULE``), and preserves all
        covered build context IDs in ``affected_build_context_ids`` for audit.
        """
        sem_ctx_by_build: Dict[str, str] = {}
        contexts_getter = getattr(self.code_index, "get_build_contexts", None)
        if callable(contexts_getter):
            try:
                raw_contexts = contexts_getter() or {}
            except Exception:
                raw_contexts = {}
            iterable = (
                raw_contexts.values()
                if isinstance(raw_contexts, Mapping)
                else raw_contexts
                if isinstance(raw_contexts, (list, tuple))
                else ()
            )
            for ctx in iterable:
                if isinstance(ctx, Mapping):
                    bid = str(ctx.get("build_context_id") or "")
                    if bid:
                        sem_id = semantic_build_context_id(ctx)
                        if sem_id:
                            sem_ctx_by_build[bid] = sem_id

        snap_policy_by_scope: Dict[str, str] = {}
        sem_context = getattr(self, "_instance_semantics_context", None)
        snapshots = getattr(sem_context, "snapshots", None)
        if isinstance(snapshots, Mapping):
            for identity, snap in snapshots.items():
                wb = str(getattr(snap, "workbook_sha256", "") or "")
                pol = str(getattr(snap, "authority_policy", "") or "")
                if wb or pol:
                    snap_policy_by_scope[str(identity)] = f"{wb}|{pol}"

        def _equivalence_key(issue: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
            bid = issue_build_context_id(issue)
            if not bid:
                return None
            pack = issue.get("evidence_pack")
            pack = pack if isinstance(pack, Mapping) else {}
            if pack.get("cross_build_contexts") or issue.get("link_group_id"):
                return None
            loc_str = str(issue.get("location") or issue.get("file_path") or issue.get("file") or "")
            norm_file, line_no = parse_issue_location(loc_str)
            func = str(issue.get("function") or issue.get("function_name") or "")
            defect_class = str(issue.get("defect_class") or issue.get("category") or "")
            rule = str(issue.get("rule") or pack.get("rule") or "")
            source_text = str(issue.get("source") or "")
            sink_text = str(issue.get("sink") or "")
            obligation_shape = str(issue.get("obligation_shape") or pack.get("obligation_shape") or "")
            contract = issue.get("validator_contract") or pack.get("validator_contract") or ""
            contract_sig = (
                json.dumps(contract, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                if isinstance(contract, (dict, list))
                else str(contract)
            )
            common = (
                norm_file,
                line_no,
                func,
                defect_class,
                rule,
                source_text,
                sink_text,
                obligation_shape,
                contract_sig,
            )
            fn_fp = str(pack.get("semantic_function_fingerprint") or "")
            is_hdr = bool(
                pack.get("is_header_function")
                or norm_file.endswith((".h", ".hpp", ".hh", ".hxx", ".inc", ".inl"))
            )
            if is_hdr and fn_fp:
                return ("hdr_fn", fn_fp, common)
            sem_ctx = str(
                issue.get("semantic_context_id")
                or pack.get("semantic_context_id")
                or sem_ctx_by_build.get(bid)
                or ""
            )
            if sem_ctx:
                scope_id = str(issue.get("validation_scope_identity") or "")
                snap_policy = snap_policy_by_scope.get(scope_id, "")
                return ("sem_build", sem_ctx, snap_policy, common)
            return None

        grouped: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = {}
        order: List[Tuple[str, Any]] = []
        for issue in pending:
            key = _equivalence_key(issue)
            if key is None:
                order.append(("single", issue))
                continue
            if key not in grouped:
                grouped[key] = []
                order.append(("group", key))
            grouped[key].append(issue)

        completeness_rank = {"complete": 3, "partial": 2, "unknown": 1}
        deduped: List[Dict[str, Any]] = []
        aliases: List[Dict[str, Any]] = []
        for kind, ref in order:
            if kind == "single":
                deduped.append(ref)
                continue
            members = grouped[ref]
            if len(members) == 1:
                deduped.append(members[0])
                continue
            members_sorted = sorted(
                members,
                key=lambda item: (
                    -completeness_rank.get(str(item.get("evidence_completeness") or "unknown"), 0),
                    issue_build_context_id(item),
                    str(item.get("obligation_uid") or ""),
                ),
            )
            rep = members_sorted[0]
            affected_builds = sorted(
                {
                    b
                    for item in members_sorted
                    for b in (
                        [issue_build_context_id(item)]
                        + [
                            str(v)
                            for v in (item.get("affected_build_context_ids") or [])
                            if v
                        ]
                    )
                    if b
                }
            )
            eq_uids = sorted(
                {str(item.get("obligation_uid") or "") for item in members_sorted if item.get("obligation_uid")}
            )
            rep["affected_build_context_ids"] = affected_builds
            rep["equivalent_build_count"] = len(affected_builds)
            rep["equivalent_obligation_uids"] = eq_uids
            rep_pack = rep.get("evidence_pack")
            if isinstance(rep_pack, dict):
                rep_pack["affected_build_context_ids"] = list(affected_builds)
                rep_pack["equivalent_build_count"] = len(affected_builds)
            deduped.append(rep)
            rep_uid = str(rep.get("obligation_uid") or "")
            for alias in members_sorted[1:]:
                alias["validation_status"] = "deduplicated_alias"
                alias["candidate_disposition"] = "deduplicated_alias"
                alias["validation_attempted"] = False
                alias["semantic_equivalent_representative_uid"] = rep_uid
                self._candidate_ledger.mark_issue_terminal(
                    alias,
                    disposition="deduplicated_alias",
                    status="deduplicated_alias",
                )
                aliases.append(alias)
        if aliases:
            logger.info(
                "[validation-queue] semantic equivalence coalesced %d duplicate obligation(s) -> %d unique",
                len(aliases),
                len(deduped),
            )
        return deduped, aliases

    @staticmethod
    def _commit_unscoped_validation(run: ValidationRun, issues: list[dict[str, Any]]) -> None:
        if issues:
            run.commit([
                ValidationResult(
                    ValidationKey(
                        issue["obligation_uid"], issue_build_context_id(issue),
                        issue.get("evidence_hash", ""), issue.get("decision_evidence_hash", ""),
                        issue.get("context_signature", ""), "", run.input_revision, "",
                    ),
                    {**issue, "candidate_disposition": "needs_review"}, {}, "observations",
                )
                for issue in issues
            ])

    def _instance_validation_helper(self, scope: InstanceScope) -> Analyzer:
        """A validation helper pinned to one exact instance build scope.

        The post-discovery Validator, tools and rebuttal then run against the
        same precise ``(BuildContext, USR)`` as the entry analysis; the
        unwrapped base index and the project-wide semantic model never
        authorize an instance verdict.
        """

        snapshot = self._validation_semantic_snapshot(scope)
        context = self._instance_semantics_context
        assert context is not None
        helper = Analyzer(
            self.base_config,
            semantic_result=None,
            artifact_reuse_enabled=getattr(self, "_artifact_reuse_enabled", True),
            reproduction_service=getattr(self, "reproduction_service", None),
            code_index=wrap_scoped_code_index(self.code_index, scope),
            snapshot_store=self.snapshot_store,
            user_config=self.user_config,
            force_ignore_history=self.force_ignore_history,
            maintain_mode=self.maintain_mode,
            candidate_ledger=self._candidate_ledger,
            shared_local_pattern_semantics=LocalPatternSemantics(),
            shared_semantic_overlay={},
            llm_clients=self._shared_llm_clients,
            validation_result_cache=(
                None
                if self._scheduler is not None
                and resolve_scan_depth(self.base_config) in {"balanced", "deep"}
                else self._validation_result_cache
            ),
            cancellation_token=self._cancellation_token,
            scheduler=self._scheduler,
            candidate_ir_persistence_lock=self._candidate_ir_persistence_lock,
            decision_fact_cache=self._decision_fact_cache,
            write_root_reports=False,
            defer_validation_to_scan=False,
            project_knowledge_service=self.project_knowledge_service,
            instance_scope=scope,
            instance_semantics_snapshot=snapshot,
            # The enclosing project pass and validation queue perform fresh
            # fail-closed batch currentness checks before and after consuming
            # candidates.  Candidate annotation only needs to prove that it
            # still references the exact frozen snapshot; re-reading YAML,
            # link receipts and include namespaces for every candidate would
            # turn the one-pass scanner back into entry/candidate-scaled IO.
            instance_semantics_current=self._validation_snapshot_is_frozen,
        )
        track_validation_objects(self, helper)
        return helper

    def _scope_index_for_build(self, build_id: str) -> Dict[str, List[InstanceScope]]:
        scopes = self._instance_scopes_by_build.get(build_id) or []
        cache: Dict[str, Tuple[int, int, Dict[str, List[InstanceScope]]]] = getattr(
            self, "_instance_scope_index_cache", None
        )  # type: ignore[assignment]
        if cache is None:
            cache = {}
            self._instance_scope_index_cache = cache
        entry = cache.get(build_id)
        if entry is not None and entry[0] == id(scopes) and entry[1] == len(scopes):
            return entry[2]
        index: Dict[str, List[InstanceScope]] = {}
        for scope in scopes:
            index.setdefault(scope.identity, []).append(scope)
        cache[build_id] = (id(scopes), len(scopes), index)
        return index

    def _scope_for_pending_issue(self, issue: Dict[str, Any]) -> Optional[InstanceScope]:
        """The exact scheduled scope an obligation belongs to, or ``None``."""

        build_id = str(issue.get("build_context_id") or "")
        if not build_id:
            return None
        scope_index = self._scope_index_for_build(build_id)
        requested_scope = str(issue.get("validation_scope_identity") or "")
        if requested_scope:
            matches = scope_index.get(requested_scope)
            # The fast project pass writes this field from the frozen
            # coordinator scope.  A missing or ambiguous identity is never a
            # request to pick the first build member.
            return matches[0] if matches and len(matches) == 1 else None
        aliases = getattr(self, "_instance_entry_owners", {})
        cluster = str(issue.get("validation_cluster_uid") or "")
        if not cluster or not aliases:
            return None
        with self._candidate_ledger._lock:
            record = self._candidate_ledger._records.get(cluster)
            if record is None or not record.occurrences:
                return None
            owners = {aliases.get((row.entry_identity, build_id)) for row in record.occurrences}
            if None in owners or not owners:
                return None
            contexts = {row.context_signature for row in record.occurrences}
            context = str(issue.get("context_signature") or "")
            if not context or context not in contexts or context != record.context_signature:
                return None
        if len(owners) != 1:
            # A shared obligation cannot select the first entry's semantic
            # advisory. Keep it explicitly unvalidated until context splits.
            return None
        owner = next(iter(owners))
        if owner is None:
            return None
        matches = scope_index.get(owner.identity)
        return matches[0] if matches else None

    def _instance_validation_groups(
        self, pending: List[Dict[str, Any]]
    ) -> Tuple[List[Tuple[InstanceScope, List[Dict[str, Any]]]], List[Dict[str, Any]]]:
        grouped: Dict[str, Tuple[InstanceScope, List[Dict[str, Any]]]] = {}
        ungrouped: List[Dict[str, Any]] = []
        for issue in pending:
            scope = self._scope_for_pending_issue(issue)
            if scope is None or scope.build_context_id in getattr(
                self, "_unavailable_instance_builds", {}
            ):
                ungrouped.append(issue)
                continue
            grouped.setdefault(scope.identity, (scope, []))[1].append(issue)
        return [
            (
                grouped[key][0],
                sorted(grouped[key][1], key=self._validation_group_issue_sort_key),
            )
            for key in sorted(grouped)
        ], ungrouped

    @staticmethod
    def _validator_v3_outcome_summary(issues: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Aggregate auditable fact-resolution and verdict transitions."""

        transitions: Dict[str, int] = {}
        fact_completed = 0
        fact_requested = 0
        for issue in issues:
            resolution = issue.get("validator_fact_resolution")
            if isinstance(resolution, dict):
                fact_requested += 1
                if str(resolution.get("status") or "").startswith("completed"):
                    fact_completed += 1
            history = issue.get("validator_pass_history")
            if not isinstance(history, list):
                continue
            normalized = [item for item in history if isinstance(item, dict)]
            for before, after in zip(normalized, normalized[1:]):
                key = "{before_pass}:{before_verdict}->{after_pass}:{after_verdict}".format(
                    before_pass=str(before.get("pass") or "unknown"),
                    before_verdict=str(before.get("verdict") or "unknown"),
                    after_pass=str(after.get("pass") or "unknown"),
                    after_verdict=str(after.get("verdict") or "unknown"),
                )
                transitions[key] = int(transitions.get(key, 0) or 0) + 1
        return {
            "validator_verdict_transitions": dict(sorted(transitions.items())),
            "validator_fact_request_count": fact_requested,
            "validator_fact_resolution_success_count": fact_completed,
            "validator_fact_resolution_success_rate": (
                round(fact_completed / fact_requested, 4) if fact_requested else None
            ),
        }

    @staticmethod
    def _scan_budget_metadata(
        *,
        duration_seconds: float,
        budget_seconds: Optional[float],
        policy: str,
    ) -> Dict[str, Any]:
        try:
            normalized_budget = float(budget_seconds) if budget_seconds is not None else None
        except (TypeError, ValueError):
            normalized_budget = None
        if normalized_budget is not None and normalized_budget <= 0:
            normalized_budget = None
        duration = max(0.0, float(duration_seconds or 0.0))
        exceeded = normalized_budget is not None and duration > normalized_budget
        overrun = max(0.0, duration - normalized_budget) if normalized_budget is not None else 0.0
        return {
            "scan_budget_seconds": normalized_budget,
            "scan_budget_exceeded": exceeded,
            "scan_budget_overrun_seconds": round(overrun, 3),
            "budget_exhaustion_policy": str(policy or "observe"),
        }

    def _run_global_modeling(self, entries: List[FunctionEntry]) -> bool:
        started = time.time()
        logger.info("[global-model] start entries=%d", len(entries))
        try:
            helper = Analyzer(
                self.base_config,
                semantic_result=self.semantic_result,
                artifact_reuse_enabled=getattr(self, "_artifact_reuse_enabled", True),
                reproduction_service=getattr(self, "reproduction_service", None),
                code_index=self.code_index,
                snapshot_store=self.snapshot_store,
                user_config=self.user_config,
                force_ignore_history=self.force_ignore_history,
                maintain_mode=self.maintain_mode,
                candidate_ledger=self._candidate_ledger,
                shared_local_pattern_semantics=self._shared_local_pattern_semantics,
                shared_semantic_overlay=self._shared_semantic_overlay,
                llm_clients=self._shared_llm_clients,
                validation_result_cache=self._validation_result_cache,
                cancellation_token=self._cancellation_token,
                scheduler=self._scheduler,
                decision_fact_cache=self._decision_fact_cache,
                write_root_reports=False,
                project_knowledge_service=self.project_knowledge_service,
            )
            modeler = GlobalModeler.from_analyzer_helpers(
                self.base_config,
                self.code_index,
                self.snapshot_store,
                self.user_config,
                llm_clients=self._shared_llm_clients,
                tools_factory=helper._get_tools,
                tool_policy_factory=helper._tool_policy_for_agent,
                attach_contract=helper._attach_agent_contract,
                scheduler=self._scheduler,
            )
            with bind_cancellation_token(self._cancellation_token):
                self._cancellation_token.raise_if_cancelled()
                stats = modeler.run(entries)
            self._last_global_model_stats = stats.to_dict()
            self.semantic_result = modeler.result
            logger.info(
                "[global-model] end entries=%d reachable=%d modeled=%d cache_hits=%d "
                "deterministic=%d llm=%d failed=%d unresolved_entries=%d "
                "reconciled=%d reconcile_failed=%d duration=%.2fs",
                len(entries),
                stats.reachable_functions,
                stats.modeled_functions,
                stats.cache_hit_functions,
                stats.deterministic_snapshot_count,
                stats.llm_snapshot_count,
                stats.failed_functions,
                stats.unresolved_entry_functions,
                stats.reconciled_functions,
                stats.reconciliation_failures,
                time.time() - started,
            )
            if not stats.stage_complete:
                logger.error(
                    "[global-model] continuing with partial semantics "
                    "failed=%d unresolved_entries=%d reconcile_failed=%d",
                    stats.failed_functions,
                    stats.unresolved_entry_functions,
                    stats.reconciliation_failures,
                )
                return False
            return True
        except CancellationError:
            raise
        except Exception as exc:
            self._last_global_model_stats = {"error": str(exc)}
            logger.exception("[global-model] failed before entry fan-out.")
            return False

    def _uses_scoped_fast_static_pass(self) -> bool:
        """All C/C++ modes share the exact-instance static foundation.

        The historical name/report key is retained for report compatibility;
        depth selects validation and discovery, never static coverage.
        """

        return bool(
            self.base_config.project.language != "java"
            and resolve_scan_depth(self.base_config) in {"fast", "balanced", "deep"}
        )

    def _source_is_in_project(self, source: str) -> bool:
        return source_is_in_project(self.base_config.project.project_root, source)

    def _fast_route_project_body(self, function: str, file_hint: str) -> bool:
        query: Dict[str, Any] = {"max_lines": 1, "warn_missing": False}
        if file_hint:
            query["file_path"] = file_hint
        impl = self.code_index.get_function_impl(function, **query)
        return bool(
            isinstance(impl, dict)
            and self._source_is_in_project(str(impl.get("file") or file_hint or ""))
        )

    def _fast_route_callees(self, function: str) -> Tuple[Tuple[str, str], ...]:
        # Attribution uses the project's navigation graph, including links
        # beyond one compilation unit.
        rows = self.code_index.get_callees(function, limit=1_000_000)
        return tuple(
            (
                str(row.get("name") or row.get("callee_name") or "").strip(),
                str(row.get("filename") or row.get("file") or ""),
            )
            for row in rows or []
            if isinstance(row, dict)
        )

    def _fast_reachability_routes(
        self,
        scoped_entries: Sequence[Tuple[FunctionEntry, Optional[InstanceScope]]],
        function_names: Set[str],
        *,
        project_body: Callable[[str, str], bool],
        callee_rows: Callable[[str], Tuple[Tuple[str, str], ...]],
        is_project_path: Callable[[str], bool],
    ) -> Tuple[Dict[str, List[Dict[str, Any]]], List[Dict[str, Any]]]:
        """Compute entry attribution without using it to drive discovery."""

        routes: Dict[str, List[Dict[str, Any]]] = {}
        unclosed_edges: List[Dict[str, Any]] = []
        project_body_cache: Dict[str, bool] = {}

        def has_project_body(function: str, file_hint: str = "") -> bool:
            if function in project_body_cache:
                return project_body_cache[function]
            try:
                result = project_body(function, file_hint)
            except Exception:
                result = False
            project_body_cache[function] = result
            return result

        for entry, scope in scoped_entries:
            if scope is None:
                continue
            entry_identity = entry.identity_key(self.base_config.project.project_root)
            pending = deque([(entry.function_name, [entry.function_name])])
            seen: Set[str] = set()
            while pending:
                function, call_path = pending.popleft()
                if function in seen:
                    continue
                seen.add(function)
                if function in function_names or has_project_body(function):
                    routes.setdefault(function, []).append(
                        {
                            "entry_identity": entry_identity,
                            "call_path": list(call_path),
                        }
                    )
                try:
                    callees = callee_rows(function)
                except Exception as exc:
                    unclosed_edges.append(
                        {
                            "entry_identity": entry_identity,
                            "caller": function,
                            "callee": "",
                            "reason": f"callee_query:{type(exc).__name__}: {exc}",
                        }
                    )
                    continue
                for callee, declared_file in callees:
                    if not callee or callee in call_path:
                        continue
                    if callee in function_names:
                        pending.append((callee, [*call_path, callee]))
                        continue
                    if has_project_body(callee, declared_file):
                        pending.append((callee, [*call_path, callee]))
                        continue
                    if declared_file and is_project_path(declared_file):
                        unclosed_edges.append(
                            {
                                "entry_identity": entry_identity,
                                "caller": function,
                                "callee": callee,
                                "file": declared_file,
                                "reason": "project_edge_outside_translation_unit",
                            }
                        )
        for values in routes.values():
            values.sort(key=lambda row: (row["entry_identity"], row["call_path"]))
        unique_edges = {
            json.dumps(row, sort_keys=True, ensure_ascii=False): row for row in unclosed_edges
        }
        return routes, [unique_edges[key] for key in sorted(unique_edges)]

    def _fast_link_group_sccs(self, function_names: Set[str]) -> List[List[str]]:
        """Build the current link-group call graph and return stable SCCs."""

        adjacency: Dict[str, Set[str]] = {name: set() for name in function_names}
        for caller in sorted(function_names):
            try:
                rows = self.code_index.get_callees(caller, limit=1_000_000)
            except Exception:
                rows = []
            for row in rows or []:
                if not isinstance(row, dict):
                    continue
                callee = str(row.get("name") or row.get("callee_name") or "").strip()
                if callee in function_names:
                    adjacency[caller].add(callee)

        index = 0
        indices: Dict[str, int] = {}
        lowlinks: Dict[str, int] = {}
        stack: List[str] = []
        on_stack: Set[str] = set()
        components: List[List[str]] = []

        def visit(node: str) -> None:
            nonlocal index
            indices[node] = index
            lowlinks[node] = index
            index += 1
            stack.append(node)
            on_stack.add(node)
            for target in sorted(adjacency[node]):
                if target not in indices:
                    visit(target)
                    lowlinks[node] = min(lowlinks[node], lowlinks[target])
                elif target in on_stack:
                    lowlinks[node] = min(lowlinks[node], indices[target])
            if lowlinks[node] != indices[node]:
                return
            component: List[str] = []
            while stack:
                current = stack.pop()
                on_stack.remove(current)
                component.append(current)
                if current == node:
                    break
            components.append(sorted(component))

        for function in sorted(function_names):
            if function not in indices:
                visit(function)
        return sorted(components, key=lambda values: (values[0] if values else "", len(values)))

    @staticmethod
    def _project_link_group_semantics(
        *,
        target_id: str,
        member_build_context_ids: Sequence[str],
        base_semantics: LocalPatternSemantics,
        semantics_by_build: Sequence[LocalPatternSemantics],
        ambiguous_symbols: Iterable[Tuple[str, str]] = (),
    ) -> Tuple[LocalPatternSemantics, List[Dict[str, Any]]]:
        """Compile exact cross-TU effects for one closed native link record.

        A contract's ``build_context_id`` identifies the TU that proved the
        wrapper implementation; it is not the caller TU.  Within a real link
        record, an exact native USR can therefore be consumed by another
        member.  The projection is intentionally local to this graph unit and
        retains the USR, file and signature.  Unknown identities and contracts
        from any other build remain unavailable, so this never becomes a
        name-level or cross-variant grant.
        """

        members = {str(value) for value in member_build_context_ids if str(value)}
        ambiguous = set(ambiguous_symbols)
        projected = deepcopy(base_semantics)
        projected.contracts.shadowed_symbols.update(name for name, _ in ambiguous)
        source_contracts = [
            contract
            for semantics in semantics_by_build
            for contract in semantics.contracts.contracts
            if str(contract.symbol.build_context_id or "")
        ]
        source_pairs = [
            pair
            for semantics in semantics_by_build
            for pair in semantics.contracts.pairs
            if str(pair.acquire.build_context_id or "") or str(pair.release.build_context_id or "")
        ]
        # Retain the base TU's system/name-level catalog and shadow decisions,
        # but replace every build-scoped contract with its exact-USR link-local
        # projection.  Keeping both forms would make the same symbol appear as
        # two identities while the base BuildContext is bound.
        projected.contracts.contracts = [
            contract
            for contract in projected.contracts.contracts
            if not str(contract.symbol.build_context_id or "")
            and (contract.symbol.name, contract.symbol.usr) not in ambiguous
        ]
        projected.contracts.pairs = [
            pair
            for pair in projected.contracts.pairs
            if not str(pair.acquire.build_context_id or "")
            and not str(pair.release.build_context_id or "")
            and (pair.acquire.name, pair.acquire.usr) not in ambiguous
            and (pair.release.name, pair.release.usr) not in ambiguous
        ]
        records: List[Dict[str, Any]] = []

        def project_symbol(symbol: Any) -> Any:
            build_id = str(getattr(symbol, "build_context_id", "") or "")
            if (symbol.name, symbol.usr) in ambiguous:
                return None
            if not build_id:
                return symbol
            if build_id not in members or not str(getattr(symbol, "usr", "") or ""):
                return None
            return replace(symbol, build_context_id="")

        for contract in source_contracts:
            symbol = project_symbol(contract.symbol)
            if symbol is None:
                continue
            pair_symbols = []
            invalid_pair = False
            for pair_symbol in contract.pairs:
                value = project_symbol(pair_symbol)
                if value is None:
                    invalid_pair = True
                    break
                pair_symbols.append(value)
            if invalid_pair:
                continue
            verification = dict(contract.verification or {})
            original_build = str(contract.symbol.build_context_id or "")
            if original_build:
                verification.update(
                    {
                        "link_group_projection": "closed_exact_usr",
                        "link_group_id": target_id,
                        "definition_build_context_id": original_build,
                    }
                )
            value = replace(
                contract,
                symbol=symbol,
                pairs=tuple(pair_symbols),
                verification=verification,
            )
            projected.contracts.add(value)
            projected.add_api(contract.role, symbol.name, contract.source)
            if original_build:
                records.append(
                    {
                        "link_group_id": target_id,
                        "definition_build_context_id": original_build,
                        "name": symbol.name,
                        "usr": symbol.usr,
                        "role": contract.role,
                    }
                )

        for pair in source_pairs:
            acquire = project_symbol(pair.acquire)
            release = project_symbol(pair.release)
            if acquire is None or release is None:
                continue
            value = replace(pair, acquire=acquire, release=release)
            if value not in projected.contracts.pairs:
                projected.contracts.pairs.append(value)
        return projected, records

    @timed("static_candidate_pass_s")
    def _run_scoped_fast_static_pass(
        self,
        scoped_entries: Sequence[Tuple[FunctionEntry, Optional[InstanceScope]]],
    ) -> None:
        """Collect C/C++ fast candidates once per exact function instance.

        Buffer findings by compilation context. Publish healthy contexts and
        report incomplete units separately so deep discovery can reuse their peers.
        """

        started = time.monotonic()
        state: Dict[str, Any] = {
            "schema": "zscope.fast-static-scan.v1",
            "cache_schema": _FAST_STATIC_CACHE_SCHEMA,
            "enabled": True,
            "activated": False,
            "status": "running",
            "unique_function_instances": 0,
            **build_telemetry(),
            "planned_build_contexts": [],
            "completed_build_contexts": [],
            "link_coverage": {
                "observed_targets": [],
                "covered_build_contexts": [],
                "uncovered_build_contexts": [],
                "unclosed_edges": [],
            },
            "backend_health": {
                "degraded": False,
                "degraded_units": [],
                "by_build_context": {},
            },
            "candidate_funnel": {
                "raw": 0,
                "dedup": 0,
                "v0": 0,
                "llm": 0,
                "confirmed": 0,
                "rejected": 0,
                "needs_review": 0,
            },
            "validation_obligations": builtin_obligation_coverage(),
            "planning_gaps": [
                dict(item)
                for item in (getattr(self, "_fast_project_scope_gaps", []) or [])
                if isinstance(item, dict)
            ],
            "failures": [],
            "unsupported_capabilities": [],
            "semantic_catalog": {},
            "project_semantics": {},
            "timings_seconds": {},
        }
        self._fast_static_scan_state = state
        effective_rules = self.base_config.effective_rules
        state["rule_execution"]["declared_fact_prerequisites"] = {
            rule_state.descriptor.id: list(rule_state.descriptor.required_capabilities)
            for rule_state in effective_rules.rules
            if rule_state.state == "enabled"
        }
        cache_root, cache_reason = fast_static_cache_root(self.base_config.project.project_root)
        if cache_root is None:
            state["cache"]["status"] = "unavailable"
            state["cache"]["reason"] = cache_reason
        else:
            state["cache"]["status"] = "enabled"
        self._cancellation_token.raise_if_cancelled()
        by_build: Dict[str, List[Tuple[FunctionEntry, InstanceScope]]] = {}
        for entry, scope in scoped_entries:
            if scope is not None:
                by_build.setdefault(scope.build_context_id, []).append((entry, scope))
        representatives: Dict[str, InstanceScope] = {
            build_id: rows[0][1] for build_id, rows in by_build.items() if rows
        }
        semantics_context = getattr(self, "_instance_semantics_context", None)
        for scope in list(getattr(semantics_context, "scopes", {}).values()):
            if isinstance(scope, InstanceScope) and scope.build_context_id:
                representatives.setdefault(scope.build_context_id, scope)
                existing = self._instance_scopes_by_build.setdefault(scope.build_context_id, [])
                if all(item.identity != scope.identity for item in existing):
                    existing.append(scope)
        buffered: List[Tuple[Analyzer, Dict[str, Any], List[Dict[str, Any]]]] = []
        project_routes: Dict[str, List[Dict[str, Any]]] = {}
        all_builds = set(getattr(self, "_fast_project_build_context_ids", []) or representatives)
        state["planned_build_contexts"] = sorted(all_builds)

        # Freeze the two semantic authorities into the scan report before any
        # candidate is emitted.  The project document is already immutable in
        # InstanceSemanticsContext; parsing these canonical bytes cannot race a
        # reviewer edit.  Catalog completeness is an additive gate and never
        # inferred from the number of call sites seen in this run.
        from ..config.project_semantics import EFFECT_CONSUMERS, semantics_readiness
        from ..semantics.c_linux_catalog import catalog_audit, classified_names

        catalog = catalog_audit()
        state["semantic_catalog"] = {
            key: deepcopy(value) for key, value in catalog.items() if key != "records"
        }
        state["semantic_catalog"].setdefault(
            "classified_interfaces", len(catalog.get("records") or [])
        )
        state["semantic_catalog"]["observed_unclassified_system_interfaces"] = []
        state["semantic_catalog"]["complete"] = not any(
            catalog.get(key)
            for key in (
                "active_missing_abi",
                "active_missing_source",
                "active_missing_consumer",
                "unaudited",
            )
        )
        catalog_classified_names = classified_names()
        observed_system_interfaces: Set[str] = set()
        if semantics_context is not None:
            project_document = json.loads(bytes(semantics_context.effective_project_document))
            readiness = semantics_readiness(
                project_document,
                project_root=Path(self.base_config.project.project_root),
            )
            rebind_audit = dict(semantics_context.project_semantics_rebind)
            reviewed_contracts: List[Dict[str, Any]] = []
            for row in project_document.get("interfaces", []) or []:
                if not isinstance(row, dict) or row.get("status") != "confirmed":
                    continue
                reviewed_contracts.append(
                    {
                        "id": str(row.get("id") or ""),
                        "primitive": bool(row.get("primitive")),
                        "basis": str(row.get("basis") or ""),
                        "selector": deepcopy(row.get("selector") or {}),
                        "effects": [
                            {
                                "role": str(effect.get("role") or ""),
                                "consumer_adapters": list(
                                    EFFECT_CONSUMERS.get(str(effect.get("role") or ""), ())
                                ),
                            }
                            for effect in row.get("effects", []) or []
                            if isinstance(effect, dict)
                        ],
                    }
                )
            state["project_semantics"] = {
                **readiness.to_dict(),
                "ready": readiness.ready and bool(rebind_audit.get("ready")),
                "path": str(semantics_context.workbook_path),
                "sha256": str(semantics_context.workbook.workbook_sha256),
                "current_rebind": rebind_audit,
                "confirmed_contracts": reviewed_contracts,
                "automatic_by_build": {
                    build: {
                        "schema": data.get("schema"),
                        "contracts": len(data.get("contracts", [])),
                        "units": data.get("units", []),
                        "inventory_gaps": data.get("inventory_gaps", []),
                        "linked_imports": data.get("linked_imports", 0),
                        "link_gaps": data.get("link_gaps", []),
                        "derivation_attempts": data.get("derivation_attempts", 0),
                        "llm_calls": 0,
                        "complete_coverage_proven": False,
                    }
                    for build, snapshot in {
                        snap.scope.build_context_id: snap
                        for snap in semantics_context.snapshots.values()
                    }.items()
                    for data in (
                        json.loads(bytes(snapshot.effect_payload)).get("automatic_derivation", {}),
                    )
                },
                "dispatchers": {
                    status: sum(
                        1
                        for row in project_document.get("dispatchers", []) or []
                        if isinstance(row, dict) and row.get("status") == status
                    )
                    for status in ("pending", "confirmed", "rejected", "stale")
                },
                "function_pointer_bindings": {
                    status: sum(
                        1
                        for row in project_document.get("function_pointer_bindings", []) or []
                        if isinstance(row, dict) and row.get("status") == status
                    )
                    for status in ("pending", "confirmed", "rejected", "stale")
                },
            }

        # Link records remain the only cross-TU ownership authority.  Graph
        # view and batch rules are delegated to one real link-group unit when
        # the record closes over every current member.  Unlinked builds retain
        # one exact TU graph unit; they are also reported as a qualification
        # gap rather than being promoted to a fabricated project graph.
        covered_builds: Set[str] = set()
        link_receipts_by_build: Dict[str, List[Dict[str, Any]]] = {}
        link_groups: List[Dict[str, Any]] = []
        linked = None
        linked_factory = None
        try:
            linked_factory = getattr(self.code_index, "linked_targets", None)
            linked = linked_factory() if callable(linked_factory) else None
            for target in list(getattr(linked, "targets", []) or []):
                if not isinstance(target, dict):
                    continue
                raw_receipt = target.get("receipt")
                receipt: Dict[str, Any] = dict(raw_receipt) if isinstance(raw_receipt, dict) else {}
                target_id = str(receipt.get("target_id") or "")
                if target_id:
                    state["link_coverage"]["observed_targets"].append(target_id)
                target_members = {str(item) for item in (target.get("members") or []) if item}
                covered_builds.update(target_members)
                if target_members:
                    link_groups.append(
                        {
                            "target_id": target_id or f"link-target-{len(link_groups) + 1}",
                            "members": sorted(target_members),
                            "receipt": receipt,
                        }
                    )
                for member in target_members:
                    link_receipts_by_build.setdefault(member, []).append(
                        {
                            "receipt": receipt,
                            "members": sorted(target_members),
                        }
                    )
        except Exception as exc:
            state["link_coverage"]["diagnostic"] = f"{type(exc).__name__}: {exc}"
        state["link_coverage"]["covered_build_contexts"] = sorted(all_builds & covered_builds)
        state["link_coverage"]["uncovered_build_contexts"] = sorted(all_builds - covered_builds)
        linked_graph_builds = {
            str(member)
            for group in link_groups
            if len(group.get("members") or []) > 1
            and set(str(value) for value in group.get("members") or []).issubset(representatives)
            for member in group.get("members") or []
        }
        linked_target_builds = {
            str(member)
            for target in list(getattr(linked, "targets", []) or [])
            if isinstance(target, dict) and len(target.get("members") or ()) > 1
            for member in (target.get("members") or ())
            if str(member) in representatives
        }
        use_usr_fallback = (
            not link_groups
            and not getattr(linked, "diagnostics", [])
            and len(representatives) <= 64
        )
        keep_all_builds = use_usr_fallback or resolve_scan_depth(self.base_config) == "deep"
        cross_tu_builds: Set[str] = (
            set(representatives)
            if keep_all_builds
            else (linked_graph_builds | linked_target_builds)
        )
        streamed_unlinked_builds = [
            bid for bid in sorted(representatives) if bid not in cross_tu_builds
        ]
        semantic_build_groups: Dict[str, List[str]] = {}
        semantic_id_by_build: Dict[str, str] = {}
        if len(streamed_unlinked_builds) > 1:
            contexts_getter = getattr(self.code_index, "get_build_contexts", None)
            ctx_by_build: Dict[str, Mapping[str, Any]] = {}
            if callable(contexts_getter):
                try:
                    raw_contexts = contexts_getter() or {}
                except Exception:
                    raw_contexts = {}
                ctx_iter = (
                    raw_contexts.values()
                    if isinstance(raw_contexts, Mapping)
                    else raw_contexts
                    if isinstance(raw_contexts, (list, tuple))
                    else ()
                )
                for ctx in ctx_iter:
                    if isinstance(ctx, Mapping) and ctx.get("build_context_id"):
                        ctx_by_build[str(ctx["build_context_id"])] = ctx
            by_sem_key: Dict[Tuple[str, str], str] = {}
            deduped_streamed: List[str] = []
            for bid in streamed_unlinked_builds:
                sem_id = semantic_build_context_id(ctx_by_build.get(bid, {}))
                if sem_id:
                    semantic_id_by_build[bid] = sem_id
                snap_policy = ""
                if sem_id:
                    try:
                        snap = self._frozen_instance_semantic_snapshot(representatives[bid])
                        wb = str(getattr(snap, "workbook_sha256", "") or "")
                        pol = str(getattr(snap, "authority_policy", "") or "")
                        snap_policy = f"{wb}|{pol}"
                    except Exception:
                        snap_policy = ""
                if sem_id and snap_policy:
                    group_key = (sem_id, snap_policy)
                    rep_bid = by_sem_key.get(group_key)
                    if rep_bid is None:
                        by_sem_key[group_key] = bid
                        semantic_build_groups[bid] = [bid]
                        deduped_streamed.append(bid)
                    else:
                        semantic_build_groups[rep_bid].append(bid)
                else:
                    deduped_streamed.append(bid)
            skipped_equiv = len(streamed_unlinked_builds) - len(deduped_streamed)
            if skipped_equiv:
                state["semantic_build_dedup"] = {
                    "equivalent_builds_skipped": skipped_equiv,
                    "equivalent_groups": sum(
                        1 for members in semantic_build_groups.values() if len(members) > 1
                    ),
                }
                logger.info(
                    "[fast-static] semantic build equivalence skipped %d output-only duplicate TU(s) (%d -> %d)",
                    skipped_equiv,
                    len(streamed_unlinked_builds),
                    len(deduped_streamed),
                )
            streamed_unlinked_builds = deduped_streamed
        build_runtime: Dict[str, Dict[str, Any]] = {}
        prepared_builds: Set[str] = set()
        all_project_functions: Set[str] = set()
        streamed_unlinked_occurrences: Dict[
            Tuple[str, str, str],
            List[Tuple[str, Any, Mapping[str, Any], InstanceScope]],
        ] = {}
        streamed_unlinked_counts: Dict[Tuple[str, str, str], int] = {}
        streamed_unlinked_meta: Dict[str, Dict[str, Any]] = {}
        shared_registrar: Optional[Analyzer] = None
        def _release_scoped_index(index_obj: Any) -> None:
            backing = getattr(index_obj, "__dict__", None)
            if not isinstance(backing, dict):
                return
            for key in ("_program_rows", "_fact_queries", "_scope_gaps"):
                container = backing.get(key)
                if isinstance(container, (dict, list)):
                    container.clear()

        def record_build_failure(build: str, exc: Exception) -> None:
            build_runtime.pop(build, None)
            prepared_builds.discard(build)
            logger.exception("[fast-static] build context %s failed", build)
            state["failures"].append(
                {"build_context_id": build, "reason": f"{type(exc).__name__}: {exc}"}
            )

        ordered_routes = OrderedBuildRoutes(
            project_routes, all_project_functions, state["link_coverage"]["unclosed_edges"]
        )
        project_body = lru_cache(maxsize=32768)(self._fast_route_project_body)
        callee_rows = lru_cache(maxsize=32768)(self._fast_route_callees)
        is_project_path = lru_cache(maxsize=32768)(self._source_is_in_project)

        def stage_routes(
            build: str,
            entries_for_build: Sequence[Tuple[FunctionEntry, InstanceScope]],
            function_names: Set[str],
        ) -> RouteRows:
            discovered, unclosed = self._fast_reachability_routes(
                [(entry, scope) for entry, scope in entries_for_build],
                function_names,
                project_body=project_body,
                callee_rows=callee_rows,
                is_project_path=is_project_path,
            )
            return ordered_routes.stage(build, function_names, discovered, unclosed)

        def collect_routes(
            entries_for_build: Sequence[Tuple[FunctionEntry, InstanceScope]],
            function_names: Set[str],
        ) -> RouteRows:
            routes = stage_routes("", entries_for_build, function_names)
            ordered_routes.commit("")
            return routes

        def plan_worker_routes(build: str, function_names: Set[str]) -> RouteRows:
            return stage_routes(build, by_build.get(build, ()), function_names)

        runner = FastStaticBuildRunner(
            config=self.base_config,
            code_index=self.code_index,
            state=state,
            cache_root=cache_root,
            materialize=lambda scope: materialize_effect_semantics(
                self._frozen_instance_semantic_snapshot(scope)
            ),
            make_helper=self._instance_validation_helper,
            cancellation_token=self._cancellation_token,
            collect_routes=collect_routes,
            record_build_failure=record_build_failure,
            linked_graph_builds=linked_graph_builds,
            link_receipts_by_build=link_receipts_by_build,
            linked_factory=linked_factory,
        )
        runner.validation_scopes = self._instance_scopes_by_build
        runner.prepared_builds = prepared_builds
        runner.observed_system_interfaces = observed_system_interfaces
        used_status_link_targets = runner.used_status_link_targets

        def _prepare_build_runtime(build_context_id: str) -> Optional[Dict[str, Any]]:
            return runner.prepare(
                build_context_id,
                by_build.get(build_context_id, ()),
                representatives[build_context_id],
            )

        def buffer_candidates(
            scope: InstanceScope,
            identity: str,
            merged: List[Dict[str, Any]],
            helper: Optional[Analyzer] = None,
        ) -> None:
            nonlocal shared_registrar
            if not merged:
                return
            if shared_registrar is None:
                shared_registrar = helper or self._instance_validation_helper(scope)
            buffered.append(
                (
                    shared_registrar,
                    {
                        "candidate_ledger": self._candidate_ledger,
                        "entry_identity": identity,
                        "run_id": self.run_id,
                    },
                    merged,
                )
            )

        def finish_build(
            build_context_id: str, runtime: Dict[str, Any], groups: List[CandidateGroup]
        ) -> None:
            merged = runner.finish(build_context_id, runtime, groups)
            if merged:
                buffer_candidates(
                    runtime["representative_scope"],
                    runtime["representative_identity"],
                    merged,
                    runtime["helper"],
                )

        def _execute_build_runtime(
            build_context_id: str,
            runtime: Dict[str, Any],
            *,
            access_peers: LinkedAccessScopes,
            exact_callees: StatusCalleeFacts,
            lock_registries: Dict[str, Any],
        ) -> None:
            groups = runner.execute_local(
                build_context_id,
                runtime,
                access_peers=access_peers,
                exact_callees=exact_callees,
                lock_registries=lock_registries,
            )
            if groups is not None:
                finish_build(build_context_id, runtime, groups)

        preloader = getattr(self.code_index, "preload_build_facts", None)
        total_builds = len(representatives)
        processed_builds = 0
        initial_gaps: Dict[str, Set[str]] = {}
        for gap in state["planning_gaps"]:
            if gap.get("build_context_id") and gap.get("usr"):
                initial_gaps.setdefault(gap["build_context_id"], set()).add(gap["usr"])

        def retain_factory_views(
            build: str, runtime: Dict[str, Any], *, count_occurrences: bool
        ) -> None:
            kept = False
            for occurrence, view, facts, scope in unlinked_occurrences(runtime):
                if count_occurrences:
                    streamed_unlinked_counts[occurrence] = (
                        streamed_unlinked_counts.get(occurrence, 0) + 1
                    )
                if maybe_unlinked_factory_view(view):
                    streamed_unlinked_occurrences.setdefault(occurrence, []).append(
                        (build, view, facts, scope)
                    )
                    kept = True
            if kept:
                streamed_unlinked_meta[build] = {
                    key: runtime[key]
                    for key in (
                        "representative_scope",
                        "representative_identity",
                        "helper",
                        "semantics",
                        "overlay",
                    )
                }
            _release_scoped_index(runtime["scoped_index"])
            _release_scoped_index(runtime["helper"].code_index)

        def run_streamed_in_owner(build: str) -> None:
            with (
                input_validation_pass(),
                preloader(build) if callable(preloader) else nullcontext(),
            ):
                runtime = _prepare_build_runtime(build)
                if runtime is None:
                    return
                groups = runner.execute_unlinked(build, runtime, initial_gaps.get(build, ()))
                if groups is not None:
                    finish_build(build, runtime, groups)
                retain_factory_views(build, runtime, count_occurrences=True)

        def make_task(build: str) -> Optional[BuildTask]:
            scope = representatives[build]
            try:
                effect_payload = _effect_payload_for_static_worker(
                    self._frozen_instance_semantic_snapshot(scope)
                )
            except ValueError:
                return None
            return BuildTask(
                scope.to_payload(),
                tuple(
                    (
                        FunctionEntry(
                            entry.function_name,
                            file_path=entry.file_path,
                            signature=entry.signature,
                        ),
                        entry_scope.to_payload(),
                    )
                    for entry, entry_scope in by_build.get(build, ())
                ),
                effect_payload,
                tuple(sorted(initial_gaps.get(build, ()))),
                tuple(link_receipts_by_build.get(build, ())),
            )

        def merge_worker_result(build: str, result: BuildResult) -> bool:
            scope = representatives[build]
            entries_for_build = by_build.get(build, ())
            scopes = [scope_from_payload(payload) for payload in result.validation_scopes]
            if result.build_context_id != build or any(
                item.build_context_id != build for item in scopes
            ):
                return False
            helper: Optional[Analyzer] = None
            if result.unlinked_factory_hit:
                # Replay only the native graph views retained by the
                # project-wide C++ factory cleanup pass.
                with (
                    input_validation_pass(),
                    preloader(build) if callable(preloader) else nullcontext(),
                ):
                    factory_helper = self._instance_validation_helper(scope)
                    replay = FastStaticBuildRunner(
                        config=self.base_config,
                        code_index=self.code_index,
                        state=build_telemetry(),
                        cache_root=cache_root,
                        materialize=runner.materialize,
                        make_helper=lambda _: factory_helper,
                        cancellation_token=self._cancellation_token,
                        collect_routes=lambda *_: {},
                        record_build_failure=lambda _build, _exc: None,
                        linked_graph_builds=set(),
                        link_receipts_by_build={},
                        linked_factory=linked_factory,
                    )
                    factory_runtime = replay.prepare(build, entries_for_build, scope)
                if factory_runtime is None:
                    return False
                retain_factory_views(build, factory_runtime, count_occurrences=False)
                helper = factory_helper
            ordered_routes.commit(build)
            for occurrence, count in result.occurrence_counts.items():
                streamed_unlinked_counts[occurrence] = (
                    streamed_unlinked_counts.get(occurrence, 0) + count
                )
            merge_build_telemetry(state, result.telemetry)
            runner.seen_units.update(result.seen_units)
            observed_system_interfaces.update(result.observed_system_interfaces)
            used_status_link_targets[build] = result.used_status_link_targets
            prepared_builds.add(build)
            validation_scopes = self._instance_scopes_by_build.setdefault(build, [])
            known = {existing.identity for existing in validation_scopes}
            validation_scopes.extend(item for item in scopes if item.identity not in known)
            if result.merged_candidates:
                _, identity = runner.representative_entry(build, entries_for_build, scope)
                buffer_candidates(scope, identity, result.merged_candidates, helper)
            return True

        workers = admitted_fast_static_workers(
            len(streamed_unlinked_builds), self.base_config.concurrency.fast_static_workers
        )
        if streamed_unlinked_builds:
            logger.info(
                "[fast-static] unlinked_builds=%d fast_static_workers=%d configured_limit=%s",
                len(streamed_unlinked_builds), workers,
                self.base_config.concurrency.fast_static_workers or "auto",
            )
        worker_init = (
            WorkerInitConfig.from_scan(
                self.base_config,
                self.code_index,
                cache_root,
                revision=self._candidate_ledger.revision,
            )
            if workers > 1
            else None
        )

        # Phase 1 gives workers the ordered route prefix before candidate
        # annotation. The owner publishes each finished build in that order.
        streamed = (
            ordered_build_results(
                streamed_unlinked_builds,
                make_task,
                worker_init,
                workers,
                self._cancellation_token,
                plan_routes=plan_worker_routes,
                commit_result=merge_worker_result,
                reset_routes=ordered_routes.reset,
            )
            if worker_init is not None
            else ((build, None, 1) for build in streamed_unlinked_builds)
        )
        with closing(streamed):
            for build_context_id, result, active_workers in streamed:
                self._cancellation_token.raise_if_cancelled()
                if result is None:
                    run_streamed_in_owner(build_context_id)
                processed_builds += 1
                if processed_builds % 50 == 0:
                    runner.shared_source_cache.clear()
                    runner.shared_bytes_cache.clear()
                    gc.collect()
                    available = resource_limits()["available_memory_bytes"]
                    tree_rss = process_tree_rss(os.getpid())
                    logger.info(
                        "[fast-static] streamed %d/%d builds (workers=%d dedup_candidates=%d "
                        "unlinked_kept=%d avail_mb=%s tree_rss_mb=%s) elapsed=%.1fs",
                        processed_builds,
                        total_builds,
                        active_workers,
                        state["candidate_funnel"]["dedup"],
                        len(streamed_unlinked_meta),
                        available // 1024**2 if available is not None else "unknown",
                        tree_rss // 1024**2 if tree_rss is not None else "unknown",
                        time.monotonic() - started,
                    )

        # Phase 2: Prepare and execute multi-TU linked builds together so cross-TU
        # access peers, status callees, lock registries, and link-group graph rules
        # observe every closed member build.
        for build_context_id in sorted(cross_tu_builds):
            with (
                input_validation_pass(),
                preloader(build_context_id) if callable(preloader) else nullcontext(),
            ):
                runtime = _prepare_build_runtime(build_context_id)
            if runtime is not None:
                build_runtime[build_context_id] = runtime

        gap_usrs_by_build: dict[str, set[str]] = {}
        for gap in state["planning_gaps"]:
            if gap.get("build_context_id") and gap.get("usr"):
                gap_usrs_by_build.setdefault(gap["build_context_id"], set()).add(gap["usr"])

        lock_registries = {
            build: runtime["semantics"].contracts for build, runtime in build_runtime.items()
        }
        access_peers = LinkedAccessScopes(
            (row[4] for runtime in build_runtime.values() for row in runtime["function_work"]),
            getattr(linked, "targets", ())
            if not state["link_coverage"].get("diagnostic")
            and all(row.get("status") == "current" for row in getattr(linked, "diagnostics", ()))
            else (),
            set(build_runtime),
        )
        exact_callees = StatusCalleeFacts(
            (row[4] for runtime in build_runtime.values() for row in runtime["function_work"]),
            link_targets=(
                getattr(linked, "targets", ())
                if not state["link_coverage"].get("diagnostic")
                else ()
            ),
            link_diagnostics=getattr(linked, "diagnostics", ()),
            healthy_builds=set(build_runtime),
            gap_usrs_by_build=gap_usrs_by_build,
        )

        for build_context_id in sorted(build_runtime):
            with input_validation_pass():
                _execute_build_runtime(
                    build_context_id,
                    build_runtime[build_context_id],
                    access_peers=access_peers,
                    exact_callees=exact_callees,
                    lock_registries=lock_registries,
                )
            processed_builds += 1
        runner.shared_source_cache.clear()
        runner.shared_bytes_cache.clear()
        logger.info(
            "[fast-static] finished %d/%d builds (streamed=%d linked=%d dedup=%d) elapsed=%.1fs",
            processed_builds,
            total_builds,
            len(streamed_unlinked_builds),
            len(build_runtime),
            state["candidate_funnel"]["dedup"],
            time.monotonic() - started,
        )

        # A final executable link is not always available for pre-MR library
        # scans.  Preserve that formal coverage gap, but still join the one
        # narrow lifecycle shape whose source identities are independently
        # exact: a C++ ``new`` factory feeds a returned aggregate member, a
        # constructor stores the aggregate, and the matching destructor omits
        # that member while cleaning a sibling.  Do not run the general graph
        # suite here; every other cross-TU rule remains link-record gated.
        unlinked_started = time.monotonic()
        prepared_occurrences: Dict[
            Tuple[str, str, str],
            List[Tuple[str, Any, Mapping[str, Any], InstanceScope]],
        ] = {
            key: list(rows)
            for key, rows in streamed_unlinked_occurrences.items()
            if streamed_unlinked_counts.get(key, 0) == len(rows)
        }
        for runtime_build_id, runtime in build_runtime.items():
            if runtime_build_id in linked_graph_builds:
                continue
            scopes_by_usr = runtime["scopes_by_usr"]
            for view, facts in runtime.get("prepared_graph_views") or []:
                scope = scopes_by_usr.get(view.usr)
                if not isinstance(scope, InstanceScope):
                    continue
                occurrence_key = (str(view.name), str(view.file_path), str(view.signature))
                streamed_unlinked_counts[occurrence_key] = (
                    streamed_unlinked_counts.get(occurrence_key, 0) + 1
                )
                prepared_occurrences.setdefault(occurrence_key, []).append(
                    (runtime_build_id, view, facts, scope)
                )
        # The same source/signature appearing in multiple BuildContexts is a
        # variant ambiguity, not a wildcard.  Exclude it rather than mixing
        # evidence across compiler variants.
        unique_unlinked = [
            rows[0]
            for key, rows in prepared_occurrences.items()
            if len(rows) == 1 and streamed_unlinked_counts.get(key, 1) == 1
        ]
        has_any_unique_unlinked = bool(unique_unlinked) or any(
            count == 1 for count in streamed_unlinked_counts.values()
        )
        if has_any_unique_unlinked:
            unlinked_runtime_lookup = {**streamed_unlinked_meta, **build_runtime}
            project_findings: List[Dict[str, Any]] = []
            if unique_unlinked:
                first_build = unique_unlinked[0][0]
                first_runtime = unlinked_runtime_lookup[first_build]
                project_graph = GraphCandidateGenerator(
                    wrap_scoped_code_index(
                        self.code_index,
                        first_runtime["representative_scope"],
                    ),
                    first_runtime["semantics"],
                    semantic_overlay=first_runtime["overlay"],
                    rule_policy=self.base_config.effective_rules.policy,
                    restrict_to_semantics=True,
                )
                project_findings = project_graph.generate_unlinked_factory_cleanup_candidates(
                    [(view, facts) for _build, view, facts, _scope in unique_unlinked]
                )
            unlinked_owners = {
                (build, view.usr): (build, scope) for build, view, _facts, scope in unique_unlinked
            }
            project_unit_id = _fast_analysis_unit_id(
                "project-unlinked", "factory-member-lifecycle"
            )
            annotated_project: List[Dict[str, Any]] = []
            for issue in project_findings:
                sink_owner = unlinked_owners.get(
                    (str(issue.get("build_context_id") or ""), str(issue.get("function_usr") or ""))
                )
                if sink_owner is None:
                    continue
                sink_build, sink_scope = sink_owner
                runtime = unlinked_runtime_lookup[sink_build]
                helper = runtime["helper"]
                evidence_pack = issue.get("evidence_pack")
                if isinstance(evidence_pack, dict):
                    path = evidence_pack.get("path")
                    path = path if isinstance(path, dict) else {}
                    participating = []
                    for key in (
                        "factory_function",
                        "constructor_function",
                        "destructor_function",
                    ):
                        function_name = str(path.get(key) or "")
                        matches = [
                            {
                                "function": function_name,
                                "build_context_id": build,
                                "usr": scope.usr,
                                "file": str(view.file_path),
                            }
                            for build, view, _facts, scope in unique_unlinked
                            if str(view.name) == function_name
                            and [build, scope.usr] == path.get(key + "_identity")
                        ]
                        participating.extend(matches)
                    evidence_pack["cross_build_contexts"] = participating
                    evidence_pack["linkage"] = {
                        "status": "unverified",
                        "reason": "final_link_record_missing",
                        "formal_proof": False,
                        "source_identities_exact": True,
                    }
                issue["build_context_id"] = sink_build
                issue["analysis_unit_id"] = project_unit_id
                issue["validation_scope_identity"] = sink_scope.identity
                issue["reachability_attribution"] = {
                    "status": "unknown",
                    "reachable": None,
                    "entries": [],
                    "call_paths": [],
                    "coverage_gap": "final_link_record_missing",
                }
                issue["entry_identity"] = runtime["representative_identity"]
                issue["fast_static_scan_v1"] = True
                issue["unlinked_project_observation"] = True
                annotated_project.extend(
                    helper._annotate_candidate_issues(
                        [issue],
                        checker=helper._graph_candidate_checker(),
                        path_kind="fast_project_unlinked_factory_lifecycle",
                    )
                )
            project_candidates = dedupe_rule_candidates(annotated_project)
            if project_candidates:
                sink_build = str(project_candidates[0].get("build_context_id") or "")
                runtime = unlinked_runtime_lookup[sink_build]
                state["candidate_funnel"]["raw"] += len(annotated_project)
                state["candidate_funnel"]["dedup"] += len(project_candidates)
                emitted = state["rule_execution"]["emitted_by_rule"]
                for issue in project_candidates:
                    rule_id = str(issue.get("rule_id") or issue.get("rule") or "")
                    if rule_id:
                        emitted[rule_id] = emitted.get(rule_id, 0) + 1
                buffered.append(
                    (
                        runtime["helper"],
                        {
                            "candidate_ledger": self._candidate_ledger,
                            "entry_identity": runtime["representative_identity"],
                            "run_id": self.run_id,
                        },
                        project_candidates,
                    )
                )
            state["graph_analysis_units"] += 1
            state["unique_graph_units"] += 1
            executed = state["rule_execution"]["executed_by_rule"]
            executed["paired_free_wrapper_omits_dynamic_member"] = (
                executed.get("paired_free_wrapper_omits_dynamic_member", 0) + 1
            )
            state["analysis_units"].append(
                {
                    "analysis_unit_id": project_unit_id,
                    "build_context_id": "project-unlinked",
                    "usr": "",
                    "file": "",
                    "function": "__unlinked_factory_member_lifecycle__",
                    "execution_status": "executed",
                    "candidate_count": len(project_findings),
                    "executed_rule_ids": ["paired_free_wrapper_omits_dynamic_member"],
                    "coverage_gap": "final_link_record_missing",
                }
            )
        state["timings_seconds"]["project-unlinked:factory-member-lifecycle"] = round(
            time.monotonic() - unlinked_started, 4
        )

        # Cross-TU graph rules run once for each real link record.  Function
        # facts remain owned by their exact BuildContext; the link unit only
        # provides the call/SCC neighborhood in which those facts interact.
        if not link_groups and not getattr(linked, "diagnostics", []):
            from .hierarchical_discovery import referenced_callee_usrs

            definitions_by_usr: dict[str, set[str]] = {}
            for build, data in build_runtime.items():
                for view, _ in data["prepared_graph_views"]:
                    definitions_by_usr.setdefault(view.usr, set()).add(build)
            pairs = set()
            for build, data in build_runtime.items():
                for view, body in data["prepared_graph_views"]:
                    for usr in referenced_callee_usrs(body, view.usr):
                        owners = definitions_by_usr.get(usr, set())
                        if usr.startswith("c:@") and len(owners) == 1 and build not in owners:
                            pairs.add(tuple(sorted({build, *owners})))
            for pair in sorted(pairs):
                link_groups.append(
                    {
                        "target_id": "project-usr:" + ":".join(pair),
                        "members": list(pair),
                        "link_resolution": "unique_project_usr_fallback",
                    }
                )
        for link_group in link_groups:
            members = [
                str(value)
                for value in link_group.get("members") or []
                if str(value) in build_runtime
            ]
            if len(members) <= 1:
                continue
            target_id = str(link_group.get("target_id") or "")
            missing_members = sorted(
                set(str(value) for value in link_group.get("members") or []) - set(members)
            )
            if missing_members:
                state["unsupported_capabilities"].append(
                    {
                        "target_id": target_id,
                        "reason": "link_group_member_runtime_missing",
                        "members": missing_members,
                    }
                )
                continue
            prepared_group_views: List[Tuple[Any, Dict[str, Any]]] = [
                prepared
                for member in members
                for prepared in build_runtime[member]["prepared_graph_views"]
            ]
            # SCC and entry routes are still name-based. Limit those claims to
            # unique names while scheduling every view by its native owner.
            owners_by_name: Dict[str, Set[Tuple[str, str]]] = {}
            builds_by_symbol: Dict[Tuple[str, str], Set[str]] = {}
            for view, _ in prepared_group_views:
                owners_by_name.setdefault(view.name, set()).add((view.build_context_id, view.usr))
                builds_by_symbol.setdefault((view.name, view.usr), set()).add(view.build_context_id)
            function_names = {name for name, owners in owners_by_name.items() if len(owners) == 1}
            ambiguous_names = owners_by_name.keys() - function_names
            ambiguous_symbols = {
                symbol for symbol, builds in builds_by_symbol.items() if len(builds) > 1
            }
            group_buffer_start = len(buffered)
            group_started = time.monotonic()
            sccs = self._fast_link_group_sccs(function_names)
            state["link_group_scc_count"] += len(sccs)
            first_runtime = build_runtime[members[0]]
            graph_unit_id = _fast_analysis_unit_id("link-group", target_id)
            group_build_id = f"link-group:{target_id}"
            group_cache_key = runner._fast_static_graph_cache_identity(
                build_context_id=group_build_id,
                build_context={
                    "target_id": target_id,
                    "members": members,
                    "sccs": sccs,
                    "view_ownership": "build-context-usr.v1",
                },
                function_cache_keys=[
                    str(value)
                    for member in members
                    for value in build_runtime[member]["function_cache_keys"]
                ],
                semantic_overlay=first_runtime["overlay"],
                link_receipts=[
                    {
                        "receipt": dict(link_group.get("receipt") or {}),
                        "members": members,
                    }
                ],
            )
            group_cache_path = (
                cache_root / f"link-graph-{group_cache_key}.json" if cache_root else None
            )
            semantics_by_build = [build_runtime[member]["semantics"] for member in members]
            link_semantics_by_member: Dict[str, LocalPatternSemantics] = {}
            projected_contracts: List[Dict[str, Any]] = []
            for member in members:
                member_semantics, member_projections = self._project_link_group_semantics(
                    target_id=target_id,
                    member_build_context_ids=members,
                    base_semantics=build_runtime[member]["semantics"],
                    semantics_by_build=semantics_by_build,
                    ambiguous_symbols=ambiguous_symbols,
                )
                link_semantics_by_member[member] = member_semantics
                projected_contracts.extend(member_projections)
            state["semantic_authorization"]["link_group_projected_contracts"] += len(
                projected_contracts
            )
            state["semantic_authorization"]["link_group_projected_identities"].extend(
                projected_contracts
            )
            try:
                group_findings = (
                    _read_fast_static_cache(
                        group_cache_path,
                        cache_key=group_cache_key,
                        build_context_id=group_build_id,
                        unit_kind="link_group_graph",
                        unit_identity=graph_unit_id,
                    )
                    if group_cache_path is not None
                    else None
                )
                cache_hit = group_findings is not None
                if group_findings is None:
                    group_findings = []
                    # Every function view is evaluated once, using its TU's
                    # system-header/shadow decisions plus exact-USR contracts
                    # projected from this closed link group.  All views remain
                    # available in ``by_name`` for cross-TU relationships.
                    for member in members:
                        member_runtime = build_runtime[member]
                        member_generator = GraphCandidateGenerator(
                            self.code_index,
                            link_semantics_by_member[member],
                            semantic_overlay=member_runtime["overlay"],
                            rule_policy=self.base_config.effective_rules.policy,
                            restrict_to_semantics=True,
                        )
                        group_findings.extend(
                            member_generator.generate_for_prepared_views(
                                prepared_group_views,
                                include_view_rules=True,
                                include_batch_rules=False,
                                view_rule_build_context_id=member,
                                collect_semantic_events=False,
                            )
                        )
                    # Batch detectors execute once over the complete link
                    # group.  The first member provides the target's system
                    # catalog; exact project contracts are link-projected.
                    link_generator = GraphCandidateGenerator(
                        self.code_index,
                        link_semantics_by_member[members[0]],
                        semantic_overlay=first_runtime["overlay"],
                        rule_policy=self.base_config.effective_rules.policy,
                        restrict_to_semantics=True,
                    )
                    group_findings.extend(
                        link_generator.generate_for_prepared_views(
                            prepared_group_views,
                            include_view_rules=False,
                            include_batch_rules=True,
                            collect_semantic_events=False,
                        )
                    )
                    group_findings = dedupe_rule_candidates(group_findings)
                    for issue in group_findings:
                        function = str(
                            issue.get("function")
                            or issue.get("function_name")
                            or issue.get("func_name")
                            or ""
                        )
                        owner_build_id = str(issue["build_context_id"])
                        runtime = build_runtime[owner_build_id]
                        scope = runtime["scopes_by_usr"][issue["function_usr"]]
                        issue["build_context_id"] = owner_build_id
                        issue["analysis_unit_id"] = graph_unit_id
                        issue["link_group_id"] = target_id
                        issue["link_group_scc"] = next(
                            (component for component in sccs if function in component),
                            [] if function in ambiguous_names else [function],
                        )
                        issue["validation_scope_identity"] = scope.identity
                        attribution = [
                            row
                            for row in project_routes.get(function, ())
                            if function not in ambiguous_names
                            and not ambiguous_names.intersection(row["call_path"])
                        ]
                        issue["reachability_attribution"] = {
                            "status": "reachable" if attribution else "unknown",
                            "reachable": True if attribution else None,
                            "entries": sorted({str(row["entry_identity"]) for row in attribution}),
                            "call_paths": [list(row["call_path"]) for row in attribution],
                        }
                        if not attribution:
                            issue["reachability_attribution"][
                                "coverage_gap"
                            ] = "entry_path_not_closed_in_current_graph"
                        issue["fast_static_scan_v1"] = True
                    if group_cache_path is not None:
                        _write_fast_static_cache(
                            group_cache_path,
                            cache_key=group_cache_key,
                            build_context_id=group_build_id,
                            unit_kind="link_group_graph",
                            unit_identity=graph_unit_id,
                            candidates=group_findings,
                        )
                    state["cache"]["cold_misses"] += 1
                    state["cache"]["graph_cold_misses"] += 1
                    state["graph_analysis_units"] += 1
                else:
                    state["cache"]["hot_hits"] += 1
                    state["cache"]["graph_hot_hits"] += 1
                    state["cache"]["reused_candidate_count"] += len(group_findings)
                state["unique_graph_units"] += 1
                state["link_group_graph_units"] += 1
                graph_rule_counter = state["rule_execution"][
                    "cache_reused_by_rule" if cache_hit else "executed_by_rule"
                ]
                graph_rule_ids = sorted(
                    rule_state.descriptor.id
                    for rule_state in effective_rules.rules
                    if rule_state.state == "enabled" and rule_state.descriptor.engine == "cpp_graph"
                )
                for rule_id in graph_rule_ids:
                    graph_rule_counter[rule_id] = graph_rule_counter.get(rule_id, 0) + 1
                state["analysis_units"].append(
                    {
                        "analysis_unit_id": graph_unit_id,
                        "build_context_id": group_build_id,
                        "usr": "",
                        "file": "",
                        "function": f"link-group:{target_id}",
                        "execution_status": "cache_reused" if cache_hit else "executed",
                        "candidate_count": len(group_findings),
                        "executed_rule_ids": graph_rule_ids,
                        "member_build_context_ids": members,
                        "scc_count": len(sccs),
                    }
                )
                grouped_findings: Dict[str, List[Dict[str, Any]]] = {}
                for issue in group_findings:
                    grouped_findings.setdefault(
                        str(issue.get("build_context_id") or ""), []
                    ).append(issue)
                state["candidate_funnel"]["raw"] += len(group_findings)
                for owner_build_id, findings in grouped_findings.items():
                    owner_runtime = build_runtime.get(owner_build_id)
                    if owner_runtime is None:
                        continue
                    annotated = owner_runtime["helper"]._annotate_candidate_issues(
                        findings,
                        checker=owner_runtime["helper"]._graph_candidate_checker(),
                        path_kind="fast_link_group_graph_static",
                    )
                    deduped = dedupe_rule_candidates(annotated)
                    state["candidate_funnel"]["dedup"] += len(deduped)
                    buffered.append(
                        (
                            owner_runtime["helper"],
                            {
                                "candidate_ledger": self._candidate_ledger,
                                "entry_identity": owner_runtime["representative_identity"],
                                "run_id": self.run_id,
                            },
                            deduped,
                        )
                    )
                state["timings_seconds"][f"link-group:{target_id}:graph"] = round(
                    time.monotonic() - group_started,
                    4,
                )
            except CancellationError:
                raise
            except Exception as exc:
                del buffered[group_buffer_start:]
                state["failures"].append(
                    {
                        "link_group_id": target_id,
                        "reason": f"{type(exc).__name__}: {exc}",
                    }
                )

        self._cancellation_token.raise_if_cancelled()
        state["link_coverage"]["observed_targets"] = sorted(
            set(state["link_coverage"]["observed_targets"])
        )
        # Earlier per-TU routing cannot know that a callee is owned by another
        # member of the same real link record.  Close those edges only after
        # every exact BuildContext inventory is available.  A symbol absent
        # from all inventories is retained only when the current index can
        # still prove that its definition belongs to this project; ordinary
        # system calls (for example GetLastError) are not project gaps.
        all_project_functions.update(
            str(function)
            for runtime in build_runtime.values()
            for function in runtime.get("function_names") or []
            if str(function)
        )
        genuinely_unclosed: List[Dict[str, Any]] = []
        for row in state["link_coverage"]["unclosed_edges"]:
            if not isinstance(row, dict):
                continue
            callee = str(row.get("callee") or "")
            if callee in all_project_functions:
                continue
            try:
                unresolved_impl = (
                    self.code_index.get_function_impl(
                        callee,
                        max_lines=1,
                        warn_missing=False,
                    )
                    if callee
                    else None
                )
            except Exception:
                genuinely_unclosed.append(row)
                continue
            if isinstance(unresolved_impl, dict) and self._source_is_in_project(
                str(unresolved_impl.get("file") or "")
            ):
                genuinely_unclosed.append(row)
        state["link_coverage"]["unclosed_edges"] = [
            json.loads(key)
            for key in sorted(
                {
                    json.dumps(row, sort_keys=True, ensure_ascii=False)
                    for row in genuinely_unclosed
                    if isinstance(row, dict)
                }
            )
        ]
        state["analysis_units"] = sorted(
            state["analysis_units"],
            key=lambda row: (
                str(row.get("build_context_id") or ""),
                str(row.get("analysis_unit_id") or ""),
            ),
        )
        state["unique_function_instances"] = len(runner.seen_units)
        state["semantic_catalog"]["observed_system_interfaces"] = sorted(observed_system_interfaces)
        state["semantic_catalog"]["observed_unclassified_system_interfaces"] = sorted(
            observed_system_interfaces - catalog_classified_names
        )
        state["semantic_catalog"]["complete"] = bool(
            state["semantic_catalog"].get("complete")
            and not state["semantic_catalog"]["observed_unclassified_system_interfaces"]
        )
        authorization = state["semantic_authorization"]
        for key in (
            "authorized_identities",
            "rejected_identities",
            "project_authorized_identities",
            "wrapper_authorized_identities",
            "wrapper_rejected_identities",
            "link_group_projected_identities",
        ):
            identities = {
                json.dumps(value, sort_keys=True, ensure_ascii=False): dict(value)
                for value in authorization.get(key) or []
                if isinstance(value, dict)
            }
            authorization[key] = [identities[value] for value in sorted(identities)]
        authorization["link_group_projected_contracts"] = len(
            authorization["link_group_projected_identities"]
        )
        # Counts are identities, not repeated call sites or fixed-point passes.
        authorization["authorized"] = len(authorization["authorized_identities"])
        authorization["wrapper_contracts_authorized"] = len(
            authorization["wrapper_authorized_identities"]
        )
        authorization["project_contracts_authorized"] = len(
            authorization["project_authorized_identities"]
        )
        build_authorization: Dict[str, Dict[str, int]] = {}
        for kind, rows in (
            ("builtin_authorized", authorization["authorized_identities"]),
            ("builtin_rejected", authorization["rejected_identities"]),
            ("project_authorized", authorization["project_authorized_identities"]),
            ("derived_wrapper_authorized", authorization["wrapper_authorized_identities"]),
            ("derived_wrapper_rejected", authorization["wrapper_rejected_identities"]),
        ):
            for row in rows:
                build = str(row.get("build_context_id") or "unknown")
                bucket = build_authorization.setdefault(build, {})
                bucket[kind] = bucket.get(kind, 0) + 1
        authorization["by_build_context"] = {
            build: dict(sorted(values.items()))
            for build, values in sorted(build_authorization.items())
        }
        if state["cache"]["status"] != "unavailable":
            hits = int(state["cache"]["hot_hits"] or 0)
            misses = int(state["cache"]["cold_misses"] or 0)
            state["cache"]["status"] = (
                "hot" if hits and not misses else "mixed" if hits and misses else "cold"
            )
        executed_rules = state["rule_execution"]["executed_by_rule"]
        reused_rules = state["rule_execution"]["cache_reused_by_rule"]
        skipped_rules = state["rule_execution"]["skipped_with_reason"]
        for rule_state in effective_rules.rules:
            if rule_state.state != "enabled":
                continue
            rule_id = rule_state.descriptor.id
            if rule_id in executed_rules or rule_id in reused_rules:
                continue
            skipped_rules[rule_id] = (
                "analysis_unit_failed" if state["failures"] else "no_applicable_analysis_unit"
            )
        self.require_current_instance_inputs()
        unavailable_builds = getattr(self, "_unavailable_instance_builds", {})
        for build, reason in unavailable_builds.items():
            if build in prepared_builds or build in build_runtime:
                build_runtime.pop(build, None)
                prepared_builds.discard(build)
                state["failures"].append({"build_context_id": build, "reason": reason})
        failed_builds = {
            row["build_context_id"] for row in state["failures"] if row.get("build_context_id")
        } | set(unavailable_builds)
        if linked is not None and used_status_link_targets:
            revoked = _stale_status_callee_callers(
                linked, used_status_link_targets, failed_builds, link_groups
            )
            for build in sorted(revoked):
                build_runtime.pop(build, None)
                state["failures"].append(
                    {"build_context_id": build, "reason": "stale_status_callee_link_target"}
                )
            failed_builds.update(revoked)
        failed_groups = {
            group["target_id"]
            for group in link_groups
            if failed_builds.intersection(group["members"])
        }
        if semantic_build_groups:
            completed_set = set(state["completed_build_contexts"])
            for rep_bid, members in semantic_build_groups.items():
                if rep_bid in completed_set and rep_bid not in failed_builds:
                    for alias_bid in members[1:]:
                        if alias_bid not in failed_builds:
                            completed_set.add(alias_bid)
            state["completed_build_contexts"] = sorted(completed_set)
        if failed_builds:
            state["completed_build_contexts"] = [
                b for b in state["completed_build_contexts"] if b not in failed_builds
            ]
        if state["failures"] and not state["completed_build_contexts"]:
            state["status"] = "fallback_to_entry_discovery"
            state["activated"] = False
            state["candidate_funnel"]["raw"] = 0
            state["candidate_funnel"]["dedup"] = 0
        else:
            for helper, register_state, candidates in buffered:
                candidates = [
                    candidate
                    for candidate in candidates
                    if candidate.get("build_context_id") not in failed_builds
                    and candidate.get("link_group_id") not in failed_groups
                    and not any(
                        row.get("build_context_id") in failed_builds
                        for row in (candidate.get("evidence_pack") or {}).get(
                            "cross_build_contexts", ()
                        )
                    )
                ]
                for candidate in candidates:
                    cand_build = str(candidate.get("build_context_id") or "")
                    group_members = semantic_build_groups.get(cand_build)
                    if group_members and len(group_members) > 1:
                        sorted_members = sorted(group_members)
                        candidate["affected_build_context_ids"] = sorted_members
                        candidate["equivalent_build_count"] = len(sorted_members)
                        cpack = candidate.get("evidence_pack")
                        if isinstance(cpack, dict):
                            cpack["affected_build_context_ids"] = list(sorted_members)
                            cpack["equivalent_build_count"] = len(sorted_members)
                            if semantic_id_by_build.get(cand_build):
                                cpack.setdefault(
                                    "semantic_context_id", semantic_id_by_build[cand_build]
                                )
                    function = str(
                        candidate.get("function")
                        or candidate.get("function_name")
                        or candidate.get("func_name")
                        or ""
                    )
                    attribution = list(project_routes.get(function) or [])
                    entries_list = sorted({str(row["entry_identity"]) for row in attribution})
                    call_paths_list = [list(row["call_path"]) for row in attribution]
                    reachability: Dict[str, Any] = {
                        "status": "reachable" if attribution else "unknown",
                        "reachable": True if attribution else None,
                        "entries": entries_list,
                        "call_paths": call_paths_list,
                    }
                    if not attribution:
                        reachability["coverage_gap"] = "entry_path_not_closed_in_current_graph"
                    candidate["reachability_attribution"] = reachability
                    if attribution:
                        candidate["entry_identity"] = entries_list[0]
                        candidate["call_path"] = list(call_paths_list[0])
                helper._register_candidate_issues(
                    register_state,
                    candidates,
                    source="fast_project_static_pass",
                )
            state["status"] = (
                "complete_with_coverage_gaps"
                if state["failures"]
                or state["link_coverage"]["uncovered_build_contexts"]
                or state["link_coverage"]["unclosed_edges"]
                or state["planning_gaps"]
                or state["unsupported_capabilities"]
                or state["backend_health"]["degraded"]
                else "complete"
            )
            state["activated"] = True
            # Failed translation units were removed before publishing the healthy inventory.
            if resolve_scan_depth(self.base_config) == "deep":
                self._hierarchical_static_inputs = (
                    build_runtime,
                    [g for g in link_groups if g["target_id"] not in failed_groups],
                )
        state["formal_qualified"] = bool(
            state["activated"]
            and not state["link_coverage"]["uncovered_build_contexts"]
            and not state["link_coverage"]["unclosed_edges"]
            and not state["planning_gaps"]
            and not state["unsupported_capabilities"]
            and not state["backend_health"]["degraded"]
            and state.get("semantic_catalog", {}).get("complete") is True
            and not state.get("semantic_catalog", {}).get("observed_unclassified_system_interfaces")
            and state.get("project_semantics", {}).get("ready") is True
            and state["completed_build_contexts"] == state["planned_build_contexts"]
        )
        profile = current_profile()
        if profile:
            with profile.lock:
                for key, seconds in state["timings_seconds"].items():
                    timing_detail = {"local": "local_engines_s", "graph": "graph_units_s", "backend": "backend_signals_s"}.get(key.rsplit(":", 1)[-1])
                    if timing_detail:
                        profile.seconds[timing_detail] += seconds
        state["timings_seconds"]["static_total"] = round(time.monotonic() - started, 4)
        logger.info(
            "[fast-static] status=%s functions=%d local_exec=%d graph_units=%d "
            "raw=%d dedup=%d duplicate_local=%d duration=%.2fs",
            state["status"],
            state["unique_function_instances"],
            state["local_analysis_executions"],
            state["graph_analysis_units"],
            state["candidate_funnel"]["raw"],
            state["candidate_funnel"]["dedup"],
            state["duplicate_local_executions"],
            state["timings_seconds"]["static_total"],
        )

    def _run_project_deterministic_fact_pass(
        self,
        entries: List[FunctionEntry],
    ) -> None:
        """Collect local deterministic facts once for the union of entry reachability.

        The ordinary entry workers still own caller-specific context and report
        projection.  This pass owns only cheap function-local collection: it
        traverses the complete reachable union without an LLM skill filter or
        a per-entry depth quota, then registers each result against the entry
        path that reached it.  Ledger identity coalesces those paths before a
        Validator can run.
        """

        started = time.monotonic()
        state: Dict[str, Any] = {
            "enabled": True,
            "status": "complete",
            "reachable_functions": 0,
            "analyzed_functions": 0,
            "candidate_count": 0,
            "rule_candidate_counts": {"by_engine": {}, "by_rule": {}, "total": 0},
            "unresolved_internal_functions": 0,
            "failures": [],
        }
        generator = ClangAstCfgCandidateGenerator(
            program_facts_provider=getattr(self.code_index, "get_function_program_facts", None),
            semantics=self._get_shared_local_pattern_semantics(),
            semantic_overlay=self._get_shared_semantic_overlay(),
            tooling_evidence_provider=None,
            rule_policy=self.base_config.effective_rules.policy,
        )
        helper = Analyzer(
            self.base_config,
            semantic_result=self.semantic_result,
            reproduction_service=getattr(self, "reproduction_service", None),
            artifact_reuse_enabled=getattr(self, "_artifact_reuse_enabled", True),
            code_index=self.code_index,
            snapshot_store=self.snapshot_store,
            user_config=self.user_config,
            force_ignore_history=self.force_ignore_history,
            maintain_mode=self.maintain_mode,
            candidate_ledger=self._candidate_ledger,
            shared_local_pattern_semantics=self._get_shared_local_pattern_semantics(),
            shared_semantic_overlay=self._get_shared_semantic_overlay(),
            llm_clients=self._shared_llm_clients,
            validation_result_cache=self._validation_result_cache,
            cancellation_token=self._cancellation_token,
            scheduler=self._scheduler,
            decision_fact_cache=self._decision_fact_cache,
            write_root_reports=False,
            defer_validation_to_scan=True,
            project_knowledge_service=self.project_knowledge_service,
        )

        # Keep one call path per (entry, function) to avoid exponential path
        # expansion in recursive dispatcher graphs.  The fact collection is
        # function-scoped; all extra paths remain discoverable through normal
        # entry analysis and will attach as aliases to the same obligation.
        pending: List[tuple[str, str, str, List[str]]] = []
        for entry in entries:
            identity = entry.identity_key(self.base_config.project.project_root)
            pending.append(
                (
                    entry.function_name,
                    str(entry.file_path or ""),
                    identity,
                    [entry.function_name],
                )
            )
        seen_routes: Set[tuple[str, str, str]] = set()
        implementations: Dict[str, Dict[str, Any]] = {}
        routes: Dict[str, List[tuple[str, List[str]]]] = {}

        while pending:
            self._cancellation_token.raise_if_cancelled()
            function, file_hint, entry_identity, call_path = pending.pop(0)
            route_key = (entry_identity, function, file_hint)
            if route_key in seen_routes:
                continue
            seen_routes.add(route_key)
            try:
                impl = self.code_index.get_function_impl(
                    function,
                    max_lines=None,
                    warn_missing=False,
                    file_path=file_hint,
                )
            except Exception as exc:
                state["failures"].append(
                    {
                        "function": function,
                        "entry_identity": entry_identity,
                        "reason": f"{type(exc).__name__}: {exc}",
                    }
                )
                continue
            if not impl:
                # Calls into a system library or unresolved indirect callback
                # are retained as coverage telemetry, not fabricated failures.
                state["unresolved_internal_functions"] += 1
                continue
            if impl.get("truncated") or not str(impl.get("code") or "").strip():
                state["failures"].append(
                    {
                        "function": function,
                        "entry_identity": entry_identity,
                        "reason": (
                            "source_truncated" if impl.get("truncated") else "source_unavailable"
                        ),
                    }
                )
                continue
            index_name = str(
                impl.get("index_name")
                or impl.get("qualified_name")
                or f"{impl.get('file') or file_hint}::{function}"
            )
            implementations.setdefault(index_name, impl)
            route_list = routes.setdefault(index_name, [])
            if (entry_identity, call_path) not in route_list:
                route_list.append((entry_identity, call_path))
            try:
                callees = self.code_index.get_callees(function, limit=1_000_000)
            except Exception as exc:
                state["failures"].append(
                    {
                        "function": function,
                        "entry_identity": entry_identity,
                        "reason": f"callee_query:{type(exc).__name__}: {exc}",
                    }
                )
                continue
            for callee in callees:
                if not isinstance(callee, dict):
                    continue
                callee_name = str(
                    callee.get("name") or callee.get("function") or callee.get("callee") or ""
                ).strip()
                if not callee_name or callee_name in call_path:
                    continue
                pending.append(
                    (
                        callee_name,
                        str(callee.get("file") or callee.get("file_path") or ""),
                        entry_identity,
                        [*call_path, callee_name],
                    )
                )

        state["reachable_functions"] = len(implementations)
        for index_name, impl in sorted(implementations.items()):
            self._cancellation_token.raise_if_cancelled()
            # CodeIndex exposes this as ``func_name``.  Accept legacy test/
            # backend aliases as compatibility fallbacks, but never mark a
            # complete implementation failed merely because its display key
            # differs from the index record schema.
            function = str(
                impl.get("func_name")
                or impl.get("qualified_name")
                or impl.get("name")
                or impl.get("function")
                or ""
            )
            if not function:
                # CodeIndex index names include source coordinates, but an
                # empty source function is not analysable evidence.
                state["failures"].append(
                    {"function": index_name, "reason": "implementation_missing_function_name"}
                )
                continue
            try:
                findings = generator.generate_issues(
                    function,
                    str(impl.get("code") or ""),
                    str(impl.get("file") or ""),
                    # No ``allowed_skills``: deterministic fact collection is
                    # never a lossy task-router filter.
                    allowed_skills=None,
                )
            except Exception as exc:
                state["failures"].append(
                    {
                        "function": function,
                        "reason": f"candidate_generation:{type(exc).__name__}: {exc}",
                    }
                )
                continue
            state["analyzed_functions"] += 1
            for entry_identity, call_path in routes.get(index_name, []):
                emitted = []
                for finding in findings:
                    issue = deepcopy(finding)
                    issue["entry_identity"] = entry_identity
                    issue["call_path"] = list(call_path)
                    issue["internal_sink_lifted"] = len(call_path) > 1
                    issue["project_fact_pass_v1"] = True
                    emitted.append(issue)
                if emitted:
                    emitted = helper._annotate_candidate_issues(
                        emitted,
                        checker=helper._local_candidate_checker(),
                        path_kind="project_deterministic_fact_pass",
                    )
                if emitted:
                    project_rule_counts = state["rule_candidate_counts"]
                    for issue in emitted:
                        if str(issue.get("candidate_kind") or "") != "deterministic_rule":
                            continue
                        rule_id = str(issue.get("rule_id") or issue.get("rule") or "")
                        engine = str(issue.get("rule_engine") or "")
                        if rule_id:
                            by_rule = project_rule_counts["by_rule"]
                            by_rule[rule_id] = by_rule.get(rule_id, 0) + 1
                        if engine:
                            by_engine = project_rule_counts["by_engine"]
                            by_engine[engine] = by_engine.get(engine, 0) + 1
                        project_rule_counts["total"] += 1
                    helper._register_candidate_issues(
                        {
                            "candidate_ledger": self._candidate_ledger,
                            "entry_identity": entry_identity,
                            "run_id": self.run_id,
                        },
                        emitted,
                        source="project_deterministic_fact_pass",
                    )
                    state["candidate_count"] += len(emitted)

        if state["failures"]:
            state["status"] = "failed"
        state["duration_seconds"] = round(time.monotonic() - started, 4)
        self._project_fact_pass_state = state
        logger.info(
            "[project-facts] end reachable=%d analyzed=%d candidates=%d unresolved=%d failures=%d duration=%.2fs",
            state["reachable_functions"],
            state["analyzed_functions"],
            state["candidate_count"],
            state["unresolved_internal_functions"],
            len(state["failures"]),
            state["duration_seconds"],
        )

    def _scan_role_llm_client(self, role: str) -> Optional[LLMClient]:
        """Resolve the public role mapping before any legacy Agent config."""

        profiles = getattr(getattr(self.base_config, "scan", None), "llm_profiles", None)
        configured_ref = str(getattr(profiles, role, "") or "")
        if not configured_ref:
            legacy_names = (
                ("active_discovery", "vulnerability_analyzer")
                if role == "analysis"
                else ("semantic_modeler",)
            )
            configured_ref = next(
                (
                    str(getattr(item, "llm_ref", "") or "")
                    for item in self.base_config.project.agents
                    if str(getattr(item, "name", "") or "") in legacy_names
                    and bool(getattr(item, "enabled", True))
                    and str(getattr(item, "llm_ref", "") or "")
                ),
                "",
            )
        configured_ref = configured_ref or "default"
        return self._shared_llm_clients.get(
            configured_ref,
            self._shared_llm_clients.get("default"),
        )

    # Compatibility for integrations that called the former private helper.
    def _active_discovery_llm_client(self) -> Optional[LLMClient]:
        return self._scan_role_llm_client("analysis")

    @staticmethod
    def _build_shared_llm_clients(config: ZScopeConfig) -> Dict[str, LLMClient]:
        clients: Dict[str, LLMClient] = {}
        token_usage_ledger = ensure_scan_token_usage_ledger(config)
        for name, llm_cfg in config.llms.items():
            effective_timeout = minimum_optional_positive_seconds(
                llm_cfg.timeout,
                getattr(
                    config.analysis,
                    "request_deadline_seconds",
                    None,
                ),
            )
            clients[name] = LLMClient(
                endpoint_slots=llm_cfg.endpoint_slots,
                models=llm_cfg.models,
                timeout=effective_timeout,
                max_retries=llm_cfg.max_retries,
                retry_until_available=getattr(llm_cfg, "retry_until_available", False),
                max_tokens=llm_cfg.max_tokens,
                context_window=llm_cfg.context_window,
                model_context_windows=llm_cfg.model_context_windows,
                base_url_rate_limit_per_minute=getattr(
                    llm_cfg, "base_url_rate_limit_per_minute", 0
                ),
                base_url_max_concurrent_requests=getattr(
                    llm_cfg, "base_url_max_concurrent_requests", 0
                ),
                global_max_concurrent_requests=config.concurrency.llm_max_inflight,
                adaptive_start=bool(getattr(config, "adaptive_spec", None)),
                supports_structured_output=getattr(llm_cfg, "supports_structured_output", False),
                token_usage_ledger=token_usage_ledger,
                llm_ref=name,
            )
        return _ScanLLMClients(clients)

    def _prioritize_entries_for_execution(
        self, entries: List[FunctionEntry]
    ) -> List[FunctionEntry]:
        """Schedule likely long-running entries first to reduce batch tail idle time."""
        if len(entries) <= 1:
            return list(entries)

        scored = [
            (self._entry_scheduling_score(entry), index, entry)
            for index, entry in enumerate(entries)
        ]
        scored.sort(key=lambda item: (-item[0], item[1]))
        prioritized = [entry for _score, _index, entry in scored]
        if [entry.function_name for entry in prioritized] != [
            entry.function_name for entry in entries
        ]:
            preview = ", ".join(
                f"{entry.function_name}:{score}"
                for score, _index, entry in scored[: min(8, len(scored))]
            )
            logger.info("[entry-worker] prioritized entry schedule top=%s", preview)
        return prioritized

    def _entry_scheduling_score(self, entry: FunctionEntry) -> int:
        score = 0
        exposure = str(getattr(entry, "exposure", "") or "").strip().lower()
        score += _ENTRY_EXPOSURE_WEIGHTS.get(exposure, 0)
        reason_text = " ".join(str(reason) for reason in getattr(entry, "reasons", []) or [])
        metadata_text = " ".join(
            part
            for part in (
                str(entry.custom_prompt or ""),
                exposure,
                reason_text,
            )
            if part
        )
        if _ENTRY_HEAVY_TEXT_RE.search(metadata_text):
            score += 80

        try:
            impl = self.code_index.get_function_impl(
                entry.function_name,
                max_lines=None,
                include_context=False,
                warn_missing=False,
                file_path=str(entry.file_path or ""),
            )
        except Exception as exc:
            logger.debug(
                "Unable to estimate scheduling cost for '%s': %s",
                entry.function_name,
                exc,
            )
            impl = None

        if isinstance(impl, dict):
            code = str(impl.get("code") or "")
            code_without_entry_name = re.sub(
                rf"\b{re.escape(entry.function_name)}\b",
                "",
                code,
            )
            line_count = max(0, len(code.splitlines()))
            score += min(600, line_count * 4)
            call_names = {
                name
                for name in _ENTRY_CALL_RE.findall(code_without_entry_name)
                if name and name not in {"if", "for", "while", "switch", "return", "sizeof"}
            }
            score += min(360, len(call_names) * 18)
            score += min(220, len(_ENTRY_CONTROL_RE.findall(code_without_entry_name)) * 12)
            score += min(260, len(_ENTRY_HEAVY_TEXT_RE.findall(code_without_entry_name)) * 18)
        return int(score)

    @staticmethod
    def _entry_result_key(entry: FunctionEntry) -> str:
        focus = entry.diff_focus if isinstance(entry.diff_focus, dict) else {}
        component = str(focus.get("component") or "").strip()
        file_path = FunctionEntry._portable_path_text(
            entry.file_path or focus.get("entry_file_path") or ""
        )
        signature = FunctionEntry.normalize_signature(entry.signature)
        if component or file_path or signature:
            key = f"{component or 'default'}:{entry.function_name}@{file_path or '<unknown>'}"
            if signature:
                key = f"{key}::{signature}"
            return key
        return entry.function_name

    @staticmethod
    def _scoped_result_key(entry: FunctionEntry, scope: Optional[InstanceScope]) -> str:
        base = ParallelAnalyzer._entry_result_key(entry)
        if scope is None:
            return base
        return f"{scope.identity}::{base}"

    def _prioritize_scoped_entries(
        self,
        scoped_entries: List[Tuple[FunctionEntry, Optional[InstanceScope]]],
    ) -> List[Tuple[FunctionEntry, Optional[InstanceScope]]]:
        """Schedule likely long-running entries first, keeping each scope paired."""

        if len(scoped_entries) <= 1:
            return list(scoped_entries)
        scored = [
            (self._entry_scheduling_score(entry), index, entry, scope)
            for index, (entry, scope) in enumerate(scoped_entries)
        ]
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [(entry, scope) for _score, _index, entry, scope in scored]

    def _materialize_entry_identities(
        self,
        entries: List[FunctionEntry],
    ) -> List[FunctionEntry]:
        """Resolve legacy name-only entries into file+signature identities."""
        project_root = self.base_config.project.project_root
        getter = getattr(self.code_index, "get_function_impl", None)
        identity_finder = getattr(self.code_index, "find_function_identities", None)
        resolved_entries: List[FunctionEntry] = []
        seen_identities: Set[str] = set()
        for entry in entries:
            file_path = entry.normalized_file_path(project_root)
            resolved = replace(entry, file_path=file_path or None)
            impl: Optional[Dict[str, Any]] = None
            if callable(identity_finder):
                try:
                    matches = identity_finder(
                        resolved.lookup_query(),
                        file_path=file_path,
                    )
                except TypeError:
                    matches = identity_finder(resolved.lookup_query())
                except Exception as exc:
                    logger.debug(
                        "Unable to query entry identity for %s: %s",
                        resolved.function_name,
                        exc,
                    )
                    matches = []
                identity_matches = (
                    [match for match in matches if isinstance(match, dict)]
                    if isinstance(matches, list)
                    else []
                )
                if identity_matches:
                    for match in identity_matches:
                        matched_entry = self._entry_from_identity_record(
                            resolved,
                            match,
                            project_root,
                        )
                        identity = matched_entry.identity_key(project_root)
                        if identity in seen_identities:
                            continue
                        seen_identities.add(identity)
                        resolved_entries.append(matched_entry)
                    continue
            if impl is None and callable(getter):
                try:
                    impl = getter(
                        resolved.lookup_query(),
                        max_lines=None,
                        include_context=False,
                        warn_missing=False,
                        file_path=file_path,
                    )
                except TypeError:
                    try:
                        impl = getter(resolved.lookup_query(), include_context=False)
                    except TypeError:
                        impl = getter(resolved.lookup_query())
                except Exception as exc:
                    logger.debug(
                        "Unable to resolve entry identity for %s: %s",
                        resolved.function_name,
                        exc,
                    )
                    impl = None
            if isinstance(impl, dict):
                resolved = self._entry_from_identity_record(
                    resolved,
                    {
                        "function_name": impl.get("func_name"),
                        "file_path": impl.get("file"),
                        "signature": impl.get("signature"),
                    },
                    project_root,
                )
            identity = resolved.identity_key(project_root)
            if identity in seen_identities:
                continue
            seen_identities.add(identity)
            resolved_entries.append(resolved)
        return resolved_entries

    @staticmethod
    def _entry_from_identity_record(
        entry: FunctionEntry,
        record: Dict[str, Any],
        project_root: Path,
    ) -> FunctionEntry:
        file_path = FunctionEntry(
            function_name=entry.function_name,
            file_path=str(record.get("file_path") or entry.file_path or ""),
        ).normalized_file_path(project_root)
        return replace(
            entry,
            function_name=str(record.get("function_name") or entry.function_name),
            file_path=file_path or None,
            signature=str(record.get("signature") or entry.signature or "") or None,
        )

    def analyze_functions(
        self,
        function_names: List[str],
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> Dict[str, ParallelAnalysisResult]:
        """
        Analyze multiple functions in parallel.

        Args:
            function_names: List of function names to analyze
            progress_callback: Optional callback(completed, total, func_name) for progress

        Returns:
            Dict mapping function name to analysis result
        """
        # Convert to FunctionEntry objects
        entries = [FunctionEntry(function_name=name) for name in function_names]
        return self.analyze_function_entries(entries, progress_callback)

    def _analyze_single_entry(
        self,
        entry: FunctionEntry,
        instance_scope: Optional[InstanceScope] = None,
        skip_candidate_discovery: bool = False,
    ) -> ParallelAnalysisResult:
        """Analyze a single function entry with optional custom prompt."""

        start_time = time.monotonic()
        entry_key = self._entry_result_key(entry)
        scoped_index = (
            wrap_scoped_code_index(self.code_index, instance_scope)
            if instance_scope is not None
            else self.code_index
        )
        if skip_candidate_discovery and instance_scope is not None:
            skip_candidate_discovery = (
                instance_scope.build_context_id
                in self._fast_static_scan_state.get("completed_build_contexts", ())
            )
        if skip_candidate_discovery and instance_scope is not None:
            return self._project_fast_static_entry_result(
                entry,
                instance_scope,
                scoped_index,
                started=start_time,
            )
        if instance_scope is not None:
            # Per-instance contracts come only from the generator's standard
            # roots.  The project-wide semantic model and overlay are never used
            # as instance-fact authorization, and neither is built here.
            shared_semantics: Optional[LocalPatternSemantics] = LocalPatternSemantics()
            shared_overlay: Optional[Dict[str, Any]] = {}
            entry_semantic_result: Any = None
        else:
            shared_semantics = (
                None if self.maintain_mode else self._get_shared_local_pattern_semantics()
            )
            shared_overlay = None if self.maintain_mode else self._get_shared_semantic_overlay()
            entry_semantic_result = self.semantic_result
        entry_budget_seconds = getattr(
            self.base_config.analysis,
            "entry_deadline_seconds",
            1800.0,
        )
        budget_exhaustion_policy = "observe"
        logger.info(
            "[entry-worker] start entry=%s key=%s file=%s",
            entry.function_name,
            entry_key,
            entry.file_path or "",
        )
        entry_token = self._cancellation_token.child(timeout_seconds=None)

        try:
            # Create a config copy with this function as entry point and custom prompt
            phase_started = time.time()
            config_copy = self._create_config_for_entry(entry)
            if instance_scope is not None:
                self._frozen_instance_semantic_snapshot(instance_scope)
                scoped_index = _InstanceEntryLookupIndex(
                    self.code_index,
                    instance_scope,
                    entry,
                    semantics_context=self._instance_semantics_context,
                    batch_guarded=True,
                )
            logger.info(
                "[entry-worker] config-ready entry=%s key=%s duration=%.2fs",
                entry.function_name,
                entry_key,
                time.time() - phase_started,
            )

            # Create analyzer and run with shared components
            phase_started = time.time()
            instance_snapshot = (
                self._frozen_instance_semantic_snapshot(instance_scope)
                if instance_scope is not None
                else None
            )
            instance_context = getattr(self, "_instance_semantics_context", None)
            analyzer = Analyzer(
                config_copy,
                code_index=scoped_index,
                snapshot_store=self.snapshot_store,
                user_config=self.user_config,
                force_ignore_history=self.force_ignore_history,
                maintain_mode=self.maintain_mode,
                candidate_ledger=self._candidate_ledger,
                shared_local_pattern_semantics=shared_semantics,
                shared_semantic_overlay=shared_overlay,
                llm_clients=self._shared_llm_clients,
                validation_result_cache=self._validation_result_cache,
                cancellation_token=entry_token,
                scheduler=self._scheduler,
                candidate_ir_persistence_lock=self._candidate_ir_persistence_lock,
                decision_fact_cache=self._decision_fact_cache,
                write_root_reports=False,
                defer_validation_to_scan=self._uses_scan_validation_queue(),
                project_knowledge_service=self.project_knowledge_service,
                semantic_result=entry_semantic_result,
                artifact_reuse_enabled=getattr(self, "_artifact_reuse_enabled", True),
                instance_scope=instance_scope,
                reproduction_service=getattr(self, "reproduction_service", None),
                instance_semantics_snapshot=instance_snapshot,
                instance_semantics_current=(
                    instance_context.is_frozen if instance_context is not None else None
                ),
                skip_candidate_discovery=skip_candidate_discovery,
            )
            logger.info(
                "[entry-worker] analyzer-ready entry=%s key=%s duration=%.2fs",
                entry.function_name,
                entry_key,
                time.time() - phase_started,
            )
            run_started = time.time()
            logger.info(
                "[entry-worker] run-start entry=%s key=%s",
                entry.function_name,
                entry_key,
            )
            report_dict = analyzer.run()
            report_metadata = (
                dict(report_dict.get("metadata", {}))
                if isinstance(report_dict.get("metadata"), dict)
                else {}
            )
            if instance_scope is not None and not report_dict.get("error"):
                if FunctionEntry.normalize_signature(
                    report_metadata.get("entry_signature")
                ) != FunctionEntry.normalize_signature(entry.signature) or report_metadata.get(
                    "entry_identity"
                ) != entry.identity_key(
                    self.base_config.project.project_root
                ):
                    raise ValueError("instance_entry_workflow_identity_changed")
                self._frozen_instance_semantic_snapshot(instance_scope)
            logger.info(
                "[entry-worker] run-end entry=%s key=%s duration=%.2fs",
                entry.function_name,
                entry_key,
                time.time() - run_started,
            )

            duration = time.monotonic() - start_time
            budget_metadata = self._entry_budget_metadata(
                duration_seconds=duration,
                budget_seconds=entry_budget_seconds,
                policy=budget_exhaustion_policy,
            )
            report_metadata.update(budget_metadata)
            scope_metadata = self._instance_scope_metadata(instance_scope, scoped_index)
            if instance_snapshot is not None:
                scope_metadata.update(
                    instance_semantics=instance_snapshot.authority_policy,
                    instance_semantics_schema=instance_snapshot.schema,
                    instance_semantics_digest=instance_snapshot.digest,
                )
            report_metadata.update(scope_metadata)
            if budget_metadata["entry_budget_exceeded"]:
                logger.warning(
                    "[entry-worker] budget-exceeded entry=%s key=%s "
                    "budget=%.2fs overrun=%.2fs policy=%s outcome=completed",
                    entry.function_name,
                    entry_key,
                    float(entry_budget_seconds),
                    budget_metadata["entry_budget_overrun_seconds"],
                    budget_exhaustion_policy,
                )
            logger.info(
                "[entry-worker] end entry=%s key=%s verdict=%s issues=%d duration=%.2fs",
                entry.function_name,
                entry_key,
                report_dict.get("overall_verdict", "unknown"),
                len(report_dict.get("issues", [])),
                duration,
            )

            return ParallelAnalysisResult(
                function_name=entry.function_name,
                verdict=report_dict.get("overall_verdict", "unknown"),
                entry_identity=entry.identity_key(self.base_config.project.project_root),
                entry_file_path=entry.normalized_file_path(self.base_config.project.project_root),
                entry_signature=FunctionEntry.normalize_signature(entry.signature),
                issues=report_dict.get("issues", []),
                audit_observations=report_metadata.get("audit_observations", []),
                suppressed=findings_for_view(report_dict, "suppressed"),
                candidate_terminal_states=report_dict.get("candidate_terminal_states", []),
                error=(str(report_dict.get("error")) if report_dict.get("error") else None),
                duration_seconds=duration,
                entry_budget_seconds=budget_metadata["entry_budget_seconds"],
                entry_budget_exceeded=budget_metadata["entry_budget_exceeded"],
                entry_budget_overrun_seconds=budget_metadata["entry_budget_overrun_seconds"],
                budget_exhaustion_policy=budget_exhaustion_policy,
                context_tokens=report_metadata.get("context_tokens", 0),
                cumulative_prompt_tokens=report_metadata.get("cumulative_prompt_tokens", 0),
                cumulative_completion_tokens=report_metadata.get("cumulative_completion_tokens", 0),
                cumulative_total_tokens=report_metadata.get("cumulative_total_tokens", 0),
                diff_focus=entry.diff_focus,
                metadata=report_metadata,
                build_context_id=str(scope_metadata.get("build_context_id") or ""),
                usr=str(scope_metadata.get("usr") or ""),
                instance_identity=str(scope_metadata.get("instance_identity") or ""),
                instance_scope_report=scope_metadata.get("instance_scope_report"),
                instance_collection=deepcopy(report_metadata.get("instance_collection")),
                execution_completeness=str(report_dict.get("completeness") or "unknown"),
                scan_outcome=str(report_dict.get("scan_outcome") or "unknown"),
            )

        except CancellationError as e:
            duration = time.monotonic() - start_time
            reason = entry_token.reason or str(e) or "entry_cancelled"
            budget_metadata = self._entry_budget_metadata(
                duration_seconds=duration,
                budget_seconds=entry_budget_seconds,
                policy=budget_exhaustion_policy,
                force_exceeded=False,
            )
            budget_metadata["cancellation_reason"] = reason
            logger.warning(
                "[entry-worker] cancelled entry=%s key=%s reason=%s duration=%.2fs",
                entry.function_name,
                entry_key,
                reason,
                duration,
            )
            return ParallelAnalysisResult(
                function_name=entry.function_name,
                verdict="error",
                entry_identity=entry.identity_key(self.base_config.project.project_root),
                entry_file_path=entry.normalized_file_path(self.base_config.project.project_root),
                entry_signature=FunctionEntry.normalize_signature(entry.signature),
                error=reason,
                duration_seconds=duration,
                entry_budget_seconds=budget_metadata["entry_budget_seconds"],
                entry_budget_exceeded=budget_metadata["entry_budget_exceeded"],
                entry_budget_overrun_seconds=budget_metadata["entry_budget_overrun_seconds"],
                budget_exhaustion_policy=budget_exhaustion_policy,
                diff_focus=entry.diff_focus,
                metadata=budget_metadata,
            )
        except Exception as e:
            duration = time.monotonic() - start_time
            budget_metadata = self._entry_budget_metadata(
                duration_seconds=duration,
                budget_seconds=entry_budget_seconds,
                policy=budget_exhaustion_policy,
            )
            logger.exception(
                "[entry-worker] error entry=%s key=%s duration=%.2fs",
                entry.function_name,
                entry_key,
                duration,
            )
            return ParallelAnalysisResult(
                function_name=entry.function_name,
                verdict="error",
                entry_identity=entry.identity_key(self.base_config.project.project_root),
                entry_file_path=entry.normalized_file_path(self.base_config.project.project_root),
                entry_signature=FunctionEntry.normalize_signature(entry.signature),
                error=str(e),
                duration_seconds=duration,
                entry_budget_seconds=budget_metadata["entry_budget_seconds"],
                entry_budget_exceeded=budget_metadata["entry_budget_exceeded"],
                entry_budget_overrun_seconds=budget_metadata["entry_budget_overrun_seconds"],
                budget_exhaustion_policy=budget_exhaustion_policy,
                diff_focus=entry.diff_focus,
                metadata=budget_metadata,
            )
        finally:
            self._close_thread_llm_sessions()

    def _project_fast_static_entry_result(
        self,
        entry: FunctionEntry,
        scope: InstanceScope,
        scoped_index: Any,
        *,
        started: float,
    ) -> ParallelAnalysisResult:
        """Attach entry attribution without rerunning an entry workflow.

        The project pass has already registered this build’s detector output.  Reconstructing an ``Analyzer`` for each public entry
        would only rewrite empty reports and snapshots; it cannot discover or
        validate another candidate.  This projection retains the exact
        instance collection closure required by recovery while making entry
        work a metadata-only operation.
        """

        context = getattr(self, "_instance_semantics_context", None)
        snapshot = getattr(context, "snapshots", {}).get(scope.identity)
        if snapshot is None or snapshot.scope != scope:
            raise ValueError("instance_semantics_missing_for_fast_entry_projection")
        self._cancellation_token.raise_if_cancelled()
        scope_metadata = self._instance_scope_metadata(scope, scoped_index)
        entry_identity = entry.identity_key(self.base_config.project.project_root)
        selected_stages = ["local", "graph", "backend", "merge", "persist", "registration"]
        collection = {
            "schema": "zscope.instance-collection-closure.v1",
            "supported": True,
            "selected_workflow": list(DEFAULT_SCAN_STEP_IDS),
            "selected_stages": selected_stages,
            "semantics_digest": snapshot.digest,
            "scope": snapshot.scope.to_payload(),
            "stages": {
                stage: {
                    "disposition": "unsupported" if stage == "persist" else "complete",
                    "reason": (
                        "scoped_raw_knowledge_db_unavailable"
                        if stage == "persist"
                        else "fast_project_static_pass_precollected"
                    ),
                }
                for stage in selected_stages
            },
            "collection_closed": True,
            "input_current": True,
            "active_stage_errors": [],
            "unsupported_stages": {"persist": "scoped_raw_knowledge_db_unavailable"},
            "excluded_capabilities": {
                "semantic_modeling": "instance_scoped_builtin_confirmed_project_no_scan_discovery",
                "svf_taint_query": "scoped_raw_knowledge_db_unavailable",
            },
            "excluded_subchannels": (
                {"clang_knowledge_db": "scoped_raw_knowledge_db_unavailable"}
                if hasattr(scoped_index, "get_instance_backend_signals")
                else {
                    "svf_taint_query": "scoped_raw_knowledge_db_unavailable",
                    "clang_knowledge_db": "scoped_raw_knowledge_db_unavailable",
                }
            ),
            "entry_identity": entry_identity,
        }
        self._cancellation_token.raise_if_cancelled()
        duration = time.monotonic() - started
        signature = FunctionEntry.normalize_signature(entry.signature)
        metadata = {
            **scope_metadata,
            "entry_identity": entry_identity,
            "entry_signature": signature,
            "instance_semantics": snapshot.authority_policy,
            "instance_semantics_schema": snapshot.schema,
            "instance_semantics_digest": snapshot.digest,
            "instance_collection": deepcopy(collection),
            "fast_static_entry_projection": True,
            "context_tokens": 0,
            "cumulative_prompt_tokens": 0,
            "cumulative_completion_tokens": 0,
            "cumulative_total_tokens": 0,
        }
        logger.info(
            "[fast-static] entry-attribution entry=%s build=%s duration=%.4fs",
            entry.function_name,
            scope.build_context_id,
            duration,
        )
        return ParallelAnalysisResult(
            function_name=entry.function_name,
            verdict="no_issue_found",
            entry_identity=entry_identity,
            entry_file_path=entry.normalized_file_path(self.base_config.project.project_root),
            entry_signature=signature,
            duration_seconds=duration,
            diff_focus=entry.diff_focus,
            metadata=metadata,
            build_context_id=scope.build_context_id,
            usr=scope.usr,
            instance_identity=scope.identity,
            instance_scope_report=scope_metadata.get("instance_scope_report"),
            instance_collection=deepcopy(collection),
            execution_completeness="complete",
            scan_outcome="clean",
        )

    @staticmethod
    def _entry_budget_metadata(
        *,
        duration_seconds: float,
        budget_seconds: Optional[float],
        policy: str,
        force_exceeded: bool = False,
    ) -> Dict[str, Any]:
        normalized_budget = (
            float(budget_seconds)
            if budget_seconds is not None and float(budget_seconds) > 0
            else None
        )
        overrun_seconds = (
            max(0.0, float(duration_seconds) - normalized_budget)
            if normalized_budget is not None
            else 0.0
        )
        exceeded = bool(normalized_budget is not None and (force_exceeded or overrun_seconds > 0.0))
        return {
            "entry_budget_seconds": normalized_budget,
            "entry_budget_exceeded": exceeded,
            "entry_budget_overrun_seconds": overrun_seconds,
            "budget_exhaustion_policy": str(policy or "observe"),
            "entry_budget": {
                "seconds": normalized_budget,
                "exceeded": exceeded,
                "overrun_seconds": overrun_seconds,
                "policy": str(policy or "observe"),
            },
        }

    def _close_thread_llm_sessions(self) -> None:
        if not getattr(self, "_owns_llm_clients", False):
            return
        seen: Set[int] = set()
        for client in self._shared_llm_clients.values():
            client_id = id(client)
            if client_id in seen:
                continue
            seen.add(client_id)
            close_thread_session = getattr(client, "close_thread_session", None)
            if callable(close_thread_session):
                close_thread_session()

    def close(self) -> None:
        condition = self._lifecycle_condition()
        with condition:
            self._closed = True
            # A progress callback may request closure from the batch thread.
            # Its finally block will perform cleanup after scheduling drains.
            if self._active_batch_thread == threading.get_ident():
                return
            while self._active_batch_thread is not None or self._closing:
                condition.wait()
            if self._close_complete:
                return
            self._closing = True
        try:
            self._close_owned_resources()
        finally:
            with condition:
                self._closing = False
                self._close_complete = True
                condition.notify_all()

    def _close_owned_resources(self) -> None:
        scheduler = getattr(self, "_scheduler", None)
        if scheduler is not None:
            scheduler.shutdown(wait=True, cancel_futures=True)
        if getattr(self, "_owns_project_knowledge_service", False):
            Analyzer.close_project_knowledge_service(
                getattr(self, "project_knowledge_service", None)
            )
        if not getattr(self, "_owns_llm_clients", False):
            return
        seen: Set[int] = set()
        for client in getattr(self, "_shared_llm_clients", {}).values():
            client_id = id(client)
            if client_id in seen:
                continue
            seen.add(client_id)
            close_client = getattr(client, "close", None)
            if callable(close_client):
                close_client()

    def _prepare_shared_semantics(self) -> None:
        """Warm shared project semantics before entry-level analyzers fan out."""
        self._get_shared_local_pattern_semantics()
        self._get_shared_semantic_overlay()

    def _get_shared_local_pattern_semantics(self) -> LocalPatternSemantics:
        if self._shared_local_pattern_semantics is None:
            with self._shared_semantics_lock:
                if self._shared_local_pattern_semantics is None:
                    self._shared_local_pattern_semantics = LocalPatternSemanticBuilder(
                        self.code_index,
                        self.user_config,
                        self.snapshot_store,
                        (Path(path) for path in self.base_config.project.exclude_paths),
                    ).build()
        return self._shared_local_pattern_semantics

    def _get_shared_semantic_overlay(self) -> Dict[str, Any]:
        if self._shared_semantic_overlay is None:
            with self._shared_semantics_lock:
                if self._shared_semantic_overlay is None:
                    self._shared_semantic_overlay = SemanticOverlayCompiler(
                        self.user_config
                    ).compile()
        return self._shared_semantic_overlay

    def _create_config_for_entry(self, entry: FunctionEntry) -> ZScopeConfig:
        """Create a ZScopeConfig copy with the specified entry and custom prompt."""

        agents = []
        for agent_cfg in self.base_config.project.agents:
            agent_copy = copy(agent_cfg)
            entry_custom_prompt = agent_cfg.entry_custom_prompt
            if entry.custom_prompt and agent_cfg.name == "vulnerability_analyzer":
                entry_custom_prompt = entry.custom_prompt
            agent_copy.entry_custom_prompt = entry_custom_prompt
            agents.append(agent_copy)

        project = copy(self.base_config.project)
        project.entry_function = entry.function_name
        project.entry_file_path = entry.file_path
        project.entry_signature = entry.signature
        project.entry_diff_focus = entry.diff_focus
        project.entry_exposure = entry.exposure
        project.agents = agents

        config = copy(self.base_config)
        config.project = project
        # Keep entry-specific focus separate from the configured task so skill
        # routing remains driven by the global vulnerability scope.
        return config

    @staticmethod
    def _result_cost_metrics(result: ParallelAnalysisResult) -> Dict[str, Any]:
        """Preserve the producer's original metric values without rounding."""
        return {
            "duration_seconds": result.duration_seconds,
            "context_tokens": result.context_tokens,
            "cumulative_prompt_tokens": result.cumulative_prompt_tokens,
            "cumulative_completion_tokens": result.cumulative_completion_tokens,
            "cumulative_total_tokens": result.cumulative_total_tokens,
        }

    def _historical_result_cost(
        self, entry_key: str, result: ParallelAnalysisResult
    ) -> Optional[Dict[str, Any]]:
        try:
            registry = self._restored_result_costs
        except AttributeError:
            return None
        registered = registry.get(entry_key)
        if registered is None or registered[0] is not result:
            return None
        return deepcopy(registered[1])

    @timed("report_dedup_and_persist_s")
    def generate_combined_report(
        self, results: Dict[str, ParallelAnalysisResult], output_path: Optional[Path] = None
    ) -> Dict[str, Any]:
        """
        Generate a combined report from all parallel analysis results.

        Args:
            results: Dict of function name to analysis result
            output_path: Optional path to save combined report

        Returns:
            Combined report dict
        """
        all_issues: List[Dict[str, Any]] = []
        all_observations: List[Dict[str, Any]] = []
        all_terminal_states: List[Dict[str, Any]] = []
        function_summaries: List[Dict[str, Any]] = []
        historical_costs: List[Dict[str, Any]] = []
        current_results: Dict[str, ParallelAnalysisResult] = {}
        total_duration = 0.0
        base_config = getattr(self, "base_config", None)
        project_config = getattr(base_config, "project", None)
        project_root = str(getattr(project_config, "project_root", "") or "")
        project_id = str(
            getattr(project_config, "project_id", "") or Path(project_root).name or "project"
        )
        source_root = str(getattr(project_config, "project_root", "") or "")
        batch_run_id = str(getattr(self, "run_id", "") or "")
        rule_candidate_counts: Dict[str, Any] = {
            "by_engine": {},
            "by_rule": {},
            "total": 0,
        }
        all_terminal_states.extend(self._deferred_entry_terminal_states(project_id, project_root))

        for entry_key, result in results.items():
            historical_cost = self._historical_result_cost(entry_key, result)
            if historical_cost is None:
                current_results[entry_key] = result
                total_duration += result.duration_seconds
            else:
                historical_costs.append(historical_cost)
            result_rule_counts = (
                result.metadata.get("rule_candidate_counts", {})
                if isinstance(result.metadata, dict)
                else {}
            )
            if isinstance(result_rule_counts, dict):
                for dimension in ("by_engine", "by_rule"):
                    values = result_rule_counts.get(dimension)
                    if not isinstance(values, dict):
                        continue
                    target = rule_candidate_counts[dimension]
                    for key, value in values.items():
                        target[str(key)] = target.get(str(key), 0) + int(value or 0)
            all_terminal_states.extend(
                item for item in result.candidate_terminal_states if isinstance(item, dict)
            )
            validation_performance = (
                result.metadata.get("validation_performance", {})
                if isinstance(result.metadata, dict)
                else {}
            )

            function_summary = {
                "function": result.function_name,
                "entry_key": entry_key,
                "entry_identity": result.entry_identity or entry_key,
                "entry_file_path": result.entry_file_path,
                "entry_signature": result.entry_signature,
                "verdict": result.verdict,
                "issue_count": len(result.issues),
                "audit_observation_count": len(result.audit_observations),
                "duration_seconds": round(result.duration_seconds, 2),
                "entry_budget_seconds": result.entry_budget_seconds,
                "entry_budget_exceeded": result.entry_budget_exceeded,
                "entry_budget_overrun_seconds": round(result.entry_budget_overrun_seconds, 3),
                "budget_exhaustion_policy": result.budget_exhaustion_policy,
                "context_tokens": result.context_tokens,
                "cumulative_prompt_tokens": result.cumulative_prompt_tokens,
                "cumulative_completion_tokens": result.cumulative_completion_tokens,
                "cumulative_total_tokens": result.cumulative_total_tokens,
                "validation_performance": validation_performance,
                "error": result.error,
                "cost_provenance": "current_run",
            }
            if historical_cost is not None:
                function_summary.update(
                    {
                        "cost_provenance": "historical_producer_work",
                        "historical_cost": historical_cost,
                        "duration_seconds": 0.0,
                        "context_tokens": 0,
                        "cumulative_prompt_tokens": 0,
                        "cumulative_completion_tokens": 0,
                        "cumulative_total_tokens": 0,
                        "entry_budget_seconds": None,
                        "entry_budget_exceeded": False,
                        "entry_budget_overrun_seconds": 0.0,
                        "validation_performance": {},
                    }
                )
            function_summaries.append(function_summary)

            # Add function context to each issue
            for issue in result.issues:
                issue_copy = issue.copy()
                issue_copy.setdefault("analyzed_from", result.function_name)
                issue_copy.setdefault("reported_from_entry", result.entry_identity or entry_key)
                issue_copy.setdefault("entry_identity", result.entry_identity or entry_key)
                if result.entry_file_path:
                    issue_copy["entry_file_path"] = result.entry_file_path
                if result.entry_signature:
                    issue_copy["entry_signature"] = result.entry_signature
                if entry_key != result.function_name:
                    issue_copy["entry_key"] = entry_key
                self._annotate_diff_relevance(issue_copy, result.diff_focus)
                annotate_issue_identity(
                    issue_copy,
                    project_id=project_id,
                    project_root=project_root,
                    revision=str(result.metadata.get("commit_sha") or ""),
                    entry_function=result.entry_identity or entry_key,
                    run_id=batch_run_id,
                    ordinal=len(all_issues),
                    default_disposition="confirmed",
                )
                all_issues.append(issue_copy)
            for observation in result.audit_observations:
                observation_copy = observation.copy()
                observation_copy.setdefault("analyzed_from", result.function_name)
                observation_copy.setdefault(
                    "reported_from_entry",
                    result.entry_identity or entry_key,
                )
                observation_copy.setdefault(
                    "entry_identity",
                    result.entry_identity or entry_key,
                )
                if result.entry_file_path:
                    observation_copy["entry_file_path"] = result.entry_file_path
                if result.entry_signature:
                    observation_copy["entry_signature"] = result.entry_signature
                if entry_key != result.function_name:
                    observation_copy["entry_key"] = entry_key
                self._annotate_diff_relevance(observation_copy, result.diff_focus)
                annotate_issue_identity(
                    observation_copy,
                    project_id=project_id,
                    project_root=project_root,
                    revision=str(result.metadata.get("commit_sha") or ""),
                    entry_function=result.entry_identity or entry_key,
                    run_id=batch_run_id,
                    ordinal=len(all_observations),
                    default_disposition="needs_review",
                )
                all_observations.append(observation_copy)

        # The scan-level ledger is the final lifecycle authority. Entry reports
        # can be assembled while a shared validation is still in flight, so
        # replace their v3 terminal projection with one final atomic snapshot.
        ledger_snapshot: Dict[str, Any] = {}
        snapshot = getattr(
            getattr(self, "_candidate_ledger", None),
            "freeze",
            None,
        )
        if callable(snapshot):
            ledger_snapshot = snapshot()
        final_records = [
            item for item in ledger_snapshot.get("records", []) if isinstance(item, dict)
        ]
        final_by_cluster = {
            str(item.get("validation_cluster_uid") or ""): item
            for item in final_records
            if item.get("validation_cluster_uid")
        }
        canonical_projection_state: Dict[str, Any] = {
            "candidate_lifecycle_snapshot": ledger_snapshot,
            "finding_root_v1_enabled": True,
            "same_site_aggregation_enabled": True,
        }
        canonical_outcomes = (
            ReportAssembler._canonical_outcome_items(canonical_projection_state) or []
        )
        # A missing/empty ledger snapshot is not a canonical outcome set. This
        # still protects report-only helpers while the stable scan path always
        # uses canonical projection.
        canonical_projection = bool(canonical_outcomes)
        if canonical_projection:
            # A scan-level outcome is authoritative.  Per-entry reports may
            # have been assembled before another entry completed the shared
            # validation future, so they are provenance only at this point.
            all_issues = [
                item
                for item in canonical_outcomes
                if str(item.get("candidate_disposition") or "").lower() == "confirmed"
            ]
            all_observations = [
                item
                for item in canonical_outcomes
                if str(item.get("candidate_disposition") or "").lower() == "needs_review"
            ]
            self._annotate_canonical_diff_items(all_issues + all_observations, results)
            all_terminal_states = [
                {
                    key: value
                    for key, value in item.items()
                    if key != "issue" and value not in (None, "", [], {})
                }
                for item in canonical_outcomes
            ]
        elif final_by_cluster:
            all_observations = [
                item
                for item in all_observations
                if (
                    not item.get("validation_cluster_uid")
                    or str(
                        final_by_cluster.get(
                            str(item.get("validation_cluster_uid") or ""),
                            {},
                        ).get("candidate_disposition")
                        or ""
                    ).lower()
                    == "needs_review"
                )
            ]
            all_terminal_states = [
                item for item in all_terminal_states if not item.get("validation_cluster_uid")
            ]
            all_terminal_states.extend(final_records)
            all_observations.extend(
                ReportAssembler._unresolved_candidate_observations(
                    {"candidate_lifecycle_snapshot": ledger_snapshot},
                    list(all_issues) + list(all_observations),
                )
            )

        # Deduplicate confirmed issues with the same final-report semantics used
        # by single-entry reports. Observations stay programmatic to avoid an
        # extra batch LLM pass over needs_review-only material.
        interrupted = bool(getattr(self, "_interrupted", False))
        if canonical_projection:
            unique_issues = list(all_issues)
            semantic_dedup_summary = {
                "input_count": len(all_issues),
                "after_programmatic_count": len(all_issues),
                "final_count": len(all_issues),
                "llm_enabled": False,
                "canonical_projection": True,
            }
        else:
            unique_issues, semantic_dedup_summary = self._deduplicate_report_issues(
                all_issues,
                allow_llm=not interrupted,
            )
        review_observations = (
            list(all_observations)
            if canonical_projection
            else coalesce_review_observations(all_observations)
        )
        review_fingerprints = {
            str(item.get("validation_cluster_uid") or "") or str(item.get("candidate_uid") or "")
            for item in review_observations
        }
        non_review_observations = [
            item
            for item in all_observations
            if not (
                str(item.get("validation_cluster_uid") or "")
                or str(item.get("candidate_uid") or "")
            )
            in review_fingerprints
        ]
        unique_observations = (
            review_observations
            if canonical_projection
            else self._deduplicate_issues(non_review_observations) + review_observations
        )
        unique_terminal_states = [
            dict(item)
            for item in coalesce_terminal_candidates(all_terminal_states)
            if isinstance(item, dict)
        ]
        report_views = build_report_views(
            unique_issues,
            unique_observations,
            canonical_projection=canonical_projection,
            suppressed=(
                [item for item in canonical_outcomes or [] if item.get("candidate_disposition") in SUPPRESSED_DISPOSITIONS]
                if canonical_projection else list(getattr(self, "_global_validation_state", {}).get("suppressed", []))
                + [item for result in results.values() for item in result.suppressed]
            ),
        )
        view_summary = report_view_summary({"report_views": report_views})
        with_review_view = report_views.get("with_needs_review", {})

        diff_relevance_summary = self._diff_relevance_summary(unique_issues, unique_observations)
        diff_coverage = self._diff_coverage_metadata()
        global_validation_state = dict(getattr(self, "_global_validation_state", {}) or {})
        global_validation_duration = float(
            getattr(self, "_global_validation_duration_seconds", 0.0) or 0.0
        )
        fast_static_state = deepcopy(getattr(self, "_fast_static_scan_state", {}) or {})
        fast_funnel = fast_static_state.setdefault("candidate_funnel", {})
        terminal_counts = {
            "confirmed": 0,
            "rejected": 0,
            "needs_review": 0,
        }
        deduplicated_alias_count = 0
        unresolved_terminal_count = 0
        for outcome in canonical_outcomes:
            disposition = str(outcome.get("candidate_disposition") or "").lower()
            if disposition == "confirmed":
                terminal_counts["confirmed"] += 1
            elif disposition in {"rejected_with_proof", "rejected_with_evidence"}:
                terminal_counts["rejected"] += 1
            elif disposition == "needs_review":
                terminal_counts["needs_review"] += 1
            elif disposition == "deduplicated_alias":
                # Alias records preserve the audit trail for an occurrence
                # already represented by another canonical validation group.
                # They are terminal, but are not themselves a group requiring
                # a second confirmed/rejected/review decision.
                deduplicated_alias_count += 1
            elif (
                disposition != "shadow_observation"
                and str(outcome.get("record_role") or "") != "operational_obligation"
            ):
                unresolved_terminal_count += 1
        fast_funnel.update(terminal_counts)
        fast_funnel["deduplicated_aliases"] = deduplicated_alias_count
        terminal_total = sum(terminal_counts.values())
        fast_funnel["terminal"] = terminal_total
        # ``dedup`` counts build-scoped candidate records while terminal
        # outcomes count canonical validation groups.  Several records may
        # intentionally share one group, so subtracting the two units invents
        # unresolved work.  The lifecycle projection itself is authoritative:
        # every canonical group must have one of the three terminal states.
        fast_funnel["unresolved_terminal"] = (
            unresolved_terminal_count
            if canonical_projection
            else int(int(fast_funnel.get("dedup", 0) or 0) > 0)
        )
        fast_funnel["terminal_count_unit"] = "canonical_validation_group"
        fast_funnel["dedup_count_unit"] = "build_scoped_candidate_record"
        validator_telemetry: Dict[str, Any] = {
            "raw_verdicts": {},
            "parsed_verdicts": {},
            "final_verdicts": {},
            "protocol_anomaly_count": 0,
            "fact_payload_count": 0,
            "edge_payload_count": 0,
            "catalog_ref_count": 0,
            "fact_edge_ref_count": 0,
            "readable_ref_count": 0,
            "empty_ref_count": 0,
            "decision_critical_omission_count": 0,
            "noncritical_truncation_downgrade_count": 0,
            "provider_request_count": 0,
            "provider_delta_count": 0,
            "provider_no_evidence_gain_count": 0,
            "provider_resolved_count": 0,
            "provider_not_found_count": 0,
            "provider_proven_absent_count": 0,
            "provider_unsupported_count": 0,
            "provider_failure_count": 0,
            "evidence_gate_accepted_count": 0,
            "evidence_gate_blocked_count": 0,
            "evidence_gate_failure_reasons": {},
            "claim_replay_positive_count": 0,
            "claim_replay_counter_count": 0,
            "provider_payload_normalized_count": 0,
            "length_retry_count": 0,
            "json_retry_count": 0,
            "repair_thinking_disabled_count": 0,
            "protocol_exhausted_count": 0,
            "score_role": "ranking_only",
        }
        for outcome in canonical_outcomes:
            final_verdict = str(outcome.get("model_verdict") or "unavailable")
            final_counts = validator_telemetry["final_verdicts"]
            final_counts[final_verdict] = final_counts.get(final_verdict, 0) + 1
            trail = outcome.get("validator_audit_trail")
            for audit in trail if isinstance(trail, list) else []:
                if not isinstance(audit, dict):
                    continue
                raw_verdict = str(audit.get("raw_verdict") or "unavailable")
                raw_counts = validator_telemetry["raw_verdicts"]
                raw_counts[raw_verdict] = raw_counts.get(raw_verdict, 0) + 1
                parsed_verdict = raw_verdict if audit.get("parsed") is True else "unparsed"
                parsed_counts = validator_telemetry["parsed_verdicts"]
                parsed_counts[parsed_verdict] = parsed_counts.get(parsed_verdict, 0) + 1
                if audit.get("protocol_error"):
                    validator_telemetry["protocol_anomaly_count"] += 1
                if audit.get("provider_payload_normalized") is True:
                    validator_telemetry["provider_payload_normalized_count"] += 1
                validator_telemetry["json_retry_count"] += int(audit.get("json_retry_count", 0) or 0)
                validator_telemetry["length_retry_count"] += int(
                    audit.get("length_retry_count", 0) or 0
                )
                if audit.get("repair_thinking_disabled") is True:
                    validator_telemetry["repair_thinking_disabled_count"] += 1
                if audit.get("protocol_exhausted") is True:
                    validator_telemetry["protocol_exhausted_count"] += 1
            gate = outcome.get("evidence_gate")
            if isinstance(gate, dict):
                gate_key = (
                    "evidence_gate_accepted_count"
                    if gate.get("accepted") is True
                    else "evidence_gate_blocked_count"
                )
                validator_telemetry[gate_key] += 1
                claim_kind = str(gate.get("claim_kind") or "")
                if claim_kind == "positive":
                    validator_telemetry["claim_replay_positive_count"] += 1
                elif claim_kind == "counter":
                    validator_telemetry["claim_replay_counter_count"] += 1
                failure_counts = validator_telemetry["evidence_gate_failure_reasons"]
                for failure in gate.get("failures") or []:
                    key = str(failure)
                    failure_counts[key] = int(failure_counts.get(key, 0) or 0) + 1
            readability = outcome.get("validator_evidence_readability")
            if isinstance(readability, dict):
                for key in (
                    "fact_payload_count",
                    "edge_payload_count",
                    "catalog_ref_count",
                    "fact_edge_ref_count",
                    "readable_ref_count",
                    "empty_ref_count",
                    "decision_critical_omission_count",
                ):
                    validator_telemetry[key] += int(readability.get(key) or 0)
            if outcome.get("model_verdict_before_context_check") and not outcome.get(
                "validator_decision_critical_omissions"
            ):
                validator_telemetry["noncritical_truncation_downgrade_count"] += 1
            pre_llm = outcome.get("validator_pre_llm_fact_resolution")
            if isinstance(pre_llm, dict):
                statuses = pre_llm.get("statuses")
                for status in statuses if isinstance(statuses, list) else []:
                    if not isinstance(status, dict):
                        continue
                    validator_telemetry["provider_request_count"] += 1
                    value = str(status.get("status") or "")
                    if status.get("evidence_delta_hash"):
                        validator_telemetry["provider_delta_count"] += 1
                    if value == "resolved":
                        validator_telemetry["provider_resolved_count"] += 1
                    elif value == "not_found":
                        validator_telemetry["provider_not_found_count"] += 1
                        validator_telemetry["provider_no_evidence_gain_count"] += 1
                    elif value == "proven_absent":
                        validator_telemetry["provider_proven_absent_count"] += 1
                    elif value == "unsupported":
                        validator_telemetry["provider_unsupported_count"] += 1
                    elif value == "failed":
                        validator_telemetry["provider_failure_count"] += 1
        refs = int(validator_telemetry["fact_edge_ref_count"] or 0)
        requests = int(validator_telemetry["provider_request_count"] or 0)
        validator_telemetry["fact_edge_readability_rate"] = (
            round(
                int(validator_telemetry["readable_ref_count"] or 0) / refs,
                4,
            )
            if refs
            else 1.0
        )
        validator_telemetry["provider_delta_rate"] = (
            round(
                int(validator_telemetry["provider_delta_count"] or 0) / requests,
                4,
            )
            if requests
            else 1.0
        )
        fast_static_state["validator"] = validator_telemetry
        validator_sessions = int(global_validation_state.get("validator_session_count", 0) or 0)
        fast_admission = global_validation_state.get("fast_validation_admission")
        fast_admission = fast_admission if isinstance(fast_admission, dict) else {}
        validator_admitted = int(fast_admission.get("admitted", validator_sessions) or 0)
        fast_deferred = int(fast_admission.get("deferred_to_needs_review", 0) or 0)
        dedup_count = int(fast_funnel.get("dedup", 0) or 0)
        admission_counts = self._fast_validation_admission_counts(
            canonical_outcomes,
            dedup_count=dedup_count,
            validator_sessions=validator_sessions,
            fast_deferred=fast_deferred,
        )
        fast_admission["decision_ready"] = admission_counts["decision_ready"]
        fast_admission["validator_validated"] = admission_counts["validator_validated"]
        fast_admission["validation_mirror_shared"] = admission_counts["validation_mirror_shared"]
        fast_admission["decision_ready_equals_validated"] = admission_counts[
            "decision_ready_equals_validated"
        ]
        if fast_admission:
            fast_static_state["validator_admission"] = deepcopy(fast_admission)
        fast_funnel["llm"] = validator_sessions
        fast_funnel["validator_admitted"] = validator_admitted
        fast_funnel["decision_ready"] = admission_counts["decision_ready"]
        fast_funnel["validator_validated"] = admission_counts["validator_validated"]
        fast_funnel["validation_mirror_shared"] = admission_counts["validation_mirror_shared"]
        fast_funnel["fast_deferred_needs_review"] = fast_deferred
        # Deferred fast obligations are not deterministic rejections and must
        # not be mislabeled as V0 filtering.  They remain visible in the
        # explicit needs-review view while the default precision view stays
        # confirmed-only.
        fast_funnel["v0"] = admission_counts["v0"]
        active_discovery_state = dict(getattr(self, "_active_discovery_state", {}) or {})
        active_discovery_duration = float(
            active_discovery_state.get("duration_seconds", 0.0) or 0.0
        )
        total_duration += global_validation_duration
        total_duration += active_discovery_duration
        batch_wall_seconds = round(float(getattr(self, "_last_batch_wall_seconds", 0.0) or 0.0), 2)
        effective_speedup = (total_duration / batch_wall_seconds) if batch_wall_seconds > 0 else 0.0
        worker_utilization = (
            effective_speedup / max(1, int(self.max_workers or 1))
            if batch_wall_seconds > 0
            else 0.0
        )
        validation_performance_summary = self._validation_performance_summary(current_results)
        from ..reporting.artifact_reuse import artifact_reuse_summary, merge_initial_reuse, merge_query_reuse

        initial_reuse = merge_initial_reuse([
            *(result.metadata.get("validator_initial_reuse", {}) for result in current_results.values()),
            getattr(self, "_global_validation_state", {}).get("validator_initial_reuse", {}),
        ])
        query_reuse = merge_query_reuse([
            *(result.metadata.get("validator_query_reuse", {}) for result in current_results.values()),
            getattr(self, "_global_validation_state", {}).get("validator_query_reuse", {}),
        ])
        artifact_reuse = artifact_reuse_summary(active_discovery_state, initial_reuse, query_reuse)
        va_candidate_coverage_summary = self._va_candidate_coverage_summary(results)
        entry_budget_summary = self._entry_budget_summary(current_results)
        llm_iteration_budget_summary = self._llm_iteration_budget_summary(current_results)
        scan_budget_summary = dict(getattr(self, "_last_scan_budget_metadata", {}) or {})
        llm_usage_summary = self._llm_usage_summary()
        scan_token_usage = scan_token_usage_snapshot(base_config) if base_config is not None else {}
        wiki_service = getattr(self, "project_knowledge_service", None)
        wiki_telemetry_fn = getattr(wiki_service, "telemetry_snapshot", None)
        wiki_telemetry = (
            wiki_telemetry_fn()
            if callable(wiki_telemetry_fn)
            else {
                "effective_mode": "off",
                "active_effective_mode": False,
                "resolution_count": 0,
                "wiki_resolution_count": 0,
                "source_fallback_count": 0,
                "none_count": 0,
                "knowledge_context_tokens": 0,
                "incremental_fact_count": 0,
                "wiki_context_injected": False,
                "selected_constraint_ids": {},
                "selected_source_ref_ids": {},
                "fallback_reasons": {},
            }
        )
        llm_usage_summary["scan_token_usage"] = scan_token_usage
        retained_prompt_tokens = sum(r.cumulative_prompt_tokens for r in current_results.values())
        retained_completion_tokens = sum(
            r.cumulative_completion_tokens for r in current_results.values()
        )
        retained_total_tokens = sum(r.cumulative_total_tokens for r in current_results.values())
        retained_prompt_tokens += int(
            global_validation_state.get("total_cumulative_prompt_tokens", 0) or 0
        )
        retained_completion_tokens += int(
            global_validation_state.get("total_cumulative_completion_tokens", 0) or 0
        )
        retained_total_tokens += int(
            global_validation_state.get("total_cumulative_total_tokens", 0) or 0
        )
        retained_prompt_tokens += int(
            active_discovery_state.get("cumulative_prompt_tokens", 0) or 0
        )
        retained_completion_tokens += int(
            active_discovery_state.get("cumulative_completion_tokens", 0) or 0
        )
        retained_total_tokens += int(active_discovery_state.get("cumulative_total_tokens", 0) or 0)
        total_context_tokens = sum(r.context_tokens for r in current_results.values()) + int(
            global_validation_state.get("total_context_tokens", 0) or 0
        )
        total_context_tokens += int(active_discovery_state.get("context_tokens", 0) or 0)
        response_prompt_tokens = int(llm_usage_summary.get("prompt_tokens") or 0)
        response_completion_tokens = int(llm_usage_summary.get("completion_tokens") or 0)
        response_total_tokens = int(llm_usage_summary.get("total_tokens") or 0)
        # A successful response supplies one authoritative triple, including
        # valid zero values. Retained counters are only a whole-triple fallback
        # when no response was observed, and already exclude historical work.
        has_response_usage = int(llm_usage_summary.get("successful_calls") or 0) > 0
        current_prompt_tokens, current_completion_tokens, current_total_tokens = (
            (response_prompt_tokens, response_completion_tokens, response_total_tokens)
            if has_response_usage
            else (retained_prompt_tokens, retained_completion_tokens, retained_total_tokens)
        )
        historical_cost_summary = {
            "accounting_scope": "historical_producer_work",
            "results": historical_costs,
            "totals": {
                metric: sum(item["metrics"][metric] for item in historical_costs)
                for metric in (
                    "duration_seconds",
                    "context_tokens",
                    "cumulative_prompt_tokens",
                    "cumulative_completion_tokens",
                    "cumulative_total_tokens",
                )
            },
        }
        engine_capabilities = {
            entry_key: (
                result.metadata.get("engine_capabilities")
                if isinstance(result.metadata, dict)
                else {}
            )
            for entry_key, result in results.items()
        }
        project_fact_state = dict(getattr(self, "_project_fact_pass_state", {}) or {})
        project_rule_counts = project_fact_state.get("rule_candidate_counts")
        if isinstance(project_rule_counts, dict):
            for dimension in ("by_engine", "by_rule"):
                values = project_rule_counts.get(dimension)
                if not isinstance(values, dict):
                    continue
                target = rule_candidate_counts[dimension]
                for key, value in values.items():
                    target[str(key)] = target.get(str(key), 0) + int(value or 0)
        if project_fact_state:
            engine_capabilities["__project_deterministic_fact_pass__"] = {
                "project_deterministic_fact_pass": {
                    "status": str(project_fact_state.get("status") or "complete"),
                    "active": bool(project_fact_state.get("enabled", False)),
                    "candidate_count": int(project_fact_state.get("candidate_count", 0) or 0),
                    "reachable_functions": int(
                        project_fact_state.get("reachable_functions", 0) or 0
                    ),
                    "analyzed_functions": int(project_fact_state.get("analyzed_functions", 0) or 0),
                    "unresolved_internal_functions": int(
                        project_fact_state.get("unresolved_internal_functions", 0) or 0
                    ),
                    "failures": list(project_fact_state.get("failures") or []),
                }
            }
        if fast_static_state:
            engine_capabilities["__fast_static_scan__"] = {
                "fast_static_scan": {
                    "schema": str(fast_static_state.get("schema") or "zscope.fast-static-scan.v1"),
                    "status": str(fast_static_state.get("status") or "not_run"),
                    "active": bool(fast_static_state.get("activated", False)),
                    "unique_function_instances": int(
                        fast_static_state.get("unique_function_instances", 0) or 0
                    ),
                    "local_analysis_executions": int(
                        fast_static_state.get("local_analysis_executions", 0) or 0
                    ),
                    "duplicate_local_executions": int(
                        fast_static_state.get("duplicate_local_executions", 0) or 0
                    ),
                    "graph_analysis_units": int(
                        fast_static_state.get("graph_analysis_units", 0) or 0
                    ),
                    "failures": list(fast_static_state.get("failures") or []),
                }
            }
        if active_discovery_state:
            engine_capabilities["__active_discovery__"] = {
                "hierarchical_contracts": {
                    "status": str(active_discovery_state.get("status") or "not_run"),
                    "active": bool(active_discovery_state.get("enabled", False)),
                    "profile": str(active_discovery_state.get("profile") or "fast"),
                    "path": active_discovery_state.get("path"),
                    "candidate_count": int(active_discovery_state.get("candidate_count", 0) or 0),
                    "summary_count": int(active_discovery_state.get("summary_count", 0) or 0),
                    "failures": list(
                        active_discovery_state.get("failures") or active_discovery_state.get("gaps") or []
                    ),
                }
            }
        error_result_count = sum(
            1
            for result in results.values()
            if bool(result.error) or str(result.verdict).lower() == "error"
        )

        rule_candidate_counts["by_engine"] = dict(
            sorted(rule_candidate_counts["by_engine"].items())
        )
        rule_candidate_counts["by_rule"] = dict(sorted(rule_candidate_counts["by_rule"].items()))
        rule_candidate_counts["total"] = sum(rule_candidate_counts["by_rule"].values())
        effective_rules = getattr(base_config, "effective_rules", None)
        global_validation_report = {
            "enabled": self._uses_scan_validation_queue(),
            "duration_seconds": round(global_validation_duration, 4),
            "unique_group_count": int(
                global_validation_state.get("validation_group_count", 0) or 0
            ),
            "raw_occurrence_count": int(
                global_validation_state.get("scan_level_raw_occurrence_count", 0) or 0
            ),
            "drained": bool(global_validation_state.get("validation_queue_drained", False)),
            "validator_session_count": int(
                global_validation_state.get("validator_session_count", 0) or 0
            ),
            "validator_api_call_count": int(
                global_validation_state.get("validator_api_call_count", 0) or 0
            ),
            "validator_turn_distribution": dict(
                global_validation_state.get("validator_turn_distribution") or {}
            ),
            "validator_prompt_tokens_by_stage": dict(
                global_validation_state.get("validator_prompt_tokens_by_stage") or {}
            ),
            "evidence_slice_token_count": int(
                global_validation_state.get("evidence_slice_token_count", 0) or 0
            ),
            "multi_turn_outlier_count": int(
                global_validation_state.get("multi_turn_outlier_count", 0) or 0
            ),
            "fact_request_count": int(
                global_validation_state.get("validator_fact_request_count", 0) or 0
            ),
            "fact_resolution_success_count": int(
                global_validation_state.get("validator_fact_resolution_success_count", 0) or 0
            ),
            "fact_resolution_success_rate": global_validation_state.get(
                "validator_fact_resolution_success_rate"
            ),
            "evidence_recheck_count": int(
                global_validation_state.get("validator_evidence_recheck_count", 0) or 0
            ),
            "targeted_investigation_count": int(
                global_validation_state.get("validator_targeted_investigation_count", 0) or 0
            ),
            "verdict_transitions": dict(
                global_validation_state.get("validator_verdict_transitions") or {}
            ),
        }
        if "streaming_limits" in global_validation_state:
            global_validation_report["streaming_limits"] = global_validation_state["streaming_limits"]
        combined_report = {
            "rule_catalog": (
                serialize_effective_rules(effective_rules) if effective_rules is not None else {}
            ),
            "rule_candidate_counts": rule_candidate_counts,
            "type": "parallel_analysis_report",
            "summary": {
                "functions_analyzed": len(results),
                "functions_scheduled": len(results),
                "functions_completed": len(results) - error_result_count,
                "functions_failed": error_result_count,
                "total_issues": len(unique_issues),
                "unique_issues": len(unique_issues),
                "audit_observations": len(unique_observations),
                "deferred_entry_count": len(getattr(self, "deferred_entry_candidates", []) or []),
                "needs_review_issues": int(
                    with_review_view.get("included_needs_review_count") or 0
                ),
                "total_issues_with_needs_review": int(
                    with_review_view.get("issue_count") or len(with_review_view.get("issues", []))
                ),
                "total_duration_seconds": round(total_duration, 2),
                "batch_wall_seconds": batch_wall_seconds,
                "total_context_tokens": total_context_tokens,
                "total_cumulative_prompt_tokens": current_prompt_tokens,
                "total_cumulative_completion_tokens": current_completion_tokens,
                "total_cumulative_total_tokens": current_total_tokens,
                "retained_entry_prompt_tokens": retained_prompt_tokens,
                "retained_entry_completion_tokens": retained_completion_tokens,
                "retained_entry_total_tokens": retained_total_tokens,
                "llm_usage": llm_usage_summary,
                "parallel_speedup": f"{effective_speedup:.2f}x observed (using {self.max_workers} workers)",
                "parallel_worker_utilization": round(worker_utilization, 4),
                "diff_relevance": diff_relevance_summary["issues"],
                "diff_coverage": diff_coverage.get("coverage_summary", {}),
                "validation_performance": validation_performance_summary,
                "validator_initial_reuse": initial_reuse,
                "artifact_reuse": artifact_reuse,
                "global_validation_queue": dict(global_validation_report),
                "project_deterministic_fact_pass": project_fact_state,
                "fast_static_scan": fast_static_state,
                "mode_outcomes": dict(getattr(self, "_global_validation_state", {}).get("mode_outcomes", {})),
                "active_discovery": active_discovery_state,
                "va_candidate_coverage": va_candidate_coverage_summary,
                "entry_budget": entry_budget_summary,
                "llm_iteration_budget": llm_iteration_budget_summary,
                "scan_budget": scan_budget_summary,
                "semantic_dedup": semantic_dedup_summary,
                "interrupted": interrupted,
            },
            "function_results": function_summaries,
            "issues": unique_issues,
            "issues_by_severity": self._group_by_severity(unique_issues),
            "report_views": report_views,
            "issues_with_needs_review": with_review_view.get("issues", []),
            "issues_by_severity_with_needs_review": with_review_view.get("issues_by_severity", {}),
            "candidate_terminal_states": unique_terminal_states,
            "metadata": {
                "run_id": batch_run_id,
                "repo": project_root,
                "project_id": project_id,
                "source_root": source_root,
                "commit_sha": next(
                    (
                        str(result.metadata.get("commit_sha") or "")
                        for result in results.values()
                        if isinstance(result.metadata, dict) and result.metadata.get("commit_sha")
                    ),
                    "",
                ),
                "config_hash": next(
                    (
                        str(result.metadata.get("config_hash") or "")
                        for result in results.values()
                        if isinstance(result.metadata, dict) and result.metadata.get("config_hash")
                    ),
                    "",
                ),
                "effective_rules_sha256": str(
                    getattr(
                        getattr(base_config, "rule_catalog_provenance", None),
                        "effective_sha256",
                        "",
                    )
                    or ""
                ),
                "rule_catalog": (
                    serialize_effective_rules(effective_rules)
                    if effective_rules is not None
                    else {}
                ),
                "rule_candidate_counts": rule_candidate_counts,
                "runtime_spec": (
                    dict(vars(getattr(base_config, "runtime_provenance", None)))
                    if getattr(base_config, "runtime_provenance", None) is not None
                    else {}
                ),
                "scan_depth": str(getattr(getattr(base_config, "scan", None), "depth", "fast")),
                "effective_scan": {
                    "depth": str(getattr(getattr(base_config, "scan", None), "depth", "fast")),
                    "depth_source": str(
                        getattr(
                            getattr(base_config, "scan", None),
                            "depth_source",
                            "default",
                        )
                        or "default"
                    ),
                    "rollout": rollout_runtime_policy(base_config),
                },
                "rollout": rollout_runtime_policy(base_config),
                "llm_usage": scan_token_usage,
                "audit_observation_count": len(unique_observations),
                "audit_observations": unique_observations,
                "report_view_summary": view_summary,
                "diff_relevance_summary": diff_relevance_summary,
                "diff_impact_coverage": diff_coverage,
                "context_tokens": total_context_tokens,
                "cumulative_prompt_tokens": current_prompt_tokens,
                "cumulative_completion_tokens": current_completion_tokens,
                "cumulative_total_tokens": current_total_tokens,
                "instance_recovery_costs": historical_cost_summary,
                "retained_entry_prompt_tokens": retained_prompt_tokens,
                "retained_entry_completion_tokens": retained_completion_tokens,
                "retained_entry_total_tokens": retained_total_tokens,
                "llm_usage": llm_usage_summary,
                "wiki_telemetry": wiki_telemetry,
                "validation_performance": validation_performance_summary,
                "validator_initial_reuse": initial_reuse,
                "artifact_reuse": artifact_reuse,
                "global_validation_queue": dict(global_validation_report),
                "project_deterministic_fact_pass": project_fact_state,
                "fast_static_scan": fast_static_state,
                "mode_outcomes": dict(getattr(self, "_global_validation_state", {}).get("mode_outcomes", {})),
                "active_discovery": active_discovery_state,
                "va_candidate_coverage_summary": va_candidate_coverage_summary,
                "entry_budget": entry_budget_summary,
                "llm_iteration_budget": llm_iteration_budget_summary,
                "scan_budget": scan_budget_summary,
                "engine_capabilities": engine_capabilities,
                "semantic_dedup_summary": semantic_dedup_summary,
                "interrupted": interrupted,
            },
        }
        apply_report_schema_v2(
            combined_report,
            state={
                "interrupted": interrupted,
                "any_failure": error_result_count > 0,
                "candidate_terminal_states": unique_terminal_states,
                "engine_capabilities": engine_capabilities,
                "canonical_outcome_projection": canonical_projection,
                "candidate_ledger_summary": ledger_snapshot.get("summary", {}),
                "llm_usage": scan_token_usage,
                "finding_root_v1_enabled": True,
                "same_site_aggregation_enabled": True,
                "finding_root_count": int(
                    canonical_projection_state.get("finding_root_count", 0) or 0
                ),
                "finding_root_alias_count": int(
                    canonical_projection_state.get("finding_root_alias_count", 0) or 0
                ),
                "aggregation_count": int(
                    canonical_projection_state.get("aggregation_count", 0) or 0
                ),
                "aggregation_alias_count": int(
                    canonical_projection_state.get("aggregation_alias_count", 0) or 0
                ),
                "budget_exhaustion_policy": str(
                    global_validation_state.get("budget_exhaustion_policy") or "observe"
                ),
                "validation_queue_drained": bool(
                    global_validation_state.get("validation_queue_drained", False)
                ),
                "validator_session_count": int(
                    global_validation_state.get("validator_session_count", 0) or 0
                ),
                "validator_api_call_count": int(
                    global_validation_state.get("validator_api_call_count", 0) or 0
                ),
                "validator_turn_distribution": dict(
                    global_validation_state.get("validator_turn_distribution") or {}
                ),
                "validator_prompt_tokens_by_stage": dict(
                    global_validation_state.get("validator_prompt_tokens_by_stage") or {}
                ),
                "evidence_slice_token_count": int(
                    global_validation_state.get("evidence_slice_token_count", 0) or 0
                ),
                "multi_turn_outlier_count": int(
                    global_validation_state.get("multi_turn_outlier_count", 0) or 0
                ),
                "snapshot_model_call_count": int(
                    global_validation_state.get("snapshot_model_call_count", 0) or 0
                ),
                "fact_query_cache_hit_count": int(
                    global_validation_state.get("fact_query_cache_hit_count", 0) or 0
                ),
            },
            issues=unique_issues,
            observations=unique_observations,
            metadata=combined_report["metadata"],
            entry_function="__batch__",
        )
        from ..benchmarking.protocol import candidate_funnel

        combined_report["metadata"]["candidate_funnel"] = candidate_funnel(combined_report)
        from ..retrieval.build_context import scan_build_coverage

        build_coverage = scan_build_coverage(
            # Combined coverage describes the whole stored index: resolve a
            # scoped facade back to its base so a per-entry "instance" view can
            # never become the scan counts of the combined report.
            _unwrapped_coverage_source(getattr(self, "code_index", None))
        )
        if fast_static_state.get("enabled") is True:
            input_status = build_coverage.get("instance_input_status")
            input_status = input_status if isinstance(input_status, dict) else {}
            expected_instances = int(build_coverage.get("instances", 0) or 0)
            inputs_current = bool(expected_instances) and len(input_status) == expected_instances
            inputs_current = inputs_current and all(
                str(value) == "current" for value in input_status.values()
            )
            project_scan_complete = bool(
                fast_static_state.get("activated")
                and fast_static_state.get("completed_build_contexts")
                == fast_static_state.get("planned_build_contexts")
                and build_coverage.get("extraction_complete") is True
                and inputs_current
            )
            build_coverage["scan_complete"] = project_scan_complete
            if not project_scan_complete:
                reasons = list(build_coverage.get("reasons") or [])
                if "fast_project_scan_incomplete" not in reasons:
                    reasons.append("fast_project_scan_incomplete")
                build_coverage["reasons"] = reasons
                build_coverage["status"] = "partial"
            fast_static_state["build_coverage_qualified"] = bool(
                project_scan_complete
                and not fast_static_state.get("link_coverage", {}).get("uncovered_build_contexts")
                and not fast_static_state.get("link_coverage", {}).get("unclosed_edges")
            )
            fast_static_state["formal_qualified"] = bool(
                fast_static_state.get("formal_qualified")
                and fast_static_state["build_coverage_qualified"]
            )
            combined_report["summary"]["fast_static_scan"] = fast_static_state
            combined_report["metadata"]["fast_static_scan"] = fast_static_state
        combined_report["metadata"]["build_coverage"] = build_coverage
        from ..snapshots.policy import SNAPSHOT_CANDIDATE_POLICY_VERSION

        combined_report["metadata"]["snapshot_candidate_policy"] = SNAPSHOT_CANDIDATE_POLICY_VERSION
        semantic_result = getattr(self, "semantic_result", None)
        if semantic_result is not None:
            combined_report["metadata"][
                "semantic_contract_version"
            ] = semantic_result.contract_version
            combined_report["metadata"]["semantic_modeling"] = semantic_result.stats.to_dict()
            combined_report["metadata"][
                "semantic_snapshot_candidates"
            ] = semantic_result.suspicious_metrics
            if getattr(semantic_result, "demand_plan", None):
                combined_report["metadata"]["semantic_model_demand"] = deepcopy(
                    semantic_result.demand_plan
                )
            if semantic_result.partial:
                combined_report["completeness"] = "partial"
                combined_report["scan_outcome"] = "incomplete"
                combined_report.setdefault("run_manifest", {})["completeness"] = "partial"
                combined_report["run_manifest"]["scan_outcome"] = "incomplete"

        # Keep the exact post-validation projection available to the Markdown
        # renderer.  Entry results are deliberately only intermediate
        # provenance: the scan-level ledger may replace them with a canonical
        # confirmed/needs_review outcome after all workers have completed.
        self._last_combined_report = combined_report

        if output_path:
            from ..reporting.json_io import write_report_atomic

            write_report_atomic(output_path, combined_report)
            logger.info(f"Combined report saved to: {output_path}")

        return combined_report

    def _deferred_entry_terminal_states(
        self,
        project_id: str,
        project_root: str,
    ) -> List[Dict[str, Any]]:
        terminal: List[Dict[str, Any]] = []
        for candidate in getattr(self, "deferred_entry_candidates", []) or []:
            if not isinstance(candidate, dict):
                continue
            identity_payload = {
                "project": project_id,
                "function": candidate.get("function_name"),
                "file": FunctionEntry(
                    function_name=str(candidate.get("function_name") or ""),
                    file_path=str(candidate.get("file_path") or "") or None,
                ).normalized_file_path(Path(project_root)),
                "signature": candidate.get("signature"),
            }
            digest = hashlib.sha256(
                json.dumps(
                    identity_payload,
                    ensure_ascii=False,
                    sort_keys=True,
                    default=str,
                ).encode("utf-8")
            ).hexdigest()[:24]
            terminal.append(
                {
                    "candidate_schema_version": "zscope.entry-candidate.v1",
                    "candidate_uid": f"ENTRY_{digest}",
                    "candidate_disposition": "deferred_budget",
                    "status": "deferred_budget",
                    "deferred_reason": candidate.get("deferred_reason") or "entry_discovery_budget",
                    "function": candidate.get("function_name"),
                    "file": candidate.get("file_path"),
                    "signature": candidate.get("signature"),
                    "exposure": candidate.get("exposure"),
                }
            )
        return terminal

    @staticmethod
    def _fast_validation_admission_counts(
        canonical_outcomes: Sequence[Mapping[str, Any]],
        *,
        dedup_count: int,
        validator_sessions: int,
        fast_deferred: int,
    ) -> Dict[str, Any]:
        mirror_shared = sum(
            1
            for outcome in canonical_outcomes
            if str(outcome.get("candidate_disposition") or "").lower() == "deduplicated_alias"
            and bool(outcome.get("validation_mirror_primary_uid"))
        )
        decision_ready = sum(
            1
            for outcome in canonical_outcomes
            if outcome.get("validator_decision_ready") is True
            and not (
                str(outcome.get("candidate_disposition") or "").lower() == "deduplicated_alias"
                and bool(outcome.get("validation_mirror_primary_uid"))
            )
        )
        validator_validated = sum(
            1 for outcome in canonical_outcomes if outcome.get("validator_validated") is True
        )
        return {
            "decision_ready": decision_ready,
            "validator_validated": validator_validated,
            "validation_mirror_shared": mirror_shared,
            "decision_ready_equals_validated": decision_ready == validator_validated,
            "v0": max(0, dedup_count - validator_sessions - fast_deferred - mirror_shared),
        }

    def _validation_performance_summary(
        self,
        results: Dict[str, ParallelAnalysisResult],
    ) -> Dict[str, Any]:
        keys = (
            "iterations",
            "tool_call_count",
            "validator_fast_path_attempted",
            "validator_fast_path_accepted",
            "validator_cache_hit",
            "validator_inflight_coalesced",
            "validation_group_count",
            "validation_group_merged_count",
            "validation_mirror_shared_count",
            "prevalidation_decision_count",
            "deterministic_prevalidation_decision_count",
            "deterministic_prevalidation_confirmed_count",
            "deterministic_prevalidation_rejected_count",
            "deterministic_prevalidation_conflict_count",
            "validator_avoided_count",
            "clang_prevalidation_decision_count",
            "static_audit_observation_count",
            "static_suppressed_count",
        )
        summary: Dict[str, Any] = {key: 0 for key in keys}
        for result in results.values():
            metadata = result.metadata if isinstance(result.metadata, dict) else {}
            raw_perf = metadata.get("validation_performance")
            perf: Dict[str, Any] = raw_perf if isinstance(raw_perf, dict) else {}
            for key in keys:
                try:
                    summary[key] += int(perf.get(key, 0) or 0)
                except (TypeError, ValueError):
                    continue
        raw_global_state = getattr(self, "_global_validation_state", {})
        global_state: Dict[str, Any] = (
            raw_global_state if isinstance(raw_global_state, dict) else {}
        )
        for key in keys:
            try:
                summary[key] += int(global_state.get(key, 0) or 0)
            except (TypeError, ValueError):
                continue
        raw_occurrences = int(global_state.get("scan_level_raw_occurrence_count", 0) or 0)
        scan_groups = int(global_state.get("validation_group_count", 0) or 0)
        grouped_aliases = max(0, raw_occurrences - scan_groups)
        if grouped_aliases:
            summary["validation_group_merged_count"] += grouped_aliases
        summary["scan_level_raw_occurrence_count"] = raw_occurrences
        summary["scan_level_grouped_alias_count"] = grouped_aliases
        # The eligibility denominator intentionally includes only occurrences
        # already assigned to a canonical validation cluster.  Legacy records
        # without a structural identity remain visible but cannot be counted as
        # safely coalescible work.
        eligible_occurrences = int(
            global_state.get("eligible_alias_occurrence_count", raw_occurrences) or 0
        )
        eligible_groups = int(global_state.get("eligible_validation_group_count", scan_groups) or 0)
        eligible_aliases = max(0, eligible_occurrences - eligible_groups)
        summary["eligible_alias_occurrence_count"] = eligible_occurrences
        summary["eligible_validation_group_count"] = eligible_groups
        summary["eligible_coalescing_rate"] = (
            round(eligible_aliases / eligible_occurrences, 4) if eligible_occurrences else 1.0
        )
        summary["all_occurrence_reduction_rate"] = (
            round(grouped_aliases / raw_occurrences, 4) if raw_occurrences else 1.0
        )
        eligible_duplicate_requests = int(
            global_state.get("eligible_duplicate_request_count", 0) or 0
        )
        coalesced_duplicate_requests = int(
            global_state.get("coalesced_duplicate_request_count", 0) or 0
        )
        summary["eligible_duplicate_request_count"] = eligible_duplicate_requests
        summary["coalesced_duplicate_request_count"] = coalesced_duplicate_requests
        summary["coalescing_hit_rate"] = (
            round(coalesced_duplicate_requests / eligible_duplicate_requests, 4)
            if eligible_duplicate_requests
            else 1.0
        )
        summary["cluster_fragmentation_by_reason"] = dict(
            global_state.get("cluster_fragmentation_by_reason") or {}
        )
        summary["structural_coalescing_rate"] = (
            round(grouped_aliases / raw_occurrences, 4) if raw_occurrences else 1.0
        )
        eligible = int(summary.get("validation_group_merged_count") or 0)
        reused = int(summary.get("validator_cache_hit") or 0)
        summary["validation_reuse_rate"] = (
            round(min(1.0, reused / eligible), 4) if eligible else 1.0
        )
        return summary

    @staticmethod
    def _entry_budget_summary(
        results: Dict[str, ParallelAnalysisResult],
    ) -> Dict[str, Any]:
        budgeted = [
            result for result in results.values() if result.entry_budget_seconds is not None
        ]
        exceeded = [result for result in budgeted if result.entry_budget_exceeded]
        policies = sorted(
            {str(result.budget_exhaustion_policy or "observe") for result in results.values()}
        )
        return {
            "policy": policies[0] if len(policies) == 1 else "mixed",
            "measured_entry_count": len(results),
            "budgeted_entry_count": len(budgeted),
            "exceeded_entry_count": len(exceeded),
            "total_overrun_seconds": round(
                sum(result.entry_budget_overrun_seconds for result in exceeded),
                3,
            ),
            "max_overrun_seconds": round(
                max(
                    (result.entry_budget_overrun_seconds for result in exceeded),
                    default=0.0,
                ),
                3,
            ),
        }

    @staticmethod
    def _llm_iteration_budget_summary(
        results: Dict[str, ParallelAnalysisResult],
    ) -> Dict[str, Any]:
        observations: List[Dict[str, Any]] = []
        exceeded_entries: set[str] = set()
        for entry_key, result in results.items():
            metadata = result.metadata if isinstance(result.metadata, dict) else {}
            for raw in metadata.get("budget_observations", []) or []:
                if (
                    not isinstance(raw, dict)
                    or raw.get("kind") != "llm_iteration_budget"
                    or not raw.get("budget_reached")
                ):
                    continue
                item = dict(raw)
                item["entry_identity"] = result.entry_identity or entry_key
                observations.append(item)
                exceeded_entries.add(result.entry_identity or entry_key)
        return {
            "budget_reached_count": len(observations),
            "affected_entry_count": len(exceeded_entries),
            "hard_failure_count": sum(1 for item in observations if item.get("hard_failure")),
            "observations": observations,
        }

    def _begin_llm_usage_batch(self) -> None:
        # The constructor/factory start includes this run's earlier modeling
        # and Wiki work. Only a subsequent batch on this analyzer starts anew.
        if getattr(self, "_llm_usage_batch_started", False):
            self._llm_usage_baseline = _llm_client_usage_snapshots(self._shared_llm_clients)
        self._llm_usage_batch_started = True

    def _windowed_llm_usage_snapshot(
        self, client_id: int, lifetime: Dict[str, Any]
    ) -> Dict[str, Any]:
        try:
            baselines = self._llm_usage_baseline
        except AttributeError:
            # Preserve the standalone projection helper for legacy callers
            # that did not construct an analyzer or open a batch.
            return lifetime
        baseline = baselines.get(client_id)
        counters = (
            "successful_calls",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "estimated_calls",
            "provider_reported_calls",
        )
        if baseline is None:
            # A newly substituted client has no measured start. Its lifetime
            # counters cannot prove how much belongs to the current batch.
            return {
                **{key: 0 for key in counters},
                "accounting_scope": "current_analyzer_batch_response_boundary",
                "accounting_gap": "client_added_after_usage_window_start",
                "lifetime_usage": lifetime,
            }
        snapshot: Dict[str, Any] = {
            key: max(0, int(lifetime.get(key) or 0) - int(baseline.get(key) or 0))
            for key in counters
        }
        calls = snapshot["successful_calls"]
        duration = max(
            0.0,
            float(lifetime.get("successful_call_wall_seconds_total") or 0.0)
            - float(baseline.get("successful_call_wall_seconds_total") or 0.0),
        )
        snapshot.update(
            {
                "accounting_scope": "current_analyzer_batch_response_boundary",
                "lifetime_usage": lifetime,
                "provider_usage_coverage": (
                    snapshot["provider_reported_calls"] / calls if calls else 0.0
                ),
                "successful_call_wall_seconds_total": duration,
                "successful_call_wall_seconds_mean": duration / calls if calls else 0.0,
            }
        )
        for suffix in ("p50", "p95", "max"):
            key = f"successful_call_wall_seconds_{suffix}"
            # Quantiles cannot be subtracted from cumulative summaries. Keep
            # prior lifetime values explicit instead of labeling them current.
            snapshot[key] = (
                0.0
                if not calls
                else (None if int(baseline.get("successful_calls") or 0) else lifetime.get(key))
            )
        return snapshot

    def _llm_usage_summary(self) -> Dict[str, Any]:
        """Aggregate response-boundary usage without losing cancelled entry work."""

        clients = getattr(self, "_shared_llm_clients", {}) or {}
        unique: Dict[int, Dict[str, Any]] = {}
        for ref, client in clients.items():
            client_id = id(client)
            row = unique.setdefault(
                client_id,
                {
                    "refs": [],
                    "client": client,
                },
            )
            row["refs"].append(str(ref))

        totals: Dict[str, Any] = {
            "successful_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "estimated_calls": 0,
            "provider_reported_calls": 0,
        }
        per_client: List[Dict[str, Any]] = []
        call_wall_seconds_total = 0.0
        call_wall_seconds_p50 = 0.0
        call_wall_seconds_p95 = 0.0
        call_wall_seconds_max = 0.0
        wall_distribution_known = True
        for client_id, row in unique.items():
            snapshotter = getattr(row["client"], "usage_snapshot", None)
            if not callable(snapshotter):
                continue
            raw = snapshotter()
            lifetime = dict(raw) if isinstance(raw, dict) else {}
            snapshot = self._windowed_llm_usage_snapshot(client_id, lifetime)
            if any(
                snapshot.get(f"successful_call_wall_seconds_{suffix}") is None
                for suffix in ("p50", "p95", "max")
            ):
                wall_distribution_known = False
            for key in totals:
                totals[key] += int(snapshot.get(key) or 0)
            call_wall_seconds_total += float(
                snapshot.get("successful_call_wall_seconds_total") or 0.0
            )
            call_wall_seconds_p50 = max(
                call_wall_seconds_p50,
                float(snapshot.get("successful_call_wall_seconds_p50") or 0.0),
            )
            call_wall_seconds_p95 = max(
                call_wall_seconds_p95,
                float(snapshot.get("successful_call_wall_seconds_p95") or 0.0),
            )
            call_wall_seconds_max = max(
                call_wall_seconds_max,
                float(snapshot.get("successful_call_wall_seconds_max") or 0.0),
            )
            per_client.append(
                {
                    "llm_refs": sorted(set(row["refs"])),
                    **snapshot,
                }
            )

        successful_calls = totals["successful_calls"]
        totals["provider_usage_coverage"] = round(
            (totals["provider_reported_calls"] / successful_calls if successful_calls else 0.0),
            4,
        )
        totals["successful_call_wall_seconds_total"] = round(call_wall_seconds_total, 4)
        totals["successful_call_wall_seconds_mean"] = round(
            call_wall_seconds_total / successful_calls if successful_calls else 0.0,
            4,
        )
        # Benchmarks normally use one effective profile. For multiple clients these are
        # conservative maxima; per-client distributions remain available below.
        totals["successful_call_wall_seconds_p50"] = (
            round(call_wall_seconds_p50, 4) if wall_distribution_known else None
        )
        totals["successful_call_wall_seconds_p95"] = (
            round(call_wall_seconds_p95, 4) if wall_distribution_known else None
        )
        totals["successful_call_wall_seconds_max"] = (
            round(call_wall_seconds_max, 4) if wall_distribution_known else None
        )
        return {
            **totals,
            "accounting_scope": "successful_response_boundary",
            "usage_window": "current_analyzer_batch",
            "failed_or_disconnected_request_usage": "unknown",
            "per_client": per_client,
        }

    @staticmethod
    def _va_candidate_coverage_summary(
        results: Dict[str, ParallelAnalysisResult],
    ) -> Dict[str, int]:
        summary: Dict[str, int] = {}
        for result in results.values():
            metadata = result.metadata if isinstance(result.metadata, dict) else {}
            coverage = metadata.get("va_candidate_coverage_summary")
            if not isinstance(coverage, dict):
                continue
            for key, value in coverage.items():
                try:
                    summary[key] = summary.get(key, 0) + int(value or 0)
                except (TypeError, ValueError):
                    continue
        return summary

    @classmethod
    def _annotate_canonical_diff_items(
        cls, items: List[Dict[str, Any]], results: Dict[str, ParallelAnalysisResult]
    ) -> None:
        by_entry: Dict[str, Dict[str, Any]] = {}
        by_name: Dict[str, List[Dict[str, Any]]] = {}
        combined: Dict[str, Any] = {}
        for key, result in results.items():
            focus = result.diff_focus
            if not focus or focus.get("mode") != "diff_impact":
                continue
            by_entry[key] = focus
            if result.entry_identity:
                by_entry[result.entry_identity] = focus
            by_name.setdefault(result.function_name, []).append(focus)
            if not combined:
                combined = {
                    **focus,
                    "entry_function": "",
                    "entry_exposure": "",
                    "changed_functions": [],
                    "affected_paths": [],
                    "fallback_reasons": [],
                }
            for field in ("changed_functions", "affected_paths", "fallback_reasons"):
                combined[field].extend(focus.get(field) or [])
        if not combined:
            return
        for item in items:
            focus = next(
                (
                    by_entry[str(item[key])]
                    for key in ("entry_identity", "entry_key", "reported_from_entry")
                    if str(item.get(key) or "") in by_entry
                ),
                None,
            )
            if focus is None:
                for path in item.get("entry_paths") or []:
                    if isinstance(path, list) and path:
                        roots = by_name.get(str(path[0]), [])
                        if len(roots) == 1:
                            focus = roots[0]
                            break
            selected = focus or combined
            # A shared cluster can belong to more than one changed entry.
            if (
                focus
                and cls._diff_granularity(item, focus) != "changed_line"
                and cls._diff_granularity(item, combined) == "changed_line"
            ):
                selected = combined
            cls._annotate_diff_relevance(item, selected)

    @classmethod
    def _annotate_diff_relevance(
        cls,
        issue: Dict[str, Any],
        diff_focus: Optional[Dict[str, Any]],
    ) -> None:
        if not isinstance(diff_focus, dict) or diff_focus.get("mode") != "diff_impact":
            return
        granularity = cls._diff_granularity(issue, diff_focus)
        relevance = granularity if granularity in {"existing", "unknown"} else "incremental"
        issue["diff_relevance_granularity"] = granularity
        label = {
            "incremental": "[增量]",
            "existing": "[存量]",
            "unknown": "[影响待确认]",
        }.get(relevance, "[影响待确认]")
        issue["diff_relevance"] = relevance
        issue["diff_relevance_label"] = label
        issue["diff_focus"] = cls._compact_diff_focus_for_issue(diff_focus)
        cls._prefix_issue_summary(issue, label)

    @classmethod
    def _classify_diff_relevance(
        cls,
        issue: Dict[str, Any],
        diff_focus: Dict[str, Any],
    ) -> str:
        granularity = cls._diff_granularity(issue, diff_focus)
        return granularity if granularity in {"existing", "unknown"} else "incremental"

    @classmethod
    def _diff_granularity(cls, issue: Dict[str, Any], diff_focus: Dict[str, Any]) -> str:
        changed_functions = diff_focus.get("changed_functions")
        if not isinstance(changed_functions, list):
            return "unknown"
        issue_func = str(issue.get("function") or issue.get("func_name") or "")
        issue_file, issue_line = parse_issue_location_preserving_path_case(
            str(issue.get("location") or "")
        )
        same_function = False
        for change in changed_functions:
            if not isinstance(change, dict):
                continue
            same_file = cls._same_report_path(issue_file or "", str(change.get("file_path") or ""))
            if same_file and issue_line and change.get("change_kind") != "header_declaration":
                if issue_line in {
                    int(n) for n in change.get("changed_lines") or [] if str(n).isdigit()
                }:
                    return "changed_line"
                start = change.get("start_line") or 0
                end = change.get("end_line") or 0
                if start and start <= issue_line <= end:
                    same_function = True
            if (
                issue_func
                and issue_func == change.get("function_name")
                and (same_file or not issue_file)
            ):
                same_function = True
        if same_function:
            return "changed_function_untouched_line"

        affected_path_nodes: Set[str] = set()
        affected_path_pairs: Set[tuple[str, str]] = set()
        saw_path_refs = False
        for path_item in diff_focus.get("affected_paths") or []:
            if not isinstance(path_item, dict):
                continue
            path = path_item.get("path")
            if isinstance(path, list):
                affected_path_nodes.update(str(node) for node in path if str(node))
            for ref in path_item.get("path_refs") or []:
                if not isinstance(ref, dict):
                    continue
                saw_path_refs = True
                ref_name = str(ref.get("function_name") or "")
                ref_file = str(ref.get("file_path") or "")
                if ref_name and ref_file:
                    affected_path_pairs.add((ref_name, ref_file))
        if issue_func and issue_file and affected_path_pairs:
            if any(
                name == issue_func and cls._same_report_path(issue_file, file_path)
                for name, file_path in affected_path_pairs
            ):
                return "affected_path_collateral"
        elif (
            issue_func
            and issue_func in affected_path_nodes
            and (not issue_file or not saw_path_refs)
        ):
            return "affected_path_collateral"
        if diff_focus.get("fallback_reasons"):
            return "unknown"
        return "existing"

    @staticmethod
    def _same_report_path(left: str, right: str) -> bool:
        left_norm = str(left or "").replace("\\", "/").lstrip("./")
        right_norm = str(right or "").replace("\\", "/").lstrip("./")
        return bool(
            left_norm
            and right_norm
            and (
                left_norm == right_norm
                or left_norm.endswith("/" + right_norm)
                or right_norm.endswith("/" + left_norm)
            )
        )

    @staticmethod
    def _compact_diff_focus_for_issue(diff_focus: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "component": diff_focus.get("component", ""),
            "base_ref": diff_focus.get("base_ref", ""),
            "head_ref": diff_focus.get("head_ref", ""),
            "entry_function": diff_focus.get("entry_function", ""),
            "entry_exposure": diff_focus.get("entry_exposure", ""),
            "fallback_reasons": list(diff_focus.get("fallback_reasons") or []),
            "changed_functions": [
                {
                    "function_name": item.get("function_name", ""),
                    "file_path": item.get("file_path", ""),
                    "changed_lines": list(item.get("changed_lines") or []),
                }
                for item in diff_focus.get("changed_functions") or []
                if isinstance(item, dict)
            ],
        }

    @staticmethod
    def _prefix_issue_summary(issue: Dict[str, Any], label: str) -> None:
        for key in ("title", "summary", "description"):
            value = issue.get(key)
            if not isinstance(value, str) or not value.strip():
                continue
            if (
                value.startswith("[增量]")
                or value.startswith("[存量]")
                or value.startswith("[影响待确认]")
            ):
                return
            issue[key] = f"{label} {value}"
            return
        issue["summary"] = label

    @staticmethod
    def _diff_relevance_summary(
        issues: List[Dict[str, Any]],
        observations: List[Dict[str, Any]],
    ) -> Dict[str, Dict[str, int]]:
        def count(items: List[Dict[str, Any]]) -> Dict[str, int]:
            result = {"incremental": 0, "existing": 0, "unknown": 0, "unscoped": 0}
            for item in items:
                relevance = str(item.get("diff_relevance") or "unscoped")
                if relevance not in result:
                    relevance = "unknown"
                result[relevance] += 1
            return result

        def granular(items: List[Dict[str, Any]]) -> Dict[str, int]:
            totals: Dict[str, int] = {}
            for item in items:
                key = str(item.get("diff_relevance_granularity") or "unscoped")
                totals[key] = totals.get(key, 0) + 1
            return totals

        return {
            "issues": count(issues),
            "audit_observations": count(observations),
            "issues_by_granularity": granular(issues),
            "audit_observations_by_granularity": granular(observations),
        }

    def _diff_coverage_metadata(self) -> Dict[str, Any]:
        if not hasattr(self, "base_config"):
            return {}
        project = getattr(self.base_config, "project", None)
        entry_list = getattr(project, "entry_functions_list", None)
        if not entry_list:
            return {}
        path = Path(entry_list)
        if not path.exists() or not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.debug("Unable to read diff coverage metadata from %s: %s", path, exc)
            return {}
        diff_impact = data.get("diff_impact") if isinstance(data, dict) else None
        if not isinstance(diff_impact, dict):
            return {}
        return {
            "coverage_summary": diff_impact.get("coverage_summary") or {},
            "function_coverage": diff_impact.get("function_coverage") or [],
            "analysis_obligations": diff_impact.get("analysis_obligations") or [],
        }

    @staticmethod
    def _markdown_report_status(issue: Dict[str, Any]) -> str:
        """Return one stable display status for final-report issue projections."""
        status = str(issue.get("validation_status") or "").strip().lower()
        if status:
            return status
        disposition = str(issue.get("candidate_disposition") or "").strip().lower()
        if disposition == "confirmed":
            return "validated"
        if disposition == "needs_review":
            return "needs_review"
        finding_kind = str(issue.get("finding_kind") or "").strip().lower()
        return "needs_review" if finding_kind == "needs_review" else ""

    @staticmethod
    def _markdown_issue_entry(issue: Dict[str, Any]) -> str:
        """Choose the human-facing entry label carried by a final issue."""
        for key in ("analyzed_from", "function", "entry_function", "entry_identity"):
            value = str(issue.get(key) or "").strip()
            if value:
                return value
        return "unknown"

    def _generate_markdown_from_combined_report(
        self, report: Dict[str, Any], output_path: Path
    ) -> str:
        """Render Markdown from the same final projection written as JSON.

        The old renderer consumed ``ParallelAnalysisResult`` objects directly.
        Those objects can be assembled before the shared validation queue
        closes, so they are not authoritative for final dispositions.  This
        renderer intentionally consumes only the post-schema combined report.
        """
        summary_value = report.get("summary")
        summary = summary_value if isinstance(summary_value, dict) else {}
        metadata_value = report.get("metadata")
        metadata = metadata_value if isinstance(metadata_value, dict) else {}
        raw_issues = report.get("issues")
        issues = (
            [item for item in raw_issues if isinstance(item, dict)]
            if isinstance(raw_issues, list)
            else []
        )

        raw_review_items = metadata.get("audit_observations")
        review_items = (
            [item for item in raw_review_items if isinstance(item, dict)]
            if isinstance(raw_review_items, list)
            else []
        )
        if not review_items:
            review_view = (
                report.get("report_views", {}).get("with_needs_review", {})
                if isinstance(report.get("report_views"), dict)
                else {}
            )
            raw_view_issues = review_view.get("issues") if isinstance(review_view, dict) else []
            review_items = (
                [
                    item
                    for item in raw_view_issues
                    if isinstance(item, dict)
                    and self._markdown_report_status(item)
                    in {"needs_review", "uncertain", "unvalidated"}
                ]
                if isinstance(raw_view_issues, list)
                else []
            )
        # Keep Markdown aligned with the report's displayed review view while
        # avoiding confirmed findings duplicated into that view.
        review_items = [
            item
            for item in review_items
            if self._markdown_report_status(item) in {"needs_review", "uncertain", "unvalidated"}
        ]

        raw_function_results = report.get("function_results")
        function_results = (
            [item for item in raw_function_results if isinstance(item, dict)]
            if isinstance(raw_function_results, list)
            else []
        )
        if not function_results:
            function_results = [
                {
                    "function": result.function_name,
                    "entry_identity": result.entry_identity,
                    "entry_key": key,
                    "verdict": result.verdict,
                }
                for key, result in sorted(getattr(self, "_last_markdown_results", {}).items())
            ]

        item_alias_keys = (
            "analyzed_from",
            "function",
            "entry_function",
            "entry_identity",
            "reported_from_entry",
            "entry_key",
            "entry_file_path",
        )
        fn_alias_keys = ("function", "entry_identity", "entry_key", "entry_file_path")

        def build_alias_index(rows: List[Dict[str, Any]]) -> Dict[str, List[int]]:
            index: Dict[str, List[int]] = {}
            for idx, row in enumerate(rows):
                seen_values: set[str] = set()
                for key in item_alias_keys:
                    val = str(row.get(key) or "").strip()
                    if val and val not in seen_values:
                        seen_values.add(val)
                        index.setdefault(val, []).append(idx)
            return index

        issue_index = build_alias_index(issues)
        review_index = build_alias_index(review_items)

        function_rows: List[Dict[str, Any]] = []
        for item in function_results:
            aliases = {
                str(item.get(key) or "").strip()
                for key in fn_alias_keys
                if str(item.get(key) or "").strip()
            }
            matched_issue_idxs: set[int] = set()
            matched_review_idxs: set[int] = set()
            for alias in aliases:
                if alias in issue_index:
                    matched_issue_idxs.update(issue_index[alias])
                if alias in review_index:
                    matched_review_idxs.update(review_index[alias])
            matched_issues = [issues[i] for i in sorted(matched_issue_idxs)]
            matched_review = [review_items[i] for i in sorted(matched_review_idxs)]
            display_verdict = str(item.get("verdict") or "unknown")
            if matched_issues:
                display_verdict = "issues_found"
            elif matched_review and display_verdict == "no_issue_found":
                display_verdict = "needs_review"
            function_rows.append(
                {
                    "item": item,
                    "issues": matched_issues,
                    "review": matched_review,
                    "verdict": display_verdict,
                }
            )

        functions_analyzed = int(summary.get("functions_analyzed") or len(function_results))
        issues_found = len(issues)
        error_count = int(summary.get("functions_failed") or 0)
        no_issue_count = sum(row["verdict"] == "no_issue_found" for row in function_rows)
        deferred_count = int(summary.get("deferred_entry_count") or 0)
        completeness = str(
            report.get("completeness")
            or ("incomplete" if error_count or deferred_count else "complete")
        )

        md = [
            "# Z-SCOPE Batch Analysis Report",
            "",
            "## Summary",
            f"- **Completeness**: {completeness}",
            f"- **Functions Analyzed**: {functions_analyzed}",
            f"- **Issues Found**: {issues_found}",
            f"- **No Issues Found**: {no_issue_count}",
            f"- **Errors**: {error_count}",
            f"- **Total Issues Detected**: {int(summary.get('total_issues') or issues_found)}",
            f"- **Audit Observations**: {len(review_items)}",
            f"- **Deferred Entry Candidates**: {deferred_count}",
        ]
        from ..reporting.artifact_reuse import artifact_reuse_markdown

        reuse_section = artifact_reuse_markdown(metadata)
        if reuse_section:
            md.append(reuse_section)
        funnel = metadata.get("mode_outcomes") or summary.get("mode_outcomes") or {}
        if funnel:
            md.extend(["", "## Mode Outcomes", "",
                "运行裁决数量；TP/FP、误拒和 precision/recall 由独立 benchmark 评分。", "",
                "| 阶段 | 确认 | 排除 | 未决 |", "|---|---:|---:|---:|",
                f"| 静态候选低成本裁决 | {funnel.get('cheap_confirmed', 0)} | {funnel.get('cheap_rejected', 0)} | {funnel.get('cheap_unresolved', 0)} |",
                f"| 自主 Validator 追加裁决 | {funnel.get('autonomous_confirmed', 0)} | {funnel.get('autonomous_rejected', 0)} | {funnel.get('autonomous_unresolved', 0)} |",
                "",
                f"静态候选：{funnel.get('static_candidates', 0)}；deep 额外候选：{funnel.get('deep_additional_candidates', 0)}，其中确认：{funnel.get('deep_additional_confirmed', 0)}。",
                f"自主调查成本：{funnel.get('autonomous_tokens', 0)} tokens / {funnel.get('autonomous_seconds', 0):.2f}s；deep 发现：{funnel.get('discovery_tokens', 0)} tokens。",
            ])

        diff_coverage = metadata.get("diff_impact_coverage")
        coverage_summary = (
            diff_coverage.get("coverage_summary") if isinstance(diff_coverage, dict) else {}
        )
        if isinstance(coverage_summary, dict) and coverage_summary:
            md.extend(
                [
                    "",
                    "## Diff Impact Coverage",
                    f"- **Changed Functions**: {coverage_summary.get('changed_total', 0)}",
                    f"- **Scan Entries**: {coverage_summary.get('scan_entry_count', 0)}",
                    f"- **Covered By Scan**: {coverage_summary.get('covered_by_scan', 0)}",
                    f"- **Context Only**: {coverage_summary.get('context_only', 0)}",
                    f"- **Triage Only**: {coverage_summary.get('triage_only', 0)}",
                    f"- **Unresolved**: {coverage_summary.get('unresolved', 0)}",
                ]
            )

        md.extend(
            [
                "",
                "## Function Details",
                "",
                "| Function | Verdict | Issues | Needs Review / Audit | Duration |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for row in sorted(
            function_rows,
            key=lambda value: str(value["item"].get("function") or ""),
        ):
            item = row["item"]
            function_name = str(item.get("function") or item.get("entry_identity") or "unknown")
            duration = item.get("duration_seconds")
            duration_str = f"{float(duration):.1f}s" if duration not in (None, "") else "N/A"
            md.append(
                f"| {function_name} | {row['verdict']} | "
                f"{len(row['issues'])} | {len(row['review'])} / {len(row['review'])} | {duration_str} |"
            )

        def append_issue(md_lines: List[str], issue: Dict[str, Any], index: int) -> None:
            impact = str(issue.get("impact_level", "UNKNOWN")).upper()
            confidence = issue.get("confidence", "N/A")
            if isinstance(confidence, float):
                confidence = f"{confidence:.2f}"
            md_lines.extend(
                [
                    f"#### {index}. [{impact}] {issue.get('id', f'ISSUE_{index}')}: {issue.get('function', 'N/A')}",
                    f"- **Location**: `{issue.get('location', 'N/A')}`",
                    f"- **Confidence**: `{confidence}`",
                    f"- **Category**: {issue.get('category', 'N/A')} ({issue.get('subcategory', 'N/A')})",
                ]
            )
            snippet = issue.get("code_snippet")
            if snippet:
                md_lines.append(
                    f"- **Relevant Code**:\n```c\n{self._normalize_md_text(snippet)}\n```"
                )
            md_lines.append(
                f"- **Description**: {self._normalize_md_text(issue.get('description', 'N/A'))}"
            )
            if issue.get("reasoning"):
                md_lines.append(
                    f"- **Analysis Reasoning**: {self._normalize_md_text(issue.get('reasoning'))}"
                )
            md_lines.append(
                f"- **Root Cause**: {self._normalize_md_text(issue.get('root_cause', 'N/A'))}"
            )
            md_lines.append(
                f"- **Suggested Fix**: {self._normalize_md_text(issue.get('suggested_fix', 'N/A'))}"
            )
            status = self._markdown_report_status(issue)
            if status:
                status_emoji = {
                    "validated": "✅",
                    "needs_review": "🟡",
                    "rejected": "❌",
                    "pending": "⏳",
                    "unvalidated": "⚠️",
                }.get(status, "")
                md_lines.append(f"- **Validation Status**: {status_emoji} {status}")
            if issue.get("validation_reasoning"):
                md_lines.append(
                    f"- **Validation Reasoning**: {self._normalize_md_text(issue.get('validation_reasoning'))}"
                )
            if issue.get("llm_explanation"):
                md_lines.append(
                    f"- **决策解释**: {self._normalize_md_text(issue.get('llm_explanation'))}"
                )
            md_lines.append("")

        md.extend(["", "## Detected Issues", ""])
        if not issues:
            md.append("*No issues detected.*")
        else:
            grouped: Dict[str, List[Dict[str, Any]]] = {}
            for issue in issues:
                if self._markdown_report_status(issue) == "rejected":
                    continue
                grouped.setdefault(self._markdown_issue_entry(issue), []).append(issue)
            if not grouped:
                md.append("*No issues detected.*")
            for entry, entry_issues in sorted(grouped.items()):
                md.extend([f"### Entry Function: `{entry}`", ""])
                for index, issue in enumerate(entry_issues, 1):
                    append_issue(md, issue, index)

        md.extend(["", "## Needs Review Findings", ""])
        if not review_items:
            md.append("*No needs_review observations.*")
        else:
            primary_reviews: List[Dict[str, Any]] = []
            unproven_rejected: List[Dict[str, Any]] = []
            for item in review_items:
                if self._markdown_review_sub_state(item) == "model_rejected_unproven":
                    unproven_rejected.append(item)
                else:
                    primary_reviews.append(item)
            if primary_reviews:
                grouped_review: Dict[str, List[Dict[str, Any]]] = {}
                for item in primary_reviews:
                    grouped_review.setdefault(self._markdown_issue_entry(item), []).append(item)
                for entry, entry_issues in sorted(grouped_review.items()):
                    md.extend([f"### Entry Function: `{entry}`", ""])
                    for index, issue in enumerate(entry_issues, 1):
                        append_issue(md, issue, index)
            elif unproven_rejected:
                md.extend(
                    [
                        "*No active needs_review observations; see model-rejected summary below.*",
                        "",
                    ]
                )
            if unproven_rejected:
                self._append_unproven_rejected_table(md, unproven_rejected)

        content = "\n".join(md)
        output_path.write_text(content, encoding="utf-8")
        logger.info("Markdown report saved to: %s", output_path)
        return content

    @staticmethod
    def _markdown_review_sub_state(issue: Dict[str, Any]) -> str:
        from ..core.validation.pipeline import needs_review_sub_state

        sub = str(issue.get("needs_review_sub_state") or "").strip()
        if sub:
            return sub
        ep = issue.get("evidence_pack")
        if isinstance(ep, dict):
            sub = str(ep.get("needs_review_sub_state") or "").strip()
            if sub:
                return sub
        return needs_review_sub_state(issue)

    def _md_table_cell(self, value: Any, max_len: int = 160) -> str:
        text = " ".join(self._normalize_md_text(value).split()).replace("|", "\\|")
        if max_len > 3 and len(text) > max_len:
            return text[: max_len - 3].rstrip() + "..."
        return text

    @staticmethod
    def _markdown_missing_facts(issue: Dict[str, Any]) -> List[str]:
        presentation = issue.get("needs_review_presentation")
        raw = (
            presentation.get("missing_fact_kinds")
            if isinstance(presentation, dict) and presentation.get("missing_fact_kinds")
            else issue.get("missing_fact_kinds")
        )
        if not raw:
            closure = issue.get("v3_evidence_closure")
            if isinstance(closure, dict):
                raw = closure.get("remaining_fact_kinds")
        if not isinstance(raw, list):
            return []
        return [str(kind).strip() for kind in raw if str(kind).strip()]

    def _append_unproven_rejected_table(
        self,
        md_lines: List[str],
        items: List[Dict[str, Any]],
        *,
        entry_map: Optional[Dict[int, str]] = None,
    ) -> None:
        md_lines.extend(
            [
                f"### Model-Rejected Without Deterministic Proof (`model_rejected_unproven`, {len(items)})",
                "",
                "> Validator rejected these candidates during investigation, but deterministic proof closure "
                "was incomplete. Full details and evidence remain lossless in the JSON report / SQLite / WebUI.",
                "",
                "| ID | Severity | Entry | Function | Location | Category / Rule | Missing Facts | Summary |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )

        def sort_key(pair: tuple[int, Dict[str, Any]]) -> tuple[str, str, str]:
            idx, item = pair
            entry = entry_map[idx] if entry_map is not None else self._markdown_issue_entry(item)
            return (entry, str(item.get("location") or ""), str(item.get("id") or ""))

        for idx, item in sorted(enumerate(items), key=sort_key):
            entry = entry_map[idx] if entry_map is not None else self._markdown_issue_entry(item)
            impact = str(item.get("impact_level") or "UNKNOWN").upper()
            issue_id = self._md_table_cell(item.get("id") or f"REVIEW_{idx + 1}", 64)
            func_name = self._md_table_cell(item.get("function") or "N/A", 80)
            location = self._md_table_cell(item.get("location") or "N/A", 120)
            cat = str(item.get("category") or "N/A")
            rule = str(item.get("rule_id") or item.get("rule") or item.get("subcategory") or "")
            cat_rule = self._md_table_cell(f"{cat} ({rule})" if rule else cat, 80)
            missing = self._markdown_missing_facts(item)
            if missing:
                shown = ", ".join(f"`{k}`" for k in missing[:4])
                if len(missing) > 4:
                    shown += f" (+{len(missing) - 4})"
            else:
                shown = "-"
            summary_raw = (
                item.get("validation_reasoning")
                or item.get("llm_explanation")
                or item.get("description")
                or "-"
            )
            summary = self._md_table_cell(summary_raw, 160)
            md_lines.append(
                f"| `{issue_id}` | {impact} | `{self._md_table_cell(entry, 80)}` | "
                f"`{func_name}` | `{location}` | {cat_rule} | {shown} | {summary} |"
            )
        md_lines.append("")

    @timed("report_dedup_and_persist_s")
    def generate_combined_markdown_report(
        self, results: Dict[str, ParallelAnalysisResult], output_path: Path
    ) -> str:
        """
        Generate a human-readable Markdown report for batch analysis.

        Args:
            results: Dict of function name to analysis result
            output_path: Path to save combined report

        Returns:
            Markdown report content
        """
        self._last_markdown_results = results
        combined_report = getattr(self, "_last_combined_report", None)
        if isinstance(combined_report, dict):
            return self._generate_markdown_from_combined_report(combined_report, output_path)

        # Preserve the standalone helper behavior for callers that render a
        # Markdown report without first generating the combined JSON report.
        summary = {
            "total": len(results),
            "issues_found": sum(1 for r in results.values() if r.verdict == "issues_found"),
            "no_issue": sum(1 for r in results.values() if r.verdict == "no_issue_found"),
            "error": sum(1 for r in results.values() if r.verdict == "error"),
            "total_issues": sum(len(r.issues) for r in results.values()),
            "audit_observations": sum(len(r.audit_observations) for r in results.values()),
            "deferred_entries": len(getattr(self, "deferred_entry_candidates", []) or []),
        }
        incomplete = bool(summary["error"] or summary["deferred_entries"]) or any(
            str(item.get("candidate_disposition") or "").lower()
            in {"deferred_budget", "engine_failed"}
            for result in results.values()
            for item in result.candidate_terminal_states
            if isinstance(item, dict)
        )

        md = [
            "# Z-SCOPE Batch Analysis Report",
            "",
            "## Summary",
            f"- **Completeness**: {'incomplete' if incomplete else 'complete'}",
            f"- **Functions Analyzed**: {summary['total']}",
            f"- **Issues Found**: {summary['issues_found']}",
            f"- **No Issues Found**: {summary['no_issue']}",
            f"- **Errors**: {summary['error']}",
            f"- **Total Issues Detected**: {summary['total_issues']}",
            f"- **Audit Observations**: {summary['audit_observations']}",
            f"- **Deferred Entry Candidates**: {summary['deferred_entries']}",
        ]

        diff_coverage = self._diff_coverage_metadata()
        coverage_summary = (
            diff_coverage.get("coverage_summary") if isinstance(diff_coverage, dict) else {}
        )
        if isinstance(coverage_summary, dict) and coverage_summary:
            md.extend(
                [
                    "",
                    "## Diff Impact Coverage",
                    f"- **Changed Functions**: {coverage_summary.get('changed_total', 0)}",
                    f"- **Scan Entries**: {coverage_summary.get('scan_entry_count', 0)}",
                    f"- **Covered By Scan**: {coverage_summary.get('covered_by_scan', 0)}",
                    f"- **Context Only**: {coverage_summary.get('context_only', 0)}",
                    f"- **Triage Only**: {coverage_summary.get('triage_only', 0)}",
                    f"- **Unresolved**: {coverage_summary.get('unresolved', 0)}",
                ]
            )
            not_root = [
                item
                for item in diff_coverage.get("function_coverage", [])
                if isinstance(item, dict)
                and str(item.get("coverage_status") or "") != "scanned_as_root"
            ]
            if not_root:
                md.extend(
                    [
                        "",
                        "| Function | Coverage | Scan Entry | Reason |",
                        "| :--- | :--- | :--- | :--- |",
                    ]
                )
                for item in not_root[:20]:
                    md.append(
                        "| "
                        f"`{item.get('function_name', '')}` | "
                        f"{item.get('coverage_status', '')} | "
                        f"`{item.get('scan_entry', '')}` | "
                        f"{item.get('reason', '')} |"
                    )
                if len(not_root) > 20:
                    md.append(f"| ... | ... | ... | +{len(not_root) - 20} more |")

        md.extend(
            [
                "",
                "## Function Details",
                "",
                "| Function | Verdict | Issues | Needs Review / Audit | Duration |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )

        for name, res in sorted(results.items()):
            duration_str = f"{res.duration_seconds:.1f}s" if res.duration_seconds else "N/A"
            display_name = (
                res.function_name if name == res.function_name else f"{res.function_name} ({name})"
            )
            needs_review_count = sum(
                1
                for issue in res.audit_observations
                if str(issue.get("validation_status") or "").lower() == "needs_review"
            )
            md.append(
                f"| {display_name} | {res.verdict} | {len(res.issues)} | "
                f"{needs_review_count} / {len(res.audit_observations)} | {duration_str} |"
            )

        md.append("")
        md.append("## Detected Issues")
        md.append("")

        # Group issues by analyzed_from (entry function)
        issues_by_entry = {}
        for entry_key, r in results.items():
            if r.verdict == "issues_found":
                issues_by_entry[entry_key] = r.issues

        if not issues_by_entry:
            md.append("*No issues detected.*")
        else:
            for entry_func, issues in sorted(issues_by_entry.items()):
                md.append(f"### Entry Function: `{entry_func}`")
                md.append("")

                # Simple deduplication per entry if needed
                seen_in_entry = set()

                for idx, issue in enumerate(issues, 1):
                    # Skip rejected issues in offline markdown report
                    if issue.get("validation_status") == "rejected":
                        continue

                    issue_key = (
                        f"{issue.get('location', 'N/A')}:{issue.get('description', '')[:50]}"
                    )
                    if issue_key in seen_in_entry:
                        continue
                    seen_in_entry.add(issue_key)

                    impact = str(issue.get("impact_level", "UNKNOWN")).upper()
                    conf = issue.get("confidence", "N/A")
                    if isinstance(conf, float):
                        conf = f"{conf:.2f}"

                    snippet = issue.get("code_snippet")
                    md.extend(
                        [
                            f"#### {idx}. [{impact}] {issue.get('id', f'ISSUE_{idx}')}: {issue.get('function', 'N/A')}",
                            f"- **Location**: `{issue.get('location', 'N/A')}`",
                            f"- **Confidence**: `{conf}`",
                            f"- **Category**: {issue.get('category', 'N/A')} ({issue.get('subcategory', 'N/A')})",
                        ]
                    )
                    if snippet:
                        md.append(
                            f"- **Relevant Code**:\n```c\n{self._normalize_md_text(snippet)}\n```"
                        )

                    md.append(
                        f"- **Description**: {self._normalize_md_text(issue.get('description', 'N/A'))}"
                    )

                    # Add reasoning if present
                    reasoning = issue.get("reasoning")
                    if reasoning:
                        md.append(f"- **Analysis Reasoning**: {self._normalize_md_text(reasoning)}")

                    md.append(
                        f"- **Root Cause**: {self._normalize_md_text(issue.get('root_cause', 'N/A'))}"
                    )
                    md.append(
                        f"- **Suggested Fix**: {self._normalize_md_text(issue.get('suggested_fix', 'N/A'))}"
                    )

                    # Add validation status and reasoning
                    val_status = issue.get("validation_status")
                    if val_status:
                        status_emoji = {
                            "validated": "✅",
                            "rejected": "❌",
                            "pending": "⏳",
                            "unvalidated": "⚠️",
                        }.get(val_status, "")
                        md.append(f"- **Validation Status**: {status_emoji} {val_status}")

                        val_reasoning = issue.get("validation_reasoning")
                        if val_reasoning:
                            md.append(
                                f"- **Validation Reasoning**: {self._normalize_md_text(val_reasoning)}"
                            )

                    if issue.get("llm_explanation"):
                        md.append(
                            f"- **决策解释**: {self._normalize_md_text(issue.get('llm_explanation'))}"
                        )

                    md.append("")

        primary_needs_review_by_entry: Dict[str, List[Dict[str, Any]]] = {}
        unproven_rejected_items: List[Dict[str, Any]] = []
        unproven_entry_map: Dict[int, str] = {}
        for entry_key, r in results.items():
            for issue in r.audit_observations:
                if str(issue.get("validation_status") or "").lower() != "needs_review":
                    continue
                if self._markdown_review_sub_state(issue) == "model_rejected_unproven":
                    unproven_entry_map[len(unproven_rejected_items)] = entry_key
                    unproven_rejected_items.append(issue)
                else:
                    primary_needs_review_by_entry.setdefault(entry_key, []).append(issue)

        md.append("")
        md.append("## Needs Review Findings")
        md.append("")
        if not primary_needs_review_by_entry and not unproven_rejected_items:
            md.append("*No needs_review observations.*")
        else:
            if primary_needs_review_by_entry:
                for entry_func, issues in sorted(primary_needs_review_by_entry.items()):
                    md.append(f"### Entry Function: `{entry_func}`")
                    md.append("")
                    for idx, issue in enumerate(issues, 1):
                        impact = str(issue.get("impact_level", "UNKNOWN")).upper()
                        conf = issue.get("confidence", "N/A")
                        if isinstance(conf, float):
                            conf = f"{conf:.2f}"
                        md.extend(
                            [
                                f"#### {idx}. [{impact}] {issue.get('id', f'REVIEW_{idx}')}: {issue.get('function', 'N/A')}",
                                f"- **Location**: `{issue.get('location', 'N/A')}`",
                                f"- **Confidence**: `{conf}`",
                                f"- **Category**: {issue.get('category', 'N/A')} ({issue.get('subcategory', 'N/A')})",
                                f"- **Description**: {self._normalize_md_text(issue.get('description', 'N/A'))}",
                                f"- **Root Cause**: {self._normalize_md_text(issue.get('root_cause', 'N/A'))}",
                                f"- **Suggested Fix**: {self._normalize_md_text(issue.get('suggested_fix', 'N/A'))}",
                            ]
                        )
                        val_reasoning = issue.get("validation_reasoning")
                        if val_reasoning:
                            md.append(
                                f"- **Validation Reasoning**: {self._normalize_md_text(val_reasoning)}"
                            )
                        if issue.get("llm_explanation"):
                            md.append(
                                f"- **决策解释**: {self._normalize_md_text(issue.get('llm_explanation'))}"
                            )
                        md.append("")
            elif unproven_rejected_items:
                md.extend(
                    [
                        "*No active needs_review observations; see model-rejected summary below.*",
                        "",
                    ]
                )
            if unproven_rejected_items:
                self._append_unproven_rejected_table(
                    md, unproven_rejected_items, entry_map=unproven_entry_map
                )

        content = "\n".join(md)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)

        logger.info(f"Markdown report saved to: {output_path}")
        return content

    def _deduplicate_issues(self, issues: List[Dict]) -> List[Dict]:
        """Remove duplicate issues based on canonical sink/root-cause evidence."""
        semantic_cfg = getattr(
            getattr(getattr(self, "base_config", None), "reporting", None), "semantic_dedup", None
        )
        if semantic_cfg is not None and getattr(semantic_cfg, "enabled", True):
            deduped, _summary = deduplicate_semantic_issues_programmatic(issues)
            return deduped
        return deduplicate_issues(issues)

    def _deduplicate_report_issues(
        self,
        issues: List[Dict[str, Any]],
        *,
        allow_llm: bool = True,
    ) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """Apply batch final-report semantic dedup, including LLM dedup when enabled."""
        semantic_cfg = getattr(
            getattr(getattr(self, "base_config", None), "reporting", None), "semantic_dedup", None
        )
        if semantic_cfg is None or not getattr(semantic_cfg, "enabled", True):
            deduped = deduplicate_issues(issues)
            return deduped, {
                "enabled": False,
                "input_issue_count": len(issues),
                "output_issue_count": len(deduped),
            }

        deduped, summary = deduplicate_semantic_issues_programmatic(issues)
        llm_configured = bool(getattr(semantic_cfg, "llm_enabled", False))
        llm_enabled = bool(llm_configured and allow_llm)
        summary.update(
            {
                "enabled": True,
                "llm_enabled": llm_enabled,
                "llm_configured": llm_configured,
                "input_issue_count": len(issues),
                "after_programmatic_issue_count": len(deduped),
            }
        )
        if llm_configured and not allow_llm:
            summary["llm_disabled_reason"] = "interrupted_fast_shutdown"
        if llm_enabled:
            deduped, llm_summary = self._deduplicate_report_clusters_with_llm(
                deduped,
                semantic_cfg=semantic_cfg,
            )
            summary.update(llm_summary)
        summary["output_issue_count"] = len(deduped)
        return deduped, summary

    def _deduplicate_report_clusters_with_llm(
        self,
        issues: List[Dict[str, Any]],
        *,
        semantic_cfg: Any,
    ) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
        max_cluster_size = max(2, int(getattr(semantic_cfg, "max_cluster_size", 8) or 8))
        threshold = float(getattr(semantic_cfg, "llm_confidence_threshold", 0.85) or 0.85)
        clusters: Dict[str, List[Dict[str, Any]]] = {}
        for issue in issues:
            for key in semantic_related_cluster_keys(issue):
                clusters.setdefault(key, []).append(issue)

        candidate_clusters: List[List[Dict[str, Any]]] = []
        seen_cluster_sets: Set[tuple[int, ...]] = set()
        prefilter_skipped = 0
        for group in clusters.values():
            for candidate_group in self._split_semantic_dedup_cluster(group, max_cluster_size):
                if len(candidate_group) < 2:
                    continue
                if not self._semantic_dedup_cluster_needs_llm(candidate_group):
                    prefilter_skipped += 1
                    continue
                cluster_ids = tuple(sorted(id(issue) for issue in candidate_group))
                if cluster_ids in seen_cluster_sets:
                    continue
                seen_cluster_sets.add(cluster_ids)
                candidate_clusters.append(candidate_group)

        summary: Dict[str, Any] = {
            "llm_candidate_cluster_count": len(candidate_clusters),
            "llm_clusters_called": 0,
            "llm_cache_hits": 0,
            "llm_merge_count": 0,
            "llm_suggestion_count": 0,
            "llm_rejected_merge_count": 0,
            "llm_failed_cluster_count": 0,
            "llm_prefilter_skipped_count": prefilter_skipped,
        }
        if not candidate_clusters:
            return issues, summary

        recon_agent = self._make_issue_reconciler_agent()
        if recon_agent is None:
            summary["llm_disabled_reason"] = "no_issue_reconciler_llm_client"
            return issues, summary

        self._assign_semantic_dedup_ids(issues)
        by_issue_id: Dict[str, Dict[str, Any]] = {}
        issue_order: List[str] = []
        issue_indices = {id(issue): index for index, issue in enumerate(issues)}
        for index, issue in enumerate(issues):
            issue_id = self._semantic_dedup_issue_id(issue, index)
            by_issue_id[issue_id] = issue
            issue_order.append(issue_id)

        cache = getattr(self, "_semantic_dedup_llm_cache", None)
        if cache is None:
            cache = {}
            self._semantic_dedup_llm_cache = cache

        removed: Set[str] = set()
        for cluster in candidate_clusters:
            active_cluster = [
                issue
                for issue in cluster
                if self._semantic_dedup_issue_id(issue, issue_indices.get(id(issue), 0))
                not in removed
            ]
            if len(active_cluster) < 2:
                continue
            cluster_payload = self._semantic_dedup_cluster_payload(active_cluster, issue_indices)
            cluster_fingerprint = self._semantic_dedup_cluster_fingerprint(cluster_payload)
            decision = cache.get(cluster_fingerprint)
            if decision is not None:
                summary["llm_cache_hits"] += 1
            else:
                response = recon_agent.run(cluster_payload)
                summary["llm_clusters_called"] += 1
                if not response.success or not isinstance(response.data, dict):
                    summary["llm_failed_cluster_count"] += 1
                    continue
                decision = response.data
                cache[cluster_fingerprint] = decision

            suggested, rejected = self._apply_llm_dedup_decision(
                decision,
                by_issue_id,
                removed,
                threshold=threshold,
            )
            summary["llm_suggestion_count"] += suggested
            summary["llm_rejected_merge_count"] += rejected

        result = [issue for issue_id, issue in zip(issue_order, issues) if issue_id not in removed]
        for issue in issues:
            issue.pop("_semantic_dedup_uid", None)
        return result, summary

    @staticmethod
    def _semantic_dedup_cluster_needs_llm(group: List[Dict[str, Any]]) -> bool:
        for left_index, left in enumerate(group):
            for right in group[left_index + 1 :]:
                if not ParallelAnalyzer._semantic_dedup_pair_needs_llm(left, right):
                    continue
                return True
        return False

    @staticmethod
    def _semantic_dedup_pair_needs_llm(left: Dict[str, Any], right: Dict[str, Any]) -> bool:
        left_file, _ = parse_issue_location(str(left.get("location") or left.get("file") or ""))
        right_file, _ = parse_issue_location(str(right.get("location") or right.get("file") or ""))
        same_file = bool(
            left_file
            and right_file
            and normalize_issue_key_part(left_file) == normalize_issue_key_part(right_file)
        )
        left_funcs = {
            normalize_issue_key_part(str(value or ""))
            for value in (
                left.get("function"),
                left.get("sink_function"),
                left.get("entry_function"),
            )
            if value
        }
        right_funcs = {
            normalize_issue_key_part(str(value or ""))
            for value in (
                right.get("function"),
                right.get("sink_function"),
                right.get("entry_function"),
            )
            if value
        }
        same_function = bool(left_funcs & right_funcs)
        same_family = semantic_category_family(
            normalize_issue_category(
                str(
                    left.get("category")
                    or left.get("defect_class")
                    or left.get("subcategory")
                    or ""
                )
            )
        ) == semantic_category_family(
            normalize_issue_category(
                str(
                    right.get("category")
                    or right.get("defect_class")
                    or right.get("subcategory")
                    or ""
                )
            )
        )
        shared_resource_or_sink = bool(
            issue_resource_signature(left)
            and issue_resource_signature(left) == issue_resource_signature(right)
        ) or bool(
            issue_sink_signature(left) and issue_sink_signature(left) == issue_sink_signature(right)
        )
        return bool(same_family and ((same_file and same_function) or shared_resource_or_sink))

    @staticmethod
    def _split_semantic_dedup_cluster(
        group: List[Dict[str, Any]],
        max_cluster_size: int,
    ) -> List[List[Dict[str, Any]]]:
        if len(group) <= max_cluster_size:
            return [group]

        buckets: Dict[str, List[Dict[str, Any]]] = {}
        for issue in group:
            bucket_key = (
                issue_resource_signature(issue)
                or issue_sink_signature(issue)
                or semantic_root_cause_key(issue)
                or str(issue.get("function") or issue.get("func_name") or "")
                or "fallback"
            )
            buckets.setdefault(bucket_key, []).append(issue)

        split: List[List[Dict[str, Any]]] = []
        for bucket in buckets.values():
            for start in range(0, len(bucket), max_cluster_size):
                chunk = bucket[start : start + max_cluster_size]
                if len(chunk) > 1:
                    split.append(chunk)
        return split

    def _make_issue_reconciler_agent(self) -> Any:
        config = getattr(self, "base_config", None)
        agents = (
            getattr(getattr(config, "project", None), "agents", []) if config is not None else []
        )
        recon_agent_cfg = next(
            (agent for agent in agents if getattr(agent, "name", "") == "issue_reconciler_agent"),
            None,
        )
        recon_llm_ref = getattr(recon_agent_cfg, "llm_ref", "") if recon_agent_cfg else ""
        recon_llm_ref = recon_llm_ref or "default"
        clients = getattr(self, "_shared_llm_clients", {}) or {}
        recon_client = clients.get(recon_llm_ref) or clients.get("default")
        if recon_client is None:
            logger.warning(
                "Batch semantic LLM dedup requested but no issue_reconciler_agent LLM client is configured."
            )
            return None

        from ..agents.issue_reconciler.agent import IssueReconcilerAgent

        return IssueReconcilerAgent(recon_client)

    @staticmethod
    def _semantic_dedup_issue_id(issue: Dict[str, Any], index: int) -> str:
        return str(
            issue.get("_semantic_dedup_uid")
            or issue.get("run_issue_uid")
            or issue.get("occurrence_uid")
            or issue.get("candidate_uid")
            or issue.get("candidate_id")
            or issue.get("dedup_key")
            or f"semantic_issue_{index}"
        )

    @staticmethod
    def _assign_semantic_dedup_ids(issues: List[Dict[str, Any]]) -> None:
        bases = []
        for index, issue in enumerate(issues):
            internal = (
                issue.get("run_issue_uid")
                or issue.get("occurrence_uid")
                or issue.get("candidate_uid")
                or issue.get("candidate_id")
                or issue.get("dedup_key")
            )
            if not internal:
                payload = {
                    "canonical": canonical_issue_key(issue),
                    "evidence_hash": issue.get("evidence_hash"),
                    "index": index,
                }
                internal = (
                    "SEM_"
                    + hashlib.sha256(
                        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
                    ).hexdigest()[:24]
                )
            bases.append(str(internal))
        counts = {base: bases.count(base) for base in set(bases)}
        for index, (issue, base) in enumerate(zip(issues, bases)):
            if counts[base] == 1:
                issue["_semantic_dedup_uid"] = base
                continue
            issue["_semantic_dedup_uid"] = str(
                issue.get("run_issue_uid") or issue.get("occurrence_uid") or f"{base}::{index}"
            )

    def _semantic_dedup_cluster_payload(
        self,
        cluster: List[Dict[str, Any]],
        issue_indices: Dict[int, int],
    ) -> Dict[str, Any]:
        compact_issues = []
        files = set()
        functions = set()
        resources = set()
        families = set()
        for issue in cluster:
            issue_id = self._semantic_dedup_issue_id(issue, issue_indices.get(id(issue), 0))
            compact = self._compact_issue_for_semantic_dedup(issue, issue_id)
            compact_issues.append(compact)
            if compact.get("file"):
                files.add(compact["file"])
            if compact.get("function"):
                functions.add(compact["function"])
            if compact.get("resource_signature"):
                resources.add(compact["resource_signature"])
            if compact.get("category_family"):
                families.add(compact["category_family"])
        cluster_id = self._semantic_dedup_cluster_fingerprint(
            {"issues": compact_issues, "mode": "deduplicate_cluster"}
        )
        return {
            "mode": "deduplicate_cluster",
            "cluster_id": cluster_id,
            "issues": compact_issues,
            "deterministic_hints": {
                "category_families": sorted(families),
                "same_file": len(files) <= 1,
                "same_function": len(functions) <= 1,
                "resource_signatures": sorted(resources),
            },
        }

    @staticmethod
    def _compact_issue_for_semantic_dedup(issue: Dict[str, Any], issue_id: str) -> Dict[str, Any]:
        location = str(issue.get("location") or issue.get("file") or "")
        file_path, _line = parse_issue_location(location)
        category = str(issue.get("category") or issue.get("subcategory") or "")
        return {
            "id": issue_id,
            "category": category,
            "category_family": semantic_category_family(category),
            "function": issue.get("function") or issue.get("func_name"),
            "file": file_path,
            "location": location,
            "root_cause": issue.get("root_cause"),
            "description": issue.get("description"),
            "positive_evidence": issue.get("positive_evidence"),
            "candidate_source": issue.get("candidate_source") or issue.get("finding_kind"),
            "resource_signature": issue_resource_signature(issue),
            "root_cause_key": semantic_root_cause_key(issue),
            "source": issue.get("source"),
            "sink": issue.get("sink") or issue.get("sink_function"),
            "call_path": issue.get("call_path"),
            "call_path_signature": issue_call_path_signature(issue),
            "sink_signature": issue_sink_signature(issue),
        }

    @staticmethod
    def _semantic_dedup_cluster_fingerprint(payload: Dict[str, Any]) -> str:
        stable = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
        return hashlib.sha256(stable.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def _apply_llm_dedup_decision(
        decision: Dict[str, Any],
        by_issue_id: Dict[str, Dict[str, Any]],
        removed: Set[str],
        *,
        threshold: float,
    ) -> tuple[int, int]:
        applied = 0
        rejected = 0
        keep_distinct = {
            str(issue_id)
            for issue_id in decision.get("must_keep_distinct_issue_ids", [])
            if issue_id
        }
        groups = decision.get("duplicate_groups")
        if not isinstance(groups, list):
            return 0, 0
        for group in groups:
            if not isinstance(group, dict):
                continue
            primary_id = str(group.get("primary_issue_id") or "")
            primary = by_issue_id.get(primary_id)
            if primary is None or primary_id in removed:
                rejected += 1
                continue
            try:
                confidence = float(group.get("confidence", 0) or 0)
            except (TypeError, ValueError):
                confidence = 0.0
            for duplicate_id in group.get("duplicate_issue_ids", []) or []:
                duplicate_id = str(duplicate_id or "")
                duplicate = by_issue_id.get(duplicate_id)
                if (
                    not duplicate_id
                    or duplicate is None
                    or duplicate_id == primary_id
                    or duplicate_id in removed
                    or duplicate_id in keep_distinct
                    or primary_id in keep_distinct
                ):
                    rejected += 1
                    continue
                structurally_equivalent = issues_may_share_root_cause(
                    primary,
                    duplicate,
                    confidence=confidence,
                    threshold=threshold,
                    allow_cross_function_root=True,
                )
                primary_cluster = str(primary.get("validation_cluster_uid") or "")
                duplicate_cluster = str(duplicate.get("validation_cluster_uid") or "")
                structurally_blocked = bool(
                    primary_cluster and duplicate_cluster and primary_cluster != duplicate_cluster
                )
                if not structurally_equivalent and not structurally_blocked:
                    rejected += 1
                    continue
                root_key = str(group.get("root_cause_key") or "") or semantic_root_cause_key(
                    primary
                )
                suggestion = {
                    "method": "issue_reconciler_agent_suggestion",
                    "root_cause_key": root_key,
                    "confidence": confidence,
                    "reasoning": group.get("reasoning"),
                    # A model may describe a possible relationship, but a
                    # distinct structured decision identity is an explicit
                    # no-merge boundary.  Preserve the suggestion for audit
                    # without allowing it to remove either finding.
                    "structural_merge_blocked": structurally_blocked,
                }
                primary.setdefault("dedup_cluster_suggestions", []).append(
                    {**suggestion, "role": "primary", "peer_issue_uid": duplicate_id}
                )
                duplicate.setdefault("dedup_cluster_suggestions", []).append(
                    {**suggestion, "role": "possible_alias", "peer_issue_uid": primary_id}
                )
                applied += 1
        return applied, rejected

    @staticmethod
    def _issue_rank(issue: Dict[str, Any]) -> tuple[int, int, int, int, float, int]:
        return issue_rank(issue)

    @classmethod
    def _canonical_issue_key(cls, issue: Dict[str, Any]) -> str:
        return canonical_issue_key(issue)

    @staticmethod
    def _normalize_issue_category(value: str) -> str:
        return normalize_issue_category(value)

    @staticmethod
    def _normalize_issue_key_part(value: Any) -> str:
        return normalize_issue_key_part(value)

    @classmethod
    def _flatten_issue_text(cls, value: Any) -> str:
        return flatten_issue_text(value)

    @staticmethod
    def _parse_issue_location(location: str) -> tuple[str, Optional[int]]:
        return parse_issue_location(location)

    def _group_by_severity(self, issues: List[Dict]) -> Dict[str, List[Dict]]:
        """Group issues by impact level."""
        groups: Dict[str, List[Dict[str, Any]]] = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": [],
        }

        for issue in issues:
            level = issue.get("impact_level", "medium").lower()
            if level in groups:
                groups[level].append(issue)
            else:
                groups["medium"].append(issue)

        return groups
